package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The existing byte-level wire tests intentionally have no resource store.
// Only test code may provide a no-op journal.
func sendRedisACL(conn io.ReadWriter, v resources, username, password string) error {
	return exchangeRedisACL(context.Background(), conn, v, username, password, func() error { return nil })
}

func redisPolicyServer(t *testing.T) *server {
	t.Helper()
	t.Setenv("BROKER_VAULT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("BROKER_VAULT_KEY_FILE", "")
	return &server{data: t.TempDir()}
}

func redisPolicyResource(id string) resources {
	name := "app_" + hashBytes([]byte(id))[:24]
	return resources{AppID: id, Database: name, User: name, Password: randomSecret(), RedisPassword: randomSecret(),
		RabbitPassword: randomSecret(), Schema: 1, Applied: map[string]string{}, MySQLGrantVersion: 1, MySQLGrantVerified: true}
}

func redisPolicyWrite(t *testing.T, s *server, v resources) string {
	t.Helper()
	file := filepath.Join(s.data, "resources", v.AppID+".enc")
	if writeEncrypted(file, v) != nil {
		t.Fatal("could not initialize synthetic encrypted inventory")
	}
	return file
}

type redisPolicyTransport struct {
	redisACLWire
	before func(int)
}

func (w *redisPolicyTransport) Close() error                                     { return nil }
func (w *redisPolicyTransport) dial(context.Context) (io.ReadWriteCloser, error) { return w, nil }

func (w *redisPolicyTransport) Write(data []byte) (int, error) {
	if w.before != nil {
		w.before(len(w.writes))
	}
	return w.redisACLWire.Write(data)
}

func redisPolicySuccess() *redisPolicyTransport {
	return &redisPolicyTransport{redisACLWire: redisACLWire{replies: [3]string{"+OK\r\n", "+OK\r\n", "+OK\r\n"}}}
}

func TestRedisACLPolicyRejectsUnboundOrUnknownStateBeforeEffects(t *testing.T) {
	s := redisPolicyServer(t)
	v := redisPolicyResource("docs")
	for label, mutate := range map[string]func(*resources){
		"id":         func(v *resources) { v.AppID = "other" },
		"namespace":  func(v *resources) { v.AppID = "docs:*" },
		"account":    func(v *resources) { v.User = "platform" },
		"missing":    func(v *resources) { v.RedisPassword = "" },
		"password":   func(v *resources) { v.RedisPassword = strings.Repeat("Z", 64) },
		"zero":       func(v *resources) { v.RedisPassword = strings.Repeat("0", 64) },
		"claimed":    func(v *resources) { v.RedisACLVerified = true },
		"incomplete": func(v *resources) { v.RedisACLVersion = 1 },
		"pending":    func(v *resources) { v.RedisACLPending = true },
		"future":     func(v *resources) { v.RedisACLVersion, v.RedisACLVerified = 2, true },
	} {
		t.Run(label, func(t *testing.T) {
			bad := v
			mutate(&bad)
			file := filepath.Join(s.data, "resources", "docs.enc")
			if err := writeEncrypted(file, bad); err != nil {
				t.Fatal("fixture setup")
			}
			before, _ := os.ReadFile(file)
			if _, err := s.provision(context.Background(), "docs", AppManifest{}, false); err != errRedisACL {
				t.Fatal("invalid encrypted policy passed the initial check")
			}
			if err := s.redisACL(context.Background(), "docs", &bad, "admin", nil); err != errRedisACL {
				t.Fatal("invalid policy reached the exchange")
			}
			after, err := os.ReadFile(file)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal changed the resource")
			}
		})
	}
}

func TestRedisACLPolicyRejectsMissingCredentialsStaleAndAbandonedInventory(t *testing.T) {
	s := redisPolicyServer(t)
	ctx := context.Background()
	for _, name := range []string{"REDIS_PASSWORD", "REDIS_ADMIN_PASSWORD", "REDIS_PASSWORD_FILE", "REDIS_ADMIN_PASSWORD_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("REDIS_USER", "provisioner")
	if _, err := s.provision(ctx, "docs", AppManifest{}, false); err != errRedisACL {
		t.Fatal("missing provisioner credential did not fail before reservation")
	}
	v := redisPolicyResource("docs")
	if err := s.redisACL(ctx, v.AppID, &v, "admin", nil); err != errRedisACL {
		t.Fatal("unreserved account accepted")
	}
	file := redisPolicyWrite(t, s, v)
	for _, password := range []string{"", " ", v.RedisPassword} {
		if err := s.redisACL(ctx, v.AppID, &v, password, nil); err != errRedisACL {
			t.Fatal("invalid provisioner credential accepted")
		}
	}
	stale := v
	stale.RedisPassword = randomSecret()
	if err := s.redisACL(ctx, v.AppID, &stale, "admin", nil); err != errRedisACL {
		t.Fatal("credential drift accepted")
	}
	other := redisPolicyResource("docs_preview")
	other.RedisPassword = v.RedisPassword
	redisPolicyWrite(t, s, other)
	if _, _, err := s.redisPreflight(ctx, v.AppID); err != errRedisACL {
		t.Fatal("duplicate account password accepted")
	}
	other.RedisPassword = randomSecret()
	redisPolicyWrite(t, s, other)
	if _, found, err := s.redisPreflight(ctx, v.AppID); err != nil || !found {
		t.Fatal("valid reservations not found")
	}
	if os.WriteFile(file+".new", []byte("partial"), 0600) != nil {
		t.Fatal("fixture setup")
	}
	if err := s.redisACL(ctx, v.AppID, &v, "admin", nil); err != errRedisACL {
		t.Fatal("abandoned write accepted")
	}
}

func TestRedisACLPolicyRejectsBeforeMutationWithoutDurableIntent(t *testing.T) {
	s := redisPolicyServer(t)
	v := redisPolicyResource("docs")
	file := redisPolicyWrite(t, s, v)
	before, _ := os.ReadFile(file)
	w := redisPolicySuccess()
	w.replies[0] = "-ERR synthetic-private-data\r\n"
	if err := s.redisACL(context.Background(), v.AppID, &v, "admin", w.dial); err != errRedisACL || len(w.writes) != 1 {
		t.Fatal("failed authentication reached mutation or exposed error details")
	}
	after, _ := os.ReadFile(file)
	if !bytes.Equal(before, after) {
		t.Fatal("authentication failure wrote a receipt")
	}
	w = redisPolicySuccess()
	w.before = func(int) {
		if os.Mkdir(file+".new", 0700) != nil {
			t.Fatal("fixture setup")
		}
	}
	if err := s.redisACL(context.Background(), v.AppID, &v, "admin", w.dial); err != errRedisACL || len(w.writes) != 1 {
		t.Fatal("uncertain intent permitted a permission change")
	}
}

func TestRedisACLPolicyConfirmedOnlyAfterSaveAndSurvivesLaterWrites(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux directory sync")
	}
	s := redisPolicyServer(t)
	v := redisPolicyResource("docs_preview")
	file := redisPolicyWrite(t, s, v)
	w := redisPolicySuccess()
	w.before = func(step int) {
		var stored resources
		if readEncrypted(file, &stored) != nil || stored.RedisACLVerified || stored.RedisACLVersion != 0 ||
			stored.RedisACLPending != (step != 0) || stored.RedisPassword != v.RedisPassword {
			t.Fatal("improper state before command")
		}
	}
	if s.redisACL(context.Background(), v.AppID, &v, "admin", w.dial) != nil || len(w.writes) != 3 {
		t.Fatal("confirmed exchange failed")
	}
	if !v.RedisACLVerified || v.RedisACLVersion != 1 || v.RedisACLPending || !v.MySQLGrantVerified {
		t.Fatal("confirmed receipt was not retained in caller state")
	}
	for i := 0; i < 2; i++ {
		var stored resources
		if readEncrypted(file, &stored) != nil || !reflect.DeepEqual(stored, v) {
			t.Fatal("durable record lost confirmation")
		}
		raw, err := os.ReadFile(file)
		if err != nil || bytes.Contains(raw, []byte(v.RedisPassword)) || bytes.Contains(raw, []byte("redisACLVerified")) {
			t.Fatal("unprotected receipt")
		}
		if i == 0 {
			v.Applied["later"] = "migration"
			if retainApplicationSQLResources(file, v) != nil {
				t.Fatal("subsequent save failed")
			}
		}
	}
}

func TestRedisACLPolicyUncertainOutcomeBlocksAllLaterSaves(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux directory sync")
	}
	for _, kind := range []string{"setuser", "save", "eof", "retention"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			s := redisPolicyServer(t)
			v, other := redisPolicyResource("docs"), redisPolicyResource("other")
			v.RedisACLVersion, v.RedisACLVerified = 1, true
			file := redisPolicyWrite(t, s, v)
			redisPolicyWrite(t, s, other)
			w := redisPolicySuccess()
			want := 3
			switch kind {
			case "setuser":
				w.replies[1], want = "+OK\r\n+OK\r\n", 2
			case "save":
				w.replies[2] = "-ERR " + v.RedisPassword + "\r\n"
			case "eof":
				w.replies[2] = "+OK\r"
			case "retention":
				w.before = func(step int) {
					if step == 2 && os.Mkdir(file+".new", 0700) != nil {
						t.Fatal("fixture setup")
					}
				}
			}
			if err := s.redisACL(ctx, v.AppID, &v, "admin", w.dial); err != errRedisACL || len(w.writes) != want {
				t.Fatal("uncertain result accepted, retried or exposed")
			}
			var held resources
			if readEncrypted(file, &held) != nil || !held.RedisACLPending || held.RedisACLVerified ||
				held.RedisACLVersion != 0 || !reflect.DeepEqual(held, v) {
				t.Fatal("uncertainty did not invalidate earlier evidence")
			}
			for _, target := range []*resources{&v, &other} {
				if err := s.redisACL(ctx, target.AppID, target, "admin", nil); err != errRedisACL {
					t.Fatal("another operation could save an unverified global policy")
				}
			}
			if _, _, err := s.redisPreflight(ctx, "new"); err != errRedisACL {
				t.Fatal("new reservation allowed after failed global save")
			}
		})
	}
}

func TestRedisACLPolicySerializesAcrossAccounts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux directory sync")
	}
	s := redisPolicyServer(t)
	a, b := redisPolicyResource("docs"), redisPolicyResource("other")
	redisPolicyWrite(t, s, a)
	redisPolicyWrite(t, s, b)
	first, second := redisPolicySuccess(), redisPolicySuccess()
	inside := make(chan struct{})
	release := make(chan struct{})
	first.before = func(step int) {
		if step == 2 {
			close(inside)
			<-release
		}
	}
	done := make(chan error, 2)
	go func() { done <- s.redisACL(context.Background(), a.AppID, &a, "admin", first.dial) }()
	select {
	case <-inside:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("first operation did not reach SAVE")
	}
	if redisACLChanges.TryLock() {
		redisACLChanges.Unlock()
		close(release)
		t.Fatal("global SAVE was not protected")
	}
	go func() {
		done <- s.redisACL(context.Background(), b.AppID, &b, "admin", func(ctx context.Context) (io.ReadWriteCloser, error) {
			started, err := os.ReadFile(filepath.Join(s.data, "resources", "docs.enc"))
			var held resources
			if err != nil || decryptSnapshotResource(started, "docs.enc", &held) != nil || !held.RedisACLVerified {
				return nil, errors.New("missing first receipt")
			}
			return second.dial(ctx)
		})
	}()
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("concurrent confirmation failed")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent account updates did not finish")
		}
	}
}
