package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Responses are released one command at a time. Faults can include synthetic
// secret text that must not escape through a broker error.
type redisACLWire struct {
	replies [3]string
	writes  []string
	reads   [3]int
	chunk   int
	faultAt int
	fault   string
}

func (w *redisACLWire) Write(p []byte) (int, error) {
	step := len(w.writes)
	w.writes = append(w.writes, string(p))
	if step >= len(w.replies) || (step > 0 && w.replies[step-1] != "") {
		return 0, errors.New("unexpected command")
	}
	if step == w.faultAt {
		switch w.fault {
		case "short":
			return len(p) - 1, nil
		case "zero":
			return 0, nil
		case "partial-error":
			return len(p) - 1, errors.New("synthetic transport detail: " + string(p))
		case "full-error":
			return len(p), errors.New("synthetic transport detail: " + string(p))
		}
	}
	return len(p), nil
}

func (w *redisACLWire) Read(p []byte) (int, error) {
	step := len(w.writes) - 1
	w.reads[step]++
	if w.reads[step] > 6 {
		panic("unbounded Redis reply read")
	}
	if step == w.faultAt {
		switch w.fault {
		case "stall":
			return 0, nil
		case "read-error":
			return 0, errors.New("synthetic transport detail: app-password")
		case "partial-eof":
			return copy(p, "+OK"), io.EOF
		case "full-eof":
			return copy(p, "+OK\r\n"), io.EOF
		}
	}
	if w.replies[step] == "" {
		return 0, io.EOF
	}
	if w.chunk > 0 && len(p) > w.chunk {
		p = p[:w.chunk]
	}
	n := copy(p, w.replies[step])
	w.replies[step] = w.replies[step][n:]
	return n, nil
}

func (w *redisACLWire) provision() error {
	v := resources{AppID: "notes", User: "app_notes", RedisPassword: "app-password"}
	return sendRedisACL(w, v, "provisioner", "test-admin")
}

func TestRedisACLExactFragmentedReplies(t *testing.T) {
	const ok = "+OK\r\n"
	want := []string{
		"*3\r\n$4\r\nAUTH\r\n$11\r\nprovisioner\r\n$10\r\ntest-admin\r\n",
		"*20\r\n$3\r\nACL\r\n$7\r\nSETUSER\r\n$9\r\napp_notes\r\n$5\r\nreset\r\n$2\r\non\r\n" +
			"$13\r\n>app-password\r\n$12\r\n~app:notes:*\r\n$13\r\nresetchannels\r\n$12\r\n&app:notes:*\r\n" +
			"$5\r\n+ping\r\n$6\r\n+hello\r\n$5\r\n+quit\r\n$15\r\n+client|setinfo\r\n$15\r\n+client|setname\r\n" +
			"$4\r\n+get\r\n$4\r\n+set\r\n$4\r\n+del\r\n$8\r\n+publish\r\n$10\r\n+subscribe\r\n$12\r\n+unsubscribe\r\n",
		"*2\r\n$3\r\nACL\r\n$4\r\nSAVE\r\n",
	}
	for chunk := 1; chunk <= len(ok); chunk++ {
		w := &redisACLWire{replies: [3]string{ok, ok, ok}, chunk: chunk}
		if err := w.provision(); err != nil || len(w.writes) != len(want) {
			t.Fatalf("fragment size %d did not complete the exact command sequence", chunk)
		}
		for i, command := range want {
			if w.writes[i] != command || w.replies[i] != "" {
				t.Fatalf("fragment size %d: unexpected request or incomplete reply at step %d", chunk, i)
			}
		}
	}
}

func TestRedisACLPreviewScopeAndCommandAllowlist(t *testing.T) {
	const ok = "+OK\r\n"
	w := &redisACLWire{replies: [3]string{ok, ok, ok}}
	v := resources{AppID: "notes_preview", User: "app_preview", RedisPassword: "app-password"}
	if err := sendRedisACL(w, v, "provisioner", "test-admin"); err != nil || len(w.writes) != 3 {
		t.Fatal("preview account setup did not complete")
	}
	// Inspect every rule after the account password. Adding a group, lookup
	// command or wildcard would grant access outside the preview contract.
	frame := strings.Split(w.writes[1], "\r\n")
	want := []string{
		"~app:notes_preview:*", "resetchannels", "&app:notes_preview:*",
		"+ping", "+hello", "+quit", "+client|setinfo", "+client|setname",
		"+get", "+set", "+del", "+publish", "+subscribe", "+unsubscribe",
	}
	if len(frame) != 14+2*len(want) || frame[8] != "reset" || frame[10] != "on" {
		t.Fatal("preview account must reset all earlier permissions")
	}
	for i, rule := range want {
		if frame[14+2*i] != rule {
			t.Fatalf("unexpected preview ACL rule at position %d", i)
		}
	}
}

func (w *redisACLWire) requireStop(t *testing.T, step int) {
	t.Helper()
	if err := w.provision(); err != errRedisACL || err.Error() != "Scoped Redis ACL provisioning failed" {
		t.Fatal("expected a sanitized Redis provisioning failure")
	}
	if len(w.writes) != step+1 {
		t.Fatalf("expected exactly %d writes before stopping", step+1)
	}
}

func TestRedisACLRejectsInvalidPartialOversizedAndExtraReplies(t *testing.T) {
	const ok = "+OK\r\n"
	for step := 0; step < 3; step++ {
		for name, reply := range map[string]string{
			"empty": "", "partial": "+", "truncated": "+OK\r", "lf": "+OK\n",
			"wrong-case": "+ok\r\n", "other-status": "+PONG\r\n", "error": "-ERR app-password\r\n",
			"bulk": "$2\r\nOK\r\n", "extra-byte": ok + "x", "extra-reply": ok + ok,
			"oversized": "+OK" + strings.Repeat("x", 8192) + "\r\n",
		} {
			t.Run(fmt.Sprintf("%d/%s", step, name), func(t *testing.T) {
				// Split after the CR so any extra data arrives with the LF.
				w := &redisACLWire{replies: [3]string{ok, ok, ok}, chunk: 4}
				w.replies[step] = reply
				w.requireStop(t, step)
			})
		}
	}
}

func TestRedisACLTransportFailuresNeverReplay(t *testing.T) {
	const ok = "+OK\r\n"
	for step := 0; step < 3; step++ {
		for _, fault := range []string{"short", "zero", "partial-error", "full-error", "stall", "read-error", "partial-eof", "full-eof"} {
			t.Run(fmt.Sprintf("%d/%s", step, fault), func(t *testing.T) {
				w := &redisACLWire{replies: [3]string{ok, ok, ok}, faultAt: step, fault: fault}
				w.requireStop(t, step)
				want := 1
				switch fault {
				case "short", "zero", "partial-error", "full-error":
					want = 0
				}
				if w.reads[step] != want {
					t.Fatalf("expected exactly %d reads after the final write", want)
				}
			})
		}
	}
}
