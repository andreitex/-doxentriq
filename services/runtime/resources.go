package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

type resources struct {
	AppID                string                `json:"appId"`
	Database             string                `json:"database"`
	User                 string                `json:"user"`
	Password             string                `json:"password"`
	MySQLGrantVersion    int                   `json:"mysqlGrantVersion,omitempty"`
	MySQLGrantVerified   bool                  `json:"mysqlGrantVerified,omitempty"`
	RedisPassword        string                `json:"redisPassword"`
	RedisACLVersion      int                   `json:"redisACLVersion,omitempty"`
	RedisACLVerified     bool                  `json:"redisACLVerified,omitempty"`
	RedisACLPending      bool                  `json:"redisACLPending,omitempty"`
	RabbitPassword       string                `json:"rabbitPassword"`
	Network              string                `json:"network"`
	NetworkAssignment    *appNetworkAssignment `json:"networkAssignment,omitempty"`
	Secrets              string                `json:"secrets"`
	Schema               int                   `json:"schema"`
	Issuer               string                `json:"issuer"`
	Audience             string                `json:"audience"`
	Applied              map[string]string     `json:"applied"`
	StorageHost          string                `json:"storageHost,omitempty"`
	StorageContainer     string                `json:"storageContainer,omitempty"`
	ConnectorResourceID  string                `json:"connectorResourceId,omitempty"`
	ConnectorSecrets     string                `json:"connectorSecrets,omitempty"`
	ConnectorHostSecrets string                `json:"connectorHostSecrets,omitempty"`
}

// A reservation inventory must not mistake another app's live atomic-write
// temporary for abandoned evidence. All encrypted resource writes participate;
// unrelated connector/receipt encryption does not share this lock.
var resourceStateFiles sync.RWMutex

func randomSecret() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func vaultKey() ([]byte, error) {
	v, e := secret("BROKER_VAULT_KEY")
	if e != nil {
		return nil, e
	}
	k, e := base64.StdEncoding.DecodeString(v)
	if e != nil || len(k) != 32 {
		return nil, errors.New("Broker vault key must contain 32 bytes")
	}
	return k, nil
}
func writeEncrypted(file string, v any) error {
	resource := filepath.Base(filepath.Dir(file)) == "resources" && strings.HasSuffix(file, ".enc")
	if resource {
		resourceStateFiles.Lock()
		defer resourceStateFiles.Unlock()
	}
	k, e := vaultKey()
	if e != nil {
		return e
	}
	c, e := aes.NewCipher(k)
	if e != nil {
		return e
	}
	a, e := cipher.NewGCM(c)
	if e != nil {
		return e
	}
	nonce := make([]byte, a.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	sealed := a.Seal(nonce, nonce, b, []byte(filepath.Base(file)))
	if e = os.MkdirAll(filepath.Dir(file), 0700); e != nil {
		return e
	}
	tmp := file + ".new"
	if resource {
		// Preserve incomplete evidence. Never adopt an existing temporary or
		// replace a durable pending intent with unsynchronized ciphertext.
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = f.Write(sealed); err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	} else if e = os.WriteFile(tmp, sealed, 0600); e != nil {
		return e
	}
	return os.Rename(tmp, file)
}
func readEncrypted(file string, v any) error {
	b, e := os.ReadFile(file)
	if e != nil {
		return e
	}
	k, e := vaultKey()
	if e != nil {
		return e
	}
	c, e := aes.NewCipher(k)
	if e != nil {
		return e
	}
	a, e := cipher.NewGCM(c)
	if e != nil {
		return e
	}
	if len(b) < a.NonceSize() {
		return errors.New("Invalid encrypted resource state")
	}
	plain, e := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(filepath.Base(file)))
	if e != nil {
		return e
	}
	return json.Unmarshal(plain, v)
}

var mysqlTLSOnce sync.Once
var mysqlTLSError error

func rootTLS(file string) (*tls.Config, error) {
	b, e := os.ReadFile(file)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("Invalid internal TLS trust material")
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}
func mysqlConnection() (*sql.DB, error) {
	password, e := secret("MYSQL_PROVISIONER_PASSWORD")
	if e != nil {
		password, e = secret("MYSQL_PASSWORD")
	}
	if e != nil {
		return nil, e
	}
	return mysqlConnectionAs(env("MYSQL_USER", "provisioner"), password)
}
func mysqlConnectionAs(user, password string) (*sql.DB, error) {
	mysqlTLSOnce.Do(func() {
		cfg, e := rootTLS(os.Getenv("MYSQL_CA_FILE"))
		if e != nil {
			mysqlTLSError = e
			return
		}
		mysqlTLSError = mysql.RegisterTLSConfig("autosoft-verified", cfg)
	})
	if mysqlTLSError != nil {
		return nil, mysqlTLSError
	}
	cfg := mysql.NewConfig()
	cfg.User = user
	cfg.Passwd = password
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(env("MYSQL_HOST", "mysql"), env("MYSQL_PORT", "3306"))
	cfg.TLSConfig = "autosoft-verified"
	cfg.Timeout = 15 * time.Second
	cfg.ReadTimeout = 30 * time.Second
	cfg.WriteTimeout = 30 * time.Second
	cfg.MultiStatements = false
	cfg.ParseTime = true
	return sql.Open("mysql", cfg.FormatDSN())
}
func (s *server) provision(ctx context.Context, appID string, manifest AppManifest, preview bool) (resources, error) {
	var v resources
	if !applicationSQLResource.MatchString(appID) {
		return v, errors.New("Application database resource identity is invalid")
	}
	file := filepath.Join(s.data, "resources", appID+".enc")
	v, found, e := s.redisPreflight(ctx, appID)
	if e != nil {
		return v, e
	}
	if found {
		if _, e = validateNetworkAssignment(v.NetworkAssignment); e != nil {
			return v, e
		}
	} else {
		suffix := hashBytes([]byte(appID))[:24]
		v = resources{AppID: appID, Database: "app_" + suffix, User: "app_" + suffix, Password: randomSecret(), MySQLGrantVersion: mysqlGrantPolicyVersion, RedisPassword: randomSecret(), RabbitPassword: randomSecret(), Network: "autosoft_app_" + suffix, Secrets: filepath.Join(s.data, "secrets", appID), Schema: 1, Applied: map[string]string{}}
	}
	if !applicationSQLPassword.MatchString(v.Password) {
		return v, errors.New("Stored application database credential format is invalid")
	}
	admin, e := redisProvisioner()
	if e != nil || !redisAccount(appID, v) || admin == v.RedisPassword || ctx.Err() != nil {
		return v, errRedisACL
	}
	if !found {
		// Reserve a conflict-free subnet and retain the account/password intent
		// together before any Docker or SQL creation.
		if e = s.reserveAppNetwork(ctx, &v, func() error { return retainApplicationSQLResources(file, v) }); e != nil {
			return v, e
		}
	}
	if e = s.ensureAssignedAppNetwork(ctx, &v, func() error { return retainApplicationSQLResources(file, v) }); e != nil {
		return v, e
	}
	db, e := mysqlConnection()
	if e != nil {
		return v, e
	}
	defer db.Close()
	account := applicationSQLAccount{ResourceID: appID, Database: v.Database, User: v.User, Password: v.Password, Version: v.MySQLGrantVersion, Verified: v.MySQLGrantVerified}
	if e = ensureApplicationSQLGrants(ctx, db, account, func() (*sql.DB, error) {
		return mysqlConnectionAs(v.User, v.Password)
	}, func() error {
		v.MySQLGrantVersion = mysqlGrantPolicyVersion
		v.MySQLGrantVerified = true
		return retainApplicationSQLResources(file, v)
	}); e != nil {
		return v, e
	}
	if e = s.redisACL(ctx, appID, &v, admin, dialRedis); e != nil {
		return v, e
	}
	if e = s.rabbitScope(ctx, v); e != nil {
		return v, e
	}
	{
		issuer, audience, jwks, e := s.appIdentity(ctx, manifest, preview)
		if e != nil {
			return v, e
		}
		v.Issuer = issuer
		v.Audience = audience
		if e = os.MkdirAll(v.Secrets, 0700); e != nil {
			return v, e
		}
		if e = atomicTLSFile(filepath.Join(v.Secrets, "jwks.json"), jwks); e != nil {
			return v, e
		}
	}
	if len(manifest.Storage) == 1 {
		storageName := manifest.Storage[0].Name
		if preview {
			storageName = "preview-" + storageName
		}
		host, container, e := s.quotaStorage(ctx, manifest.ID, storageName, manifest.Storage[0].MaxMB)
		if e != nil {
			return v, e
		}
		v.StorageHost = host
		v.StorageContainer = container
	}
	if e = os.MkdirAll(v.Secrets, 0700); e != nil {
		return v, e
	}
	secrets := map[string]string{"mysql-password": v.Password, "redis-password": v.RedisPassword, "rabbitmq-password": v.RabbitPassword}
	for name, value := range secrets {
		file := filepath.Join(v.Secrets, name)
		if e = os.WriteFile(file, []byte(value), 0400); e != nil {
			return v, e
		}
	}
	ca, e := os.ReadFile(os.Getenv("MYSQL_CA_FILE"))
	if e != nil {
		return v, e
	}
	if e = os.WriteFile(filepath.Join(v.Secrets, "ca.crt"), ca, 0400); e != nil {
		return v, e
	}
	if e = issueAppTLS(v.Secrets, v.AppID); e != nil {
		return v, e
	}
	if e = ownership(v.Secrets); e != nil {
		return v, e
	}
	if e = retainApplicationSQLResources(file, v); e != nil {
		return v, e
	}
	return v, nil
}
func regexpDockerID(value string) bool {
	if len(value) < 12 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

var errRedisACL = errors.New("Scoped Redis ACL provisioning failed")

const redisACLVersion = 1

// ACL SAVE writes all users. One broker owns this Redis instance. Serialize
// updates across apps and stop on any outstanding SETUSER or SAVE outcome.
// Never hold resourceStateFiles while dialing or retaining an encrypted file.
var redisACLChanges sync.Mutex

func redisAccount(id string, v resources) bool {
	return v.AppID == id && applicationSQLNames(id, v.Database, v.User) == nil &&
		applicationSQLPassword.MatchString(v.RedisPassword) && v.RedisPassword != strings.Repeat("0", 64) &&
		!v.RedisACLPending && ((v.RedisACLVersion == 0 && !v.RedisACLVerified) ||
		(v.RedisACLVersion == redisACLVersion && v.RedisACLVerified))
}

func (s *server) redisPreflight(ctx context.Context, id string) (resources, bool, error) {
	redisACLChanges.Lock()
	defer redisACLChanges.Unlock()
	return s.redisInventory(ctx, id)
}

// Call under redisACLChanges. A reservation without a verified version is
// not proof. A failed operation in any account blocks later global saves.
func (s *server) redisInventory(ctx context.Context, id string) (resources, bool, error) {
	resourceStateFiles.RLock()
	defer resourceStateFiles.RUnlock()
	dir := filepath.Join(s.data, "resources")
	if ctx.Err() != nil || !applicationSQLResource.MatchString(id) || withdrawalAncestors(s.data, dir, false) != nil {
		return resources{}, false, errRedisACL
	}
	f, e := os.Open(dir)
	if os.IsNotExist(e) {
		return resources{}, false, nil
	}
	if e != nil {
		return resources{}, false, errRedisACL
	}
	entries, e := f.ReadDir(513)
	_ = f.Close()
	if (e != nil && e != io.EOF) || len(entries) > 512 {
		return resources{}, false, errRedisACL
	}
	var current resources
	users, passwords := map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		resource, ok := strings.CutSuffix(name, ".enc")
		if !ok || !applicationSQLResource.MatchString(resource) || ctx.Err() != nil {
			return resources{}, false, errRedisACL
		}
		raw, e := snapshotFile(s, filepath.Join(dir, name), 1<<20)
		var v resources
		if e != nil || decryptSnapshotResource(raw, name, &v) != nil || !redisAccount(resource, v) ||
			users[v.User] || passwords[v.RedisPassword] {
			return resources{}, false, errRedisACL
		}
		users[v.User], passwords[v.RedisPassword] = true, true
		if resource == id {
			current = v
		}
	}
	if current.AppID == "" && len(entries) == 512 {
		return resources{}, false, errRedisACL
	}
	return current, current.AppID != "", nil
}

func redisProvisioner() (string, error) {
	name := "REDIS_ADMIN_PASSWORD"
	if os.Getenv(name) == "" && os.Getenv(name+"_FILE") == "" {
		name = "REDIS_PASSWORD"
	}
	password, e := secret(name)
	if e != nil || password == "" || strings.TrimSpace(password) != password || env("REDIS_USER", "provisioner") != "provisioner" {
		return "", errRedisACL
	}
	return password, nil
}

func dialRedis(ctx context.Context) (io.ReadWriteCloser, error) {
	cfg, e := rootTLS(os.Getenv("REDIS_CA_FILE"))
	if e != nil {
		return nil, errRedisACL
	}
	cfg.ServerName = "redis"
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: cfg}
	conn, e := dialer.DialContext(ctx, "tcp", "redis:6379")
	if e != nil {
		return nil, errRedisACL
	}
	if e = conn.SetDeadline(time.Now().Add(20 * time.Second)); e != nil {
		_ = conn.Close()
		return nil, errRedisACL
	}
	return conn, nil
}

func (s *server) redisACL(ctx context.Context, id string, v *resources, password string,
	dial func(context.Context) (io.ReadWriteCloser, error)) error {
	if v == nil || !redisAccount(id, *v) || password == "" || strings.TrimSpace(password) != password || password == v.RedisPassword {
		return errRedisACL
	}
	redisACLChanges.Lock()
	defer redisACLChanges.Unlock()
	current, found, e := s.redisInventory(ctx, id)
	if e != nil || !found || !reflect.DeepEqual(current, *v) || ctx.Err() != nil {
		return errRedisACL
	}
	conn, e := dial(ctx)
	if e != nil {
		return errRedisACL
	}
	defer conn.Close()
	file := filepath.Join(s.data, "resources", id+".enc")
	matches := func(expected resources) bool {
		raw, e := snapshotFile(s, file, 1<<20)
		var observed resources
		return e == nil && decryptSnapshotResource(raw, filepath.Base(file), &observed) == nil &&
			reflect.DeepEqual(expected, observed)
	}
	retain := func(next resources) error {
		if !matches(*v) || retainApplicationSQLResources(file, next) != nil || !matches(next) {
			return errRedisACL
		}
		*v = next
		return nil
	}
	// AUTH is read-only. Before the first possible change, invalidate even
	// an older verified receipt. On uncertainty keep the pending record.
	e = exchangeRedisACL(ctx, conn, current, "provisioner", password, func() error {
		pending := current
		pending.RedisACLPending = true
		pending.RedisACLVersion, pending.RedisACLVerified = 0, false
		return retain(pending)
	})
	if e != nil {
		return errRedisACL
	}
	// Confirms the exact command sequence only. A host-side policy check
	// must independently match the actual saved file before any restart.
	confirmed := current
	confirmed.RedisACLPending = false
	confirmed.RedisACLVersion, confirmed.RedisACLVerified = redisACLVersion, true
	return retain(confirmed)
}

// The connection is private to this exchange. Never replay a command or
// expose request, response or transport details on an uncertain outcome.
func exchangeRedisACL(ctx context.Context, conn io.ReadWriter, v resources, username, password string, pending func() error) error {
	send := func(parts ...string) error {
		if ctx.Err() != nil {
			return errRedisACL
		}
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(parts))
		for _, p := range parts {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(p), p)
		}
		if n, err := io.WriteString(conn, b.String()); err != nil || n != b.Len() {
			return errRedisACL
		}
		// One outstanding command, one exact RESP simple string. Read up to
		// one extra byte so a buffered second reply cannot satisfy a later step.
		const ok = "+OK\r\n"
		var reply [len(ok) + 1]byte
		for off := 0; off < len(ok); {
			n, err := conn.Read(reply[off:])
			if err != nil || n <= 0 || n > len(ok)-off || string(reply[off:off+n]) != ok[off:off+n] {
				return errRedisACL
			}
			off += n
		}
		return nil
	}
	if e := send("AUTH", username, password); e != nil {
		return e
	}
	if ctx.Err() != nil || pending() != nil {
		return errRedisACL
	}
	// Key patterns alone do not prevent commands such as SCAN from
	// enumerating other namespaces. Permit only named cache and channel
	// operations, resetting any inherited channel permissions as well.
	if e := send("ACL", "SETUSER", v.User, "reset", "on", ">"+v.RedisPassword,
		"~app:"+v.AppID+":*", "resetchannels", "&app:"+v.AppID+":*",
		"+ping", "+hello", "+quit", "+client|setinfo", "+client|setname",
		"+get", "+set", "+del", "+publish", "+subscribe", "+unsubscribe"); e != nil {
		return e
	}
	return send("ACL", "SAVE")
}

func internalClient(caFile string) (*http.Client, error) {
	cfg, e := rootTLS(caFile)
	if e != nil {
		return nil, e
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}, nil
}
func (s *server) rabbitScope(ctx context.Context, v resources) error {
	client, e := internalClient(os.Getenv("RABBITMQ_CA_FILE"))
	if e != nil {
		return e
	}
	password, e := secret("RABBITMQ_ADMIN_PASSWORD")
	if e != nil {
		return e
	}
	base := env("RABBITMQ_MANAGEMENT_URL", "https://rabbitmq:15671")
	for _, operation := range []struct {
		Path string
		Body any
	}{{"/api/vhosts/" + url.PathEscape(v.Database), map[string]any{}}, {"/api/users/" + v.User, map[string]any{"password": v.RabbitPassword, "tags": ""}}, {"/api/permissions/" + url.PathEscape(v.Database) + "/" + v.User, map[string]string{"configure": "^app\\..*", "write": "^app\\..*", "read": "^app\\..*"}}} {
		b, _ := json.Marshal(operation.Body)
		request, e := http.NewRequestWithContext(ctx, "PUT", base+operation.Path, bytes.NewReader(b))
		if e != nil {
			return e
		}
		request.SetBasicAuth(env("RABBITMQ_ADMIN_USER", "provisioner"), password)
		request.Header.Set("Content-Type", "application/json")
		response, e := client.Do(request)
		if e != nil {
			return e
		}
		_ = response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode > 299 {
			return errors.New("Scoped RabbitMQ provisioning failed")
		}
	}
	return nil
}
func (s *server) rehearse(ctx context.Context, v resources, migrations []Migration) error {
	return s.applyMigrations(ctx, &v, migrations)
}

func (s *server) quotaStorage(ctx context.Context, appID, name string, size int) (string, string, error) {
	if !identity.MatchString(appID) || !identity.MatchString(name) || size < 1 || size > 32768 {
		return "", "", errors.New("Invalid storage quota request")
	}
	token, e := secret("QUOTA_HELPER_TOKEN")
	if e != nil {
		return "", "", e
	}
	client := caddyClient(env("QUOTA_HELPER_SOCKET_FILE", "/run/autosoft/quota.sock"))
	body, _ := json.Marshal(map[string]any{"appId": appID, "name": name, "sizeMb": size})
	request, _ := http.NewRequestWithContext(ctx, "POST", "http://localhost/v1/storage", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, e := client.Do(request)
	if e != nil {
		return "", "", errors.New("Host storage quota enforcement is unavailable")
	}
	defer response.Body.Close()
	var result struct {
		Host      string `json:"hostPath"`
		Container string `json:"containerPath"`
		Enforced  bool   `json:"quotaEnforced"`
		Size      int    `json:"sizeMb"`
	}
	if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result) != nil || !result.Enforced || result.Size != size || result.Host != filepath.Join(s.hostRuntime, "storage", appID, name) || result.Container != filepath.Join(s.data, "storage", appID, name) {
		return "", "", errors.New("Host helper did not verify the exact scoped hard quota")
	}
	return result.Host, result.Container, nil
}
func (s *server) applyMigrations(ctx context.Context, v *resources, migrations []Migration) error {
	db, e := mysqlConnection()
	if e != nil {
		return e
	}
	defer db.Close()
	conn, e := db.Conn(ctx)
	if e != nil {
		return e
	}
	defer conn.Close()
	if _, e = conn.ExecContext(ctx, "USE `"+v.Database+"`"); e != nil {
		return e
	}
	if _, e = conn.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS _autosoft_migrations (id VARCHAR(80) PRIMARY KEY, checksum CHAR(64) NOT NULL, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP) ENCRYPTION='Y'"); e != nil {
		return e
	}
	for _, m := range migrations {
		var checksum string
		e = conn.QueryRowContext(ctx, "SELECT checksum FROM _autosoft_migrations WHERE id=?", m.ID).Scan(&checksum)
		if e == nil {
			if checksum != m.Checksum {
				return errors.New("An applied migration was changed; create a new migration instead")
			}
			continue
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if e = validateSQL(m.SQL); e != nil {
			return e
		}
		for _, statement := range strings.Split(m.SQL, ";") {
			statement = strings.TrimSpace(statement)
			if statement != "" {
				if _, e = conn.ExecContext(ctx, statement); e != nil {
					return fmt.Errorf("Additive migration %s failed; partial MySQL DDL retained for inspection: %w", m.ID, e)
				}
			}
		}
		if _, e = conn.ExecContext(ctx, "INSERT INTO _autosoft_migrations (id,checksum) VALUES (?,?)", m.ID, m.Checksum); e != nil {
			return e
		}
		v.Applied[m.ID] = m.Checksum
	}
	return retainApplicationSQLResources(filepath.Join(s.data, "resources", v.AppID+".enc"), *v)
}
func (s *server) appIdentity(ctx context.Context, m AppManifest, preview bool) (string, string, []byte, error) {
	realm := "app-" + hashBytes([]byte(m.ID))[:24]
	if preview {
		realm += "-preview"
	}
	unlock := s.lock("identity-" + realm)
	defer unlock()
	audience := "app-" + m.ID
	issuer := strings.TrimRight(env("AUTH_ORIGIN", ""), "/") + "/realms/" + realm
	origin := "https://" + m.Slug + "." + s.appsHost()
	if preview {
		origin = "https://preview-" + m.Slug + "." + s.appsHost()
	}
	policy, e := s.identityPolicy(m, realm, issuer, origin)
	if e != nil {
		return "", "", nil, e
	}
	client, e := internalClient(os.Getenv("KEYCLOAK_CA_FILE"))
	if e != nil {
		return "", "", nil, e
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	base := env("KEYCLOAK_INTERNAL_URL", "https://keycloak:8443")
	if parsed, err := url.Parse(base); err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", nil, errors.New("Identity provisioning requires an authenticated HTTPS authority")
	}
	clientSecret, e := secret("KEYCLOAK_CLIENT_SECRET")
	if e != nil {
		return "", "", nil, e
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {env("KEYCLOAK_CLIENT_ID", "autosoft-provisioner")}, "client_secret": {clientSecret}}
	tokenRealm := env("KEYCLOAK_PROVISIONER_REALM", "master")
	request, _ := http.NewRequestWithContext(ctx, "POST", base+"/realms/"+tokenRealm+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, e := client.Do(request)
	if e != nil {
		return "", "", nil, e
	}
	defer response.Body.Close()
	var tokens struct {
		Token string `json:"access_token"`
	}
	if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&tokens) != nil || tokens.Token == "" {
		return "", "", nil, errors.New("Trusted identity provisioner unavailable")
	}
	// Compare an existing realm before creating any broker client. A stale or
	// unowned realm never receives automatic access-policy changes.
	if _, e = ownedIdentityRealm(ctx, client, base, tokens.Token, realm, m.ID, policy.Hash, true); e != nil {
		return "", "", nil, e
	}
	roles := []map[string]string{}
	for _, permission := range m.Permissions {
		roles = append(roles, map[string]string{"name": permission})
	}
	// App invitations deliberately do not attest email ownership. Keep that
	// claim false without forcing an unavailable SMTP verification step.
	body := map[string]any{"realm": realm, "enabled": true, "registrationAllowed": false, "resetPasswordAllowed": true, "sslRequired": "all", "bruteForceProtected": true, "verifyEmail": false}
	mappers := func(aud string) []map[string]any {
		return []map[string]any{{"name": "app-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper", "config": map[string]string{"included.client.audience": aud, "access.token.claim": "true"}}, {"name": "app-identity", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper", "config": map[string]string{"claim.name": "app_id", "claim.value": m.ID, "jsonType.label": "String", "access.token.claim": "true", "id.token.claim": "true"}}, {"name": "app-subject", "protocol": "openid-connect", "protocolMapper": "oidc-sub-mapper", "config": map[string]string{"access.token.claim": "true", "introspection.token.claim": "true"}}}
	}
	appClient := map[string]any{"clientId": audience, "protocol": "openid-connect", "enabled": true, "publicClient": true, "standardFlowEnabled": true, "directAccessGrantsEnabled": false, "fullScopeAllowed": true, "redirectUris": []string{origin + "/auth/callback", origin + "/"}, "webOrigins": []string{origin}, "attributes": map[string]string{"pkce.code.challenge.method": "S256"}, "defaultClientScopes": []string{"roles", "profile", "email"}, "protocolMappers": mappers(audience)}
	mcpClient := map[string]any{"clientId": m.ID + ":mcp", "protocol": "openid-connect", "enabled": true, "publicClient": true, "standardFlowEnabled": true, "directAccessGrantsEnabled": false, "fullScopeAllowed": true, "redirectUris": []string{origin + "/auth/callback"}, "webOrigins": []string{origin}, "attributes": map[string]string{"pkce.code.challenge.method": "S256"}, "defaultClientScopes": []string{"roles", "profile", "email"}, "optionalClientScopes": []string{"dms.read", "dms.search"}, "protocolMappers": mappers(m.ID + ":mcp")}
	body["clients"] = []map[string]any{appClient, mcpClient}
	body["attributes"] = identityMarkers(m.ID, realm, policy.Hash)
	body["roles"] = map[string]any{"client": map[string]any{audience: roles}}
	body["clientScopes"] = appIdentityScopes(audience)
	if m.Auth == "sso" {
		brokerID := "platform-broker-" + realm
		brokerSecret := policy.BrokerSecret
		brokerRedirect := strings.TrimRight(env("AUTH_ORIGIN", ""), "/") + "/realms/" + realm + "/broker/company/endpoint"
		platformClient := map[string]any{"clientId": brokerID, "protocol": "openid-connect", "secret": brokerSecret, "enabled": true, "publicClient": false, "standardFlowEnabled": true, "directAccessGrantsEnabled": false, "redirectUris": []string{brokerRedirect}, "defaultClientScopes": []string{"profile", "email"}, "optionalClientScopes": []string{}, "attributes": identityMarkers(m.ID, realm, policy.Hash)}
		platformToken, e := platformIdentityToken(ctx, client, base)
		if e != nil {
			return "", "", nil, e
		}
		if e = createOwnedIdentityBroker(ctx, client, base, platformToken, platformClient, m.ID, realm, policy.Hash, brokerID, brokerRedirect, brokerSecret); e != nil {
			return "", "", nil, e
		}
		body["identityProviders"] = []map[string]any{{"alias": "company", "providerId": "keycloak-oidc", "enabled": true, "trustEmail": true, "storeToken": false, "addReadTokenRoleOnCreate": false, "config": map[string]string{"clientId": brokerID, "clientSecret": brokerSecret, "issuer": strings.TrimRight(env("AUTH_ORIGIN", ""), "/") + "/realms/platform", "validateSignature": "true", "authorizationUrl": strings.TrimRight(env("AUTH_ORIGIN", ""), "/") + "/realms/platform/protocol/openid-connect/auth", "tokenUrl": base + "/realms/platform/protocol/openid-connect/token", "userInfoUrl": base + "/realms/platform/protocol/openid-connect/userinfo", "jwksUrl": base + "/realms/platform/protocol/openid-connect/certs", "useJwksUrl": "true", "defaultScope": "openid profile email", "syncMode": "IMPORT"}}}
		body["registrationAllowed"] = false
	}
	if e = createOwnedIdentityRealm(ctx, client, base, tokens.Token, body, realm, m.ID, policy.Hash); e != nil {
		return "", "", nil, e
	}
	resourceID := m.ID
	if preview {
		resourceID += "_preview"
	}
	bundle, e := fetchAppJWKS(ctx, client, base, realm, m.ID, resourceID, issuer)
	if e != nil {
		return "", "", nil, e
	}
	jwks, e := json.Marshal(bundle)
	return issuer, audience, jwks, e
}

func platformIdentityToken(ctx context.Context, client *http.Client, base string) (string, error) {
	secret, e := secret("KEYCLOAK_PLATFORM_CLIENT_SECRET")
	if e != nil {
		return "", e
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {env("KEYCLOAK_PLATFORM_CLIENT_ID", "platform-provisioner")}, "client_secret": {secret}}
	request, _ := http.NewRequestWithContext(ctx, "POST", base+"/realms/platform/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, e := client.Do(request)
	if e != nil {
		return "", e
	}
	defer response.Body.Close()
	var result struct {
		Token string `json:"access_token"`
	}
	if response.StatusCode != 200 || json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result) != nil || result.Token == "" {
		return "", errors.New("Platform broker-client provisioning is unavailable")
	}
	return result.Token, nil
}
