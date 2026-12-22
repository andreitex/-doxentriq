// This read-only probe checks the outer fixture used for engine qualification.
// It never starts engines, opens network connections, mounts storage or writes files.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

type fileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type authority struct {
	SchemaVersion  int               `json:"schemaVersion"`
	Operation      string            `json:"operation"`
	HostNamespaces map[string]string `json:"hostNamespaces"`
	HostRoot       fileIdentity      `json:"hostRoot"`
	FixtureRoot    fileIdentity      `json:"fixtureRoot"`
}

type observation struct {
	PID            int               `json:"pid"`
	UID            int               `json:"uid"`
	GID            int               `json:"gid"`
	EffectiveUID   int               `json:"effectiveUid"`
	EffectiveGID   int               `json:"effectiveGid"`
	Namespaces     map[string]string `json:"namespaces"`
	InitNamespaces map[string]string `json:"initNamespaces"`
	Root           fileIdentity      `json:"root"`
	InitRoot       fileIdentity      `json:"initRoot"`
	RootReadOnly   bool              `json:"rootReadOnly"`
	Cgroup         string            `json:"cgroup"`
	Limits         map[string]string `json:"limits"`
	LoopbackOnly   bool              `json:"loopbackOnly"`
	HostSockets    []string          `json:"hostSockets"`
	MountInfo      string            `json:"mountInfo"`
}

type report struct {
	SchemaVersion int         `json:"schemaVersion"`
	Operation     string      `json:"operation"`
	Status        string      `json:"status"`
	Observed      observation `json:"observed"`
	Error         string      `json:"error,omitempty"`
}

var namespaceNames = []string{"pid", "mnt", "net", "ipc", "uts", "cgroup"}
var operationPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Reject duplicate JSON fields, including fields nested inside namespaces or
// root identities. A subsequent decoder also rejects unknown struct fields.
func uniqueJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 8 {
			return errors.New("authority nesting exceeds limit")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		mark, composite := token.(json.Delim)
		if !composite {
			return nil
		}
		switch mark {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return errors.New("duplicate or invalid authority field")
				}
				seen[name] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
		default:
			return errors.New("unexpected authority delimiter")
		}
		_, err = d.Token()
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing authority data")
	}
	return nil
}

func parseAuthority(raw []byte) (authority, error) {
	var a authority
	if len(raw) == 0 || len(raw) > 16384 || uniqueJSON(raw) != nil {
		return a, errors.New("invalid bounded authority JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&a) != nil || a.SchemaVersion != 1 || !operationPattern.MatchString(a.Operation) {
		return a, errors.New("invalid fixture authority")
	}
	if a.HostRoot.Device == 0 || a.HostRoot.Inode == 0 || a.FixtureRoot.Device == 0 || a.FixtureRoot.Inode == 0 || a.HostRoot == a.FixtureRoot {
		return a, errors.New("fixture root must differ from host root")
	}
	if err := validNamespaces(a.HostNamespaces); err != nil {
		return a, err
	}
	return a, nil
}

func validNamespaces(names map[string]string) error {
	if len(names) != len(namespaceNames) {
		return errors.New("incomplete namespace evidence")
	}
	for _, name := range namespaceNames {
		if !regexp.MustCompile(`^` + name + `:\[[1-9][0-9]*\]$`).MatchString(names[name]) {
			return errors.New("invalid namespace identity")
		}
	}
	return nil
}

func validate(a authority, o observation) error {
	if o.PID != 1 || o.UID != 0 || o.GID != 0 || o.EffectiveUID != 0 || o.EffectiveGID != 0 {
		return errors.New("fixture must be the root init process in its own PID namespace")
	}
	if validNamespaces(o.Namespaces) != nil || validNamespaces(o.InitNamespaces) != nil {
		return errors.New("incomplete observed namespaces")
	}
	for _, name := range namespaceNames {
		if o.Namespaces[name] == a.HostNamespaces[name] || o.Namespaces[name] != o.InitNamespaces[name] {
			return fmt.Errorf("fixture %s namespace is not private", name)
		}
	}
	if o.Root != a.FixtureRoot || o.InitRoot != a.FixtureRoot || !o.RootReadOnly {
		return errors.New("fixture root or init root is not the admitted read-only directory")
	}
	if o.Cgroup != "0::/\n" {
		return errors.New("fixture cgroup is not namespace rooted")
	}
	expected := map[string]string{"memory.max": "4294967296\n", "memory.swap.max": "0\n", "pids.max": "256\n", "cpu.max": "200000 100000\n"}
	if len(o.Limits) != len(expected) {
		return errors.New("incomplete resource limits")
	}
	for name, wanted := range expected {
		if o.Limits[name] != wanted {
			return fmt.Errorf("fixture %s differs from required bound", name)
		}
	}
	if !o.LoopbackOnly || len(o.HostSockets) != 0 {
		return errors.New("fixture exposes external networking or host service sockets")
	}
	if len(o.MountInfo) == 0 || len(o.MountInfo) > 1<<20 || !strings.HasSuffix(o.MountInfo, "\n") {
		return errors.New("mount evidence unavailable")
	}
	// The parent must independently inspect the complete mount topology and
	// device allowlist. These observations alone do not qualify an engine.
	return nil
}

func main() {
	r := report{SchemaVersion: 1, Status: "failed"}
	a, o, err := collect()
	r.Operation, r.Observed = a.Operation, o
	if err == nil {
		err = validate(a, o)
	}
	if err != nil {
		r.Error = err.Error()
	} else {
		r.Status = "isolation-observed"
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		os.Exit(2)
	}
	if r.Status != "isolation-observed" {
		os.Exit(1)
	}
}
