// Runtime probe runs only inside an explicitly created acceptance-test container.
// It has no network client, subprocesses, credentials or command-line options.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type identity struct {
	PID             int               `json:"pid"`
	UID             int               `json:"uid"`
	GID             int               `json:"gid"`
	EffectiveUID    int               `json:"effectiveUid"`
	EffectiveGID    int               `json:"effectiveGid"`
	KernelUIDs      []int             `json:"kernelUids"`
	KernelGIDs      []int             `json:"kernelGids"`
	Groups          []int             `json:"groups"`
	NoNewPrivileges string            `json:"noNewPrivileges"`
	Capabilities    map[string]string `json:"capabilities"`
}

type report struct {
	SchemaVersion int      `json:"schemaVersion"`
	Status        string   `json:"status"`
	Process       identity `json:"process"`
	RootReadOnly  bool     `json:"rootReadOnly"`
	LoopbackOnly  bool     `json:"loopbackOnly"`
	Errors        []string `json:"errors"`
}

// A malformed or truncated proc file cannot produce passing evidence.
func procStatus(raw []byte) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > 65536 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("invalid process status length")
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return nil, errors.New("invalid process status field")
		}
		if _, present := values[key]; present {
			return nil, errors.New("duplicate process status field")
		}
		values[key] = strings.TrimSpace(value)
	}
	return values, nil
}

func validateIdentity(p identity) error {
	if p.PID != 1 || p.UID != 65534 || p.GID != 65534 || p.EffectiveUID != 65534 || p.EffectiveGID != 65534 || len(p.Groups) != 0 || p.NoNewPrivileges != "1" {
		return errors.New("unexpected process identity")
	}
	for _, ids := range [][]int{p.KernelUIDs, p.KernelGIDs} {
		if len(ids) != 4 {
			return errors.New("incomplete kernel identity evidence")
		}
		for _, id := range ids {
			if id != 65534 {
				return errors.New("unexpected saved or filesystem identity")
			}
		}
	}
	if len(p.Capabilities) != 5 {
		return errors.New("incomplete capability evidence")
	}
	for _, field := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		value, present := p.Capabilities[field]
		if !present || len(value) != 16 {
			return errors.New("invalid capability evidence")
		}
		bits, err := strconv.ParseUint(value, 16, 64)
		if err != nil || bits != 0 {
			return errors.New("process has capabilities")
		}
	}
	return nil
}

func readBounded(path string, maximum int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return nil, errors.New("bounded file read failed")
	}
	return data, nil
}

func currentIdentity() (identity, error) {
	p := identity{PID: os.Getpid(), UID: os.Getuid(), GID: os.Getgid(), EffectiveUID: os.Geteuid(), EffectiveGID: os.Getegid(), Capabilities: map[string]string{}}
	groups, err := os.Getgroups()
	if err != nil {
		return p, err
	}
	p.Groups = append([]int{}, groups...)
	raw, err := readBounded("/proc/self/status", 65536)
	if err != nil {
		return p, err
	}
	fields, err := procStatus(raw)
	if err != nil {
		return p, err
	}
	p.NoNewPrivileges = fields["NoNewPrivs"]
	for _, pair := range []struct {
		field string
		ids   *[]int
	}{{"Uid", &p.KernelUIDs}, {"Gid", &p.KernelGIDs}} {
		for _, value := range strings.Fields(fields[pair.field]) {
			id, err := strconv.Atoi(value)
			if err != nil {
				return p, errors.New("invalid kernel identity evidence")
			}
			*pair.ids = append(*pair.ids, id)
		}
	}
	for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		p.Capabilities[key] = fields[key]
	}
	return p, validateIdentity(p)
}

func onlyLoopback(interfaces []net.Interface, addresses func(net.Interface) ([]net.Addr, error)) error {
	if len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagLoopback == 0 {
		return errors.New("unexpected network interface")
	}
	all, err := addresses(interfaces[0])
	if err != nil {
		return errors.New("network addresses unavailable")
	}
	for _, address := range all {
		ip, _, err := net.ParseCIDR(address.String())
		if err != nil || !ip.IsLoopback() {
			return errors.New("non-loopback address")
		}
	}
	return nil
}

func rootReadOnly() bool {
	// The admitted rootfs contains this empty directory with write permission
	// for the probe user. It must not be a separate writable volume or tmpfs.
	info, err := os.Lstat("/readonly-check")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0777 {
		return false
	}
	// This fixed path is inside the owned container root. A success is a failed
	// test, and the empty file stays in that container's retained test state.
	f, err := os.OpenFile("/readonly-check/probe", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		_ = f.Close()
		return false
	}
	// EACCES from an unprivileged user is insufficient evidence of a read-only
	// mount. Require the filesystem's explicit read-only error.
	return errors.Is(err, syscall.EROFS)
}

func probe() report {
	r := report{SchemaVersion: 1, Status: "failed", Errors: []string{}}
	if runtime.GOOS != "linux" || len(os.Args) != 1 {
		r.Errors = append(r.Errors, "probe requires Linux and no arguments")
		return r
	}
	p, err := currentIdentity()
	r.Process = p
	if err != nil {
		r.Errors = append(r.Errors, "process isolation check failed")
		// In particular, never attempt the filesystem check in a host shell.
		return r
	}
	r.RootReadOnly = rootReadOnly()
	if !r.RootReadOnly {
		r.Errors = append(r.Errors, "read-only root check failed")
	}
	interfaces, err := net.Interfaces()
	if err == nil {
		err = onlyLoopback(interfaces, func(i net.Interface) ([]net.Addr, error) { return i.Addrs() })
	}
	r.LoopbackOnly = err == nil
	if !r.LoopbackOnly {
		r.Errors = append(r.Errors, "network isolation check failed")
	}
	if len(r.Errors) == 0 {
		r.Status = "passed"
	}
	return r
}

func main() {
	r := probe()
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, "probe evidence could not be written")
		os.Exit(2)
	}
	if r.Status != "passed" {
		os.Exit(1)
	}
}
