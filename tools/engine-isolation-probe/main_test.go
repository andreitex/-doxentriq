package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func fixture(t *testing.T) (authority, observation) {
	t.Helper()
	a := authority{SchemaVersion: 1, Operation: strings.Repeat("a", 32), HostRoot: fileIdentity{Device: 1, Inode: 2}, FixtureRoot: fileIdentity{Device: 1, Inode: 12345}, HostNamespaces: map[string]string{}}
	o := observation{PID: 1, Namespaces: map[string]string{}, InitNamespaces: map[string]string{}, Root: a.FixtureRoot, InitRoot: a.FixtureRoot, RootReadOnly: true, Cgroup: "0::/\n", LoopbackOnly: true, HostSockets: []string{}, MountInfo: "31 1 0:27 / / ro - tmpfs fixture ro\n", Limits: map[string]string{"memory.max": "4294967296\n", "memory.swap.max": "0\n", "pids.max": "256\n", "cpu.max": "200000 100000\n"}}
	for i, name := range namespaceNames {
		a.HostNamespaces[name] = fmt.Sprintf("%s:[%d]", name, 100+i)
		o.Namespaces[name] = fmt.Sprintf("%s:[%d]", name, 200+i)
		o.InitNamespaces[name] = o.Namespaces[name]
	}
	return a, o
}

func TestAuthorityRejectsAmbiguousOrUnboundedInput(t *testing.T) {
	a, _ := fixture(t)
	good, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAuthority(good); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"duplicate top field":    strings.Replace(string(good), `"schemaVersion":1`, `"schemaVersion":1,"schemaVersion":1`, 1),
		"duplicate nested field": strings.Replace(string(good), `"device":1`, `"device":1,"device":1`, 1),
		"duplicate namespace":    strings.Replace(string(good), `"pid":"pid:[100]"`, `"pid":"pid:[100]","pid":"pid:[100]"`, 1),
		"unknown field":          strings.TrimSuffix(string(good), "}") + `,"ignored":true}`,
		"trailing object":        string(good) + "{}",
		"truncated":              string(good[:len(good)-1]),
		"too large":              strings.Repeat(" ", 16385),
		"null":                   "null",
		"missing namespace":      strings.Replace(string(good), `"pid":"pid:[100]",`, "", 1),
		"wrong namespace kind":   strings.Replace(string(good), `"pid:[100]"`, `"net:[100]"`, 1),
		"same root":              strings.Replace(string(good), `"inode":12345`, `"inode":2`, 1),
		"fractional identity":    strings.Replace(string(good), `"inode":12345`, `"inode":12345.0`, 1),
		"negative identity":      strings.Replace(string(good), `"inode":12345`, `"inode":-1`, 1),
		"missing operation":      strings.Replace(string(good), strings.Repeat("a", 32), "", 1),
		"unsupported schema":     strings.Replace(string(good), `"schemaVersion":1`, `"schemaVersion":2`, 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if raw == string(good) {
				t.Fatal("test did not change authority")
			}
			if _, err := parseAuthority([]byte(raw)); err == nil {
				t.Fatal("unsafe authority accepted")
			}
		})
	}
}

func TestIsolationRequiresEveryNamespaceAndResourceBoundary(t *testing.T) {
	a, o := fixture(t)
	if err := validate(a, o); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*observation){
		"host PID":             func(o *observation) { o.PID = 2345 },
		"real UID":             func(o *observation) { o.UID = 1 },
		"effective UID":        func(o *observation) { o.EffectiveUID = 1 },
		"real GID":             func(o *observation) { o.GID = 1 },
		"effective GID":        func(o *observation) { o.EffectiveGID = 1 },
		"host root":            func(o *observation) { o.Root = a.HostRoot },
		"init outside fixture": func(o *observation) { o.InitRoot = a.HostRoot },
		"writable root":        func(o *observation) { o.RootReadOnly = false },
		"host cgroup path":     func(o *observation) { o.Cgroup = "0::/system.slice/fixture.service\n" },
		"unlimited memory":     func(o *observation) { o.Limits["memory.max"] = "max\n" },
		"swap enabled":         func(o *observation) { o.Limits["memory.swap.max"] = "4096\n" },
		"unlimited CPU":        func(o *observation) { o.Limits["cpu.max"] = "max 100000\n" },
		"weakened PID bound":   func(o *observation) { o.Limits["pids.max"] = "512\n" },
		"missing limit":        func(o *observation) { delete(o.Limits, "memory.max") },
		"missing namespace":    func(o *observation) { delete(o.Namespaces, "pid") },
		"extra namespace":      func(o *observation) { o.Namespaces["user"] = "user:[999]" },
		"external interface":   func(o *observation) { o.LoopbackOnly = false },
		"host socket":          func(o *observation) { o.HostSockets = []string{"/run/docker.sock"} },
		"missing mounts":       func(o *observation) { o.MountInfo = "" },
		"truncated mounts":     func(o *observation) { o.MountInfo = "incomplete" },
	}
	for _, name := range namespaceNames {
		cases["host namespace "+name] = func(o *observation) { o.Namespaces[name] = a.HostNamespaces[name] }
		cases["init namespace "+name] = func(o *observation) { o.InitNamespaces[name] = a.HostNamespaces[name] }
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			a, o := fixture(t)
			change(&o)
			if err := validate(a, o); err == nil {
				t.Fatal("weakened fixture passed isolation observation")
			}
		})
	}
}
