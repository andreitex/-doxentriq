package main

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestProcessStatusRejectsIncompleteEvidence(t *testing.T) {
	for _, raw := range []string{"", "Pid: 1", "Pid: 1\nPid: 2\n", ": empty\n", "no separator\n", strings.Repeat("a", 65536) + "\n"} {
		if _, err := procStatus([]byte(raw)); err == nil {
			t.Errorf("accepted malformed process evidence of length %d", len(raw))
		}
	}
	fields, err := procStatus([]byte("Name:\tprobe\nPid:\t1\nNoNewPrivs:\t1\n"))
	if err != nil || fields["Pid"] != "1" || fields["NoNewPrivs"] != "1" {
		t.Fatal("valid proc evidence rejected", err)
	}
}

func safeIdentity() identity {
	return identity{PID: 1, UID: 65534, GID: 65534, EffectiveUID: 65534, EffectiveGID: 65534,
		KernelUIDs: []int{65534, 65534, 65534, 65534}, KernelGIDs: []int{65534, 65534, 65534, 65534}, Groups: []int{}, NoNewPrivileges: "1", Capabilities: map[string]string{
			"CapInh": "0000000000000000", "CapPrm": "0000000000000000", "CapEff": "0000000000000000",
			"CapBnd": "0000000000000000", "CapAmb": "0000000000000000",
		}}
}

func TestIdentityRejectsWeakenedIsolation(t *testing.T) {
	if err := validateIdentity(safeIdentity()); err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*identity){
		"host-pid":             func(p *identity) { p.PID = 123 },
		"root-uid":             func(p *identity) { p.UID = 0 },
		"root-gid":             func(p *identity) { p.GID = 0 },
		"root-effective-uid":   func(p *identity) { p.EffectiveUID = 0 },
		"root-effective-gid":   func(p *identity) { p.EffectiveGID = 0 },
		"root-saved-uid":       func(p *identity) { p.KernelUIDs[2] = 0 },
		"root-filesystem-gid":  func(p *identity) { p.KernelGIDs[3] = 0 },
		"missing-kernel-ids":   func(p *identity) { p.KernelUIDs = nil },
		"extra-group":          func(p *identity) { p.Groups = []int{0} },
		"privilege-gain":       func(p *identity) { p.NoNewPrivileges = "0" },
		"missing-capability":   func(p *identity) { delete(p.Capabilities, "CapAmb") },
		"effective-capability": func(p *identity) { p.Capabilities["CapEff"] = "0000000000000001" },
		"bounding-capability":  func(p *identity) { p.Capabilities["CapBnd"] = "0000000000000001" },
		"malformed-capability": func(p *identity) { p.Capabilities["CapPrm"] = "000000000000000x" },
		"short-capability":     func(p *identity) { p.Capabilities["CapInh"] = "0" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			p := safeIdentity()
			change(&p)
			if validateIdentity(p) == nil {
				t.Fatal("accepted weakened isolation")
			}
		})
	}
}

func TestNetworkRejectsExternalInterfacesAndAddresses(t *testing.T) {
	lo := net.Interface{Name: "lo", Flags: net.FlagLoopback | net.FlagUp}
	addresses := func(_ net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}}, nil
	}
	if err := onlyLoopback([]net.Interface{lo}, addresses); err != nil {
		t.Fatal(err)
	}
	for _, interfaces := range [][]net.Interface{nil, {lo, {Name: "eth0"}}, {{Name: "lo"}}, {{Name: "eth0", Flags: net.FlagLoopback}}} {
		if onlyLoopback(interfaces, addresses) == nil {
			t.Fatal("accepted unexpected interface set")
		}
	}
	if onlyLoopback([]net.Interface{lo}, func(net.Interface) ([]net.Addr, error) { return nil, errors.New("unavailable") }) == nil {
		t.Fatal("accepted missing address evidence")
	}
	if onlyLoopback([]net.Interface{lo}, func(net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(192, 0, 2, 1), Mask: net.CIDRMask(24, 32)}}, nil
	}) == nil {
		t.Fatal("accepted external address")
	}
}
