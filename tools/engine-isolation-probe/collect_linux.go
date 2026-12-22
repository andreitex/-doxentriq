package main

import (
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"syscall"
)

func readBounded(path string, maximum int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > maximum {
		return nil, errors.New("invalid bounded observation file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.New("observation read exceeds limit")
	}
	return raw, nil
}

func rootIdentity(path string) (fileIdentity, error) {
	var s syscall.Stat_t
	if err := syscall.Stat(path, &s); err != nil || s.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fileIdentity{}, errors.New("root directory observation failed")
	}
	return fileIdentity{Device: uint64(s.Dev), Inode: s.Ino}, nil
}

func readAuthority() (authority, error) {
	const path = "/input/authority.json"
	var before, held, after syscall.Stat_t
	if syscall.Lstat(path, &before) != nil || before.Mode != syscall.S_IFREG|0400 || before.Nlink != 1 || before.Uid != 0 || before.Gid != 0 || before.Size <= 0 || before.Size > 16384 {
		return authority{}, errors.New("authority is not a protected regular file")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return authority{}, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	if syscall.Fstat(fd, &held) != nil || !sameStat(before, held) {
		return authority{}, errors.New("authority handle differs from admitted file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || int64(len(raw)) != before.Size || syscall.Lstat(path, &after) != nil || syscall.Fstat(fd, &held) != nil || !sameStat(before, after) || !sameStat(before, held) {
		return authority{}, errors.New("authority changed during observation")
	}
	return parseAuthority(raw)
}

func sameStat(a, b syscall.Stat_t) bool {
	// Access time changes while reading are immaterial; every other stat field
	// must remain stable. The parent hashes this exact file before launching.
	a.Atim, b.Atim = syscall.Timespec{}, syscall.Timespec{}
	return reflect.DeepEqual(a, b)
}

func collect() (authority, observation, error) {
	var a authority
	o := observation{PID: os.Getpid(), UID: os.Getuid(), GID: os.Getgid(), EffectiveUID: os.Geteuid(), EffectiveGID: os.Getegid(), HostSockets: []string{}}
	if len(os.Args) != 1 || o.PID != 1 || o.UID != 0 || o.GID != 0 || o.EffectiveUID != 0 || o.EffectiveGID != 0 {
		return a, o, errors.New("requires an explicitly isolated root PID 1 fixture and no arguments")
	}
	var err error
	a, err = readAuthority()
	if err != nil {
		return a, o, err
	}
	o.Namespaces, o.InitNamespaces, o.Limits = map[string]string{}, map[string]string{}, map[string]string{}
	for _, name := range namespaceNames {
		for path, values := range map[string]map[string]string{"/proc/self/ns/": o.Namespaces, "/proc/1/ns/": o.InitNamespaces} {
			value, err := os.Readlink(path + name)
			if err != nil {
				return a, o, errors.New("namespace read failed")
			}
			values[name] = value
		}
	}
	if o.Root, err = rootIdentity("/"); err != nil {
		return a, o, err
	}
	if o.InitRoot, err = rootIdentity("/proc/1/root"); err != nil {
		return a, o, err
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/", &fs) != nil {
		return a, o, errors.New("root mount flags unavailable")
	}
	o.RootReadOnly = fs.Flags&1 != 0 // Linux ST_RDONLY.
	raw, err := readBounded("/proc/self/cgroup", 4096)
	if err != nil {
		return a, o, err
	}
	o.Cgroup = string(raw)
	for _, name := range []string{"memory.max", "memory.swap.max", "pids.max", "cpu.max"} {
		raw, err := readBounded("/sys/fs/cgroup/"+name, 128)
		if err != nil {
			return a, o, err
		}
		o.Limits[name] = string(raw)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return a, o, errors.New("network interfaces unavailable")
	}
	o.LoopbackOnly = len(interfaces) == 1 && interfaces[0].Name == "lo" && interfaces[0].Flags&net.FlagLoopback != 0
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return a, o, errors.New("network addresses unavailable")
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || !ip.IsLoopback() {
				o.LoopbackOnly = false
			}
		}
	}
	for _, path := range []string{"/run/docker.sock", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/run/dbus/system_bus_socket", "/run/systemd/private", "/run/systemd/journal/socket", "/run/systemd/journal/stdout", "/dev/log"} {
		_, err := os.Lstat(path)
		if err == nil {
			o.HostSockets = append(o.HostSockets, path)
		} else if !os.IsNotExist(err) {
			return a, o, errors.New("host socket absence could not be established")
		}
	}
	raw, err = readBounded("/proc/self/mountinfo", 1<<20)
	if err != nil {
		return a, o, err
	}
	o.MountInfo = string(raw)
	return a, o, nil
}
