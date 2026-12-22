This read-only helper observes the outer systemd fixture used to test candidate
container engines. It requires root PID 1 inside an explicitly prepared Linux
PID namespace. It accepts no arguments and starts no subprocesses.

The trusted launcher must supply `/input/authority.json`, with the exact host
namespace identities and the device/inode identity of its newly owned root
directory. It must authenticate this binary and the authority file, apply the
unit's resource limits, retain the complete report, verify the mount topology
and device policy, and reconcile the unit after exit. The probe checks six
private namespaces, the read-only root and init root, namespace-rooted cgroup
limits, loopback-only networking and absence of common host service sockets.

An `isolation-observed` result is limited to these observations. It does not
qualify an engine, prove resource-exhaustion containment or replace the launcher's
independent namespace, mount, device and host-preservation checks. There is no
automatic fallback to weaker isolation. No live launcher is supplied here yet.

The helper uses only the Go standard library. Run its contract tests with
`GO111MODULE=off GOTOOLCHAIN=local go test .` and `go vet .` from this directory.
Native qualification uses the admitted compiler and a separately reviewed
one-shot fixture; do not run it directly as the host's init process.
