# Container acceptance probe

This small, standard-library-only Go program is an input to company runtime
qualification. It is not a host diagnostic or an installer. Run the compiled
Linux binary only in a newly created, owned acceptance-test container.

The probe requires PID 1, UID/GID 65534, no supplementary groups, no capabilities,
no-new-privileges, a read-only root filesystem and only the loopback interface.
It prints one JSON record and exits nonzero when evidence is missing or a check
fails. It makes no network connections and starts no subprocesses. The fixed
root-write attempt retains an empty file in the test container if its read-only
configuration was ineffective.

The admitted rootfs must contain an empty `/readonly-check` directory with mode
`0777`, on the read-only root mount. This distinguishes a read-only filesystem
from an ordinary file-permission denial. The process identity check runs first;
a normal host-shell invocation exits before the filesystem check.

The company harness must independently verify the exact binary and image hashes,
container profile, CPU/memory/PID limits, private daemon sockets and storage,
terminal status and cleanup. Probe output alone cannot establish containment,
resource enforcement, correct shutdown, security eligibility or production
readiness. Use the same binary for engine and gVisor comparisons.

Compile with the exact admitted Go SDK, with automatic downloads disabled:

```sh
GOTOOLCHAIN=local GO111MODULE=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -buildvcs=false -o /owned/output/runtime-probe main.go
```

Source-only checks can run on a development machine:

```sh
GOTOOLCHAIN=local GO111MODULE=off go test -count=1 main.go main_test.go
```

Neither command qualifies a runtime. Actual daemon/container acceptance is still
required and must preserve failed attempts without automatically repeating them.
