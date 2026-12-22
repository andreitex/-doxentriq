# Company runtime archive delivery

The company package producer can optionally embed a bounded runtime archive
descriptor using `--runtime-artifact-descriptor` and an independently supplied
`--runtime-artifact-descriptor-sha256`. The descriptor must be outside the source
checkout. It is authenticated by the existing company entry delivery and worker
digest, including the original parent installation action. An administrator
request cannot supply a descriptor, path, verifier or qualification decision.
Without this option, the fixed upstream point-release download remains in use.

The version-one descriptor binds an exact OS/platform, upstream `runscVersion`,
separate `buildVersion`, complete version-output SHA-256, archive size/SHA-256/
SHA-512, qualification-report reference and a maximum one-day installation
window. The producer validates data; it does not produce qualification evidence
or approve a runtime. Company qualification and protected artifact placement are
separate prerequisites. No qualified runtime descriptor is supplied by the
repository.

The acquisition location is fixed beneath
`/opt/autosoft-company/runtime-artifacts/<sha256>/gvisor.tar.zstd`, with protected
root-owned ancestors and a root-only regular file. The worker holds those input
descriptors, captures and hashes the complete archive into a sealed Linux memfd,
and checks freshness before effects. Only the exact prepare subprocess inherits
that one sealed descriptor. It reads `/proc/self/fd/N`, so worker interruption
cannot redirect a numeric parent PID to another process. All other subprocesses
inherit no extra descriptors. The original process-group termination and reaping
controls still apply.

Prepare copies the sealed bytes into the encrypted workspace, checks length and
both archive hashes, then runs the existing bounded archive structure gate
before extraction. Its independent final measurement checks every installed
runtime executable against the archive and checks the exact company build
version output. The original upstream release identifier and two-field installed
archive record remain compatible. The complete worker digest retains the
company build descriptor through the existing foundation and guided handoff;
no new guided source-bundle member or authority protocol is introduced.

Historical verification checks the descriptor's original identity without
renewing its installation expiry. New installation still requires an unexpired
descriptor. A qualification-report digest alone is not evidence that builds,
scans, licensing or isolation tests passed.

Portable contract/producer checks:

```sh
python3 -I -B tests/test_company_runtime_artifact.py ContractTests ProducerTests
```

Linux fixtures exercise real sealed FDs, child lifetime after parent closure,
the actual bounded fetch/copy shell fragment, guided packaging and parent phase
ordering. They use inert bytes and synthetic catalogs, without installing a
runtime or changing the host package database:

```sh
sudo python3 -I -B tests/test_company_runtime_artifact.py NativeCaptureTests NativeIntegrationTests NativePhaseTests
```

On 2026-12-01, the Rocky VM passed 125 distinct component checks across two
bounded runs: 29 artifact checks, 62 foundation checks, 24 package checks, five
guided producer checks and five prerequisite packaging checks. The first run
passed 28 artifact cases and exposed a fixture that reused a deliberately
single-invocation producer registry. Only that fixture was corrected; a fresh
run passed its one case and the 96 previously unrun cases. Production code did
not change between runs. Both complete host observations retained the same
408-package database, tools and boot identity. These results validate the
delivery components with synthetic inputs; they do not issue a qualified
archive, install gVisor or establish complete service deployment.
