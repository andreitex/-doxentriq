# Installation readiness

Reviewed December 21, 2026. Doxentriq is a **development preview**. The repository
does not yet provide a complete installer that an independent IT operator can
run on a clean VM. The earlier trial does not establish public-release readiness.

IT will install and maintain the platform. Everyday administrators will use the
administration website to create apps, review previews, publish approved changes
and invite users. That complete first-use journey still needs acceptance testing
with the released installer.

## Monitoring and startup limits

The [unsigned community builder](owner-source.md#choose-monitoring) defaults
to core monitoring with OpenTelemetry, Prometheus and Loki. Full adds Grafana.
The [settings step](owner-platform.md#save-the-installation-settings)
checks a 14-service core or 15-service full Compose model and binds its hash
to the encrypted settings. Both need current scans of every included image
and a complete startup, access and recovery test.

The [community wizard](setup-vm.md) offers four stages with `--prepare` and
eight with `--initialize`. Separate approvals cover private service files
including readable credentials, the initial data directories and Redis
access file, then [broker storage](owner-platform.md#prepare-broker-storage).
Step 7 checks the existing temporary build mount and prepares empty
directories for the deployment broker. Step 8 checks the live engine and
host security policy without starting workloads. IT can also check
the OS before installation using `setup-vm.sh --check-host`. On Rocky 9
and 10 keep host and Docker SELinux enabled. The private data services
use a [scoped label exception](owner-engine-activation.md#rocky-linux-workload-limit)
with the tested gVisor build. Other launchers are outside that exception.
A rerun before first startup
checks the layout without replacing it. Partial records or a populated
workspace require IT review. Staging includes OpenTelemetry,
Prometheus, Loki, the HTTPS gateway and, in full, Grafana data sources.
The Compose plan assigns the identity hostname to the gateway on the
private identity network. The isolated DNS checks below cover identity
discovery. Routing, login and telemetry still need verification across
the whole installation. Neither mode activates the stack.

## Latest installation checks

Four disposable UEFI virtual machines ran under KVM with 4 vCPUs, 16 GiB
of RAM and an 80 GiB virtual disk each. Each used a fresh vendor cloud image,
an ephemeral disk overlay and its own kernel and systemd. The
[prerequisite command](owner-prerequisites.md) installed the reviewed additions,
verified the resulting inventory and recognized an unchanged rerun. Package
counts describe these images and may change with vendor updates.

| Guest | Packages added | Normal boot | Failed unlock | Repeat recovery |
|---|---:|---|---|---|
| Debian 12 | 30 | Passed | Blocked startup | Passed |
| Debian 13 | 34 | Passed | Blocked startup | Passed |
| Rocky 9.9 | 80 | Passed | Blocked startup | Passed |
| Rocky 10.3 | 76 | Passed | Blocked startup | Passed |

The test called the installer storage functions on new 32 GiB preallocated
files and rejected repeated identity creation, pending records and formatting.
Each guest booted from the resulting crypttab and fstab with LUKS2, XFS and
project quotas. The second reboot used a wrong key. A dependent test service
never entered its start command. The maintenance command recovered the same
16 KiB record with the correct key and the second recovery kept the mount
ID. The service started only after an explicit request. Both Rocky guests
retained SELinux enforcing and both Debian kernels reported AppArmor.
The [guided preparation command](owner-storage.md) then ran in an interactive
terminal on fresh copies of the guests. A changed volume size invalidated the
original storage proposal in separate command-line tests. The
[reboot comparison tool](owner-storage-report.md) confirmed three distinct
boots, volume identities and the same test data after recovery.

On a separate set of four guests the test stopped the preparation process
while its LUKS format command ran. It allowed the already running formatter
to finish. Status called for inspection before and after reboot. Repeating
the request preserved the backing file, key metadata, LUKS identity, saved
records and fstab. This covers one interruption window. Recovery from an
arbitrary power cut during a disk write remains unverified.

Another test interrupted the installer during a real package transaction on
each OS. The package manager was allowed to finish before the parent exited
without recording completion. Before and after a reboot, status, planning
and reinstallation refused the unconfirmed operation. No encrypted file was
created. IT must reconcile the actual package state before resuming.

The [owner engine verifier](owner-engine.md) checked a private 27-file
engine bundle, nine gVisor executables and a test image archive against
target-specific manifests. A wrong manifest digest was rejected for each
target. The local bundle has no public distribution approval.

The [community engine installer](owner-engine-install.md) now places the
files and starts the services. The [offline assembler](owner-engine-pack.md)
produced the same transport bytes from the four reviewed inventories for
all four targets. Each target has its own manifest. No personal signing key
is involved. The assembler excludes the test image, which the subsequent
tests supplied on a separate read-only disk.

The guided engine command passed on Debian 12, Debian 13, Rocky 9.9 and
Rocky 10.3. All four passed initial verification, unchanged rerun, normal
reboot, locked boot with both daemons and the socket inactive, and repeated
mount recovery. The status command rechecked each installation after the
input tar was moved away. Twelve separate gVisor workload runs succeeded
across the four guests. The operating system installations used fresh
vendor cloud images, without testing DVD or unattended OS installation.

A separate interruption test on all four targets paused the installer
after the daemons started. It waited for the activation child to finish,
then killed the installer before the outer verification and receipt. After
reboot, the volume was available but neither daemon nor the socket had
started. The temporary permission was gone. Planning and status required
inspection and the recorded hashes of the files were unchanged. This test
covers one specific interruption window. A subsequent four-guest test used
[interactive recovery](owner-engine-install.md) after the activation receipt
was durable but before the startup permit. All four refused a wrong digest,
preserved the stopped state on cancellation, verified the existing files
before recovery, started after the next reboot and refused repeated recovery.
An earlier interruption with no activation receipt remained blocked on
Debian 12. Recovery from arbitrary power loss remains unverified.

The installer rejects expired proposals before modifying the host. A rerun
of a completed installation verifies the existing engine without repeating
setup. On Debian 13 a vendor syslog setting originally blocked setup. The
installer now recognizes that exact file and adds a local override to turn
off forwarding, preserving the original file. Unexpected conflicts still
block setup.

The [image inventory](owner-images.md) checks an existing local Docker
engine without starting services. The full-profile empty-engine fixture uses
17 test references and checks that all 15 service entries report missing images.
Availability, a matching digest and a passing security review are separate
checks. The community setup still stops before application deployment.

The [guided release step](owner-platform.md) adds two mirror sources to
that synthetic inventory. A Debian 12 guest refused a wrong release digest,
left no staged source on cancellation, copied an approved fixture to the
encrypted volume and reported all 19 missing references twice. The fixture
included a script that would fail if executed. Changing its bytes after
staging prevented further progress. A separate local TLS registry served
19 test images containing only text files. It stopped providing new images
after the first download. The installer reported the remaining 18 and
retrieved only those on retry. With the registry offline, both status and
guided verification recognized the full set without further downloads.
The [offline maintenance check](owner-tool-check.md) also passed eleven
checks in an isolated Rocky 10 guest using local lab images and test data.
It did not request certificates or test a live DNS provider.

The earlier four-stage preparation tests covered the host, engine, release
and settings. The encrypted settings stage passed on Debian 12 and 13 and
Rocky 9.9 and 10.3 with synthetic credentials.
Each guest refused an altered credential file, retained the same file on
rerun and verified it after a reboot. Cancellation left setup credentials
unchanged. The download test used a guest-only registry with inert images.

The later seven-stage core initialization passed in all four guests.
After a wrong-key boot and recovery, each guest rechecked 100 staged
files, 18 service storage locations, 28 broker directory paths and the
temporary build mount. A Debian 12 rehearsal with the optional profile
also checked 106 staged files and 19 service storage locations. Status
refused a populated broker repository and preserved the test file. It
also refused a missing broker completion receipt without replacing it.
These checks use synthetic release inputs. The installer still requires
qualified service images and an activation stage.

An isolated Debian 12 test connected the private Keycloak and MySQL
candidates over TLS using a verified private hostname mapping. Docker name
resolution inside gVisor had timed out. The test confirmed encryption of all
101 Keycloak tablespaces and verified a newly issued service token against
the original signing key after both services restarted. Keycloak logged
shutdown and returned 143 on explicit SIGTERM. This test did not cover
interactive owner recovery, external login or production networking.

Later Debian 12 and 13 rehearsals ran trusted Keycloak under runc with
MySQL under runsc. Keycloak resolved MySQL on the private Docker bridge.
The HTTPS issuer resolved to the gateway on the identity bridge before
and after restart. Synthetic owner tests covered a password change,
TOTP enrollment, PKCE login, recovery and refusal to reuse a recovery code.
The tests did not publish host ports or exercise the admin browser callback.
Generated code still requires gVisor.

A separate Debian 13 rehearsal used the Compose definition of the
[package proxy](owner-platform.md#package-proxy) on a disconnected VM.
Squid ran as UID 13 on the dependency and outbound bridges. A private
client checked denials for HTTP requests, a numeric address, a different
hostname and a different port, then opened tunnels to all three approved
names. A gVisor client using an explicit private proxy address exchanged
test bytes and checked blocked destinations. The destinations were
simulated. The tests did not install real packages or qualify the build
toolchains.

The previous private runc build needed a newer glibc than Debian 12
provided. The replacement uses an older build environment and retains
seccomp support. All four guests ran the new engine, repeated six-stage
preparation, refused startup with the wrong volume key and verified the
staged files after recovery. These tests used synthetic application images.

On Debian 12, two patched lab images also passed service tests in isolated
gVisor containers with TLS and synthetic data. Redis denied unauthenticated
access and recovered a value from the append-only file. RabbitMQ confirmed
a durable message, restarted, delivered it and showed an empty queue after
acknowledgment. Tests ran with the image's native account and with the
numeric owner of the installer-created files. Compose explicitly chooses
the latter so the broker can read its protected key and definitions.
These tests did not run the full Compose stack.

On December 20, 2026 the lab resolved the 14 upstream references in
`deploy/images.sources.json` and checked the Linux amd64 manifests, configs
and layer digests. Offline Trivy scans reported Medium or higher package
findings on every upstream image, including Critical findings on eight.
The images remain blocked. These are dated results for upstream inputs.
No replacement has full qualification for release.

The [maintenance tool assembler](owner-tool-image.md) built separate
Lego and Trivy candidates from the patched static executables and a
reviewed public trust bundle. Both rebuilt identically. The same scanner
detected 214 and 383 Go packages respectively without Medium, High,
Critical or unknown findings. Standalone package scans cannot establish
deployment safety. Verify cache updates, certificate renewal, scanner
compatibility, licenses and current security coverage before promotion.

The original four guests ran Docker, containerd and gVisor using a private test
harness. An initial run exposed a local Docker socket on locked boots and
a missing network module in the minimal Rocky 10 image. The socket now
requires the encrypted mount and journal. On that Rocky 10 image, two of
the 76 additions supply modules for the exact running kernel.

The repeated tests used the engine payload from the local build, its systemd
units, the runtime archive installer, the actual journal and encrypted storage
guards. Each guest ran a read-only non-root gVisor workload with no external
route, a 128 MiB memory limit and a 64-process limit. The test read the logs
from the journal. Both daemons and the local socket stayed inactive after a
failed unlock. After recovery, the same saved image ran a third time.
The test supplied the 27 reviewed build files on a private read-only virtual
disk. It bypassed distribution packaging in these disposable guests. It
does not validate installation from published RPM or Debian packages.

Separately, a disposable MySQL 8.4 instance on Rocky with Node.js 24 ran
the platform's transaction tests over TLS. Competing reservations respected
the monthly limit. A forced write failure left no partial state or duplicate
dispatch. A restart and a separate cold copy with its own keyring copy
retained the expected records. All three platform tablespaces reported
encryption. Production startup now checks the schema default, log and transport
settings and table metadata.

The DMS test used the maintained domain, filesystem and MySQL code with
synthetic users. All four DMS tablespaces reported encryption. The test
uploaded two versions, restored the first as version three and added another
document with searchable project metadata. It checked the original bytes,
audit history, reader and editor restrictions, cross-app isolation and denial
of schema changes by the application user.

A separate recovery drill ran the maintenance archive and catalog code using
real GPG and MySQL 8.4. The nightly archive held 177 files. The incremental
archive added a new document blob, a keyring file and one closed encrypted
binary log. Recovery rejected a damaged copy without extracting files or
leaving a named plaintext tar. A separate restore replayed the log over TLS,
passed native checks on the four DMS tables and returned the new document
and all three original versions. The original database and document files
retained their recorded hashes.

These were isolated processes on a temporary filesystem with swapping
disabled. The drill used direct database clients, an empty container list,
manual invocation and a local report collector. It did not exercise the
scheduled job, container lifecycle, Redis, RabbitMQ, offsite copies, live
notification delivery or recovery of an entire installation.

The first-stage [bootstrap verifier](bootstrap-authentication.md) now checks
the approved Bash program before executing it. In isolated Linux tests the
guided program placed 13 files, accepted an unchanged rerun and refused a
modified delivery. The earlier runtime package phase was tested in status
mode. A reviewed launcher and current independent hashes are still required.
Rocky 9.9 now has a separately rendered prerequisite profile that uses
Python 3.12 for TOML while retaining the distribution Python. The community
prerequisite path installed this interpreter on Rocky 9.9. The company
profile still needs its separate installation test.

On Rocky 10.3, a temporary systemd service started actual Docker and
containerd processes and ran an offline application in gVisor. A normal
reboot reused the saved image. On a second reboot, an incorrect key left the
test volume locked and the dependent service never started. SSH remained
available. Recovery ran the application with the same image and the same
16 KiB test record. A second recovery retained the service timestamps and
container ID from the first recovery. Cleanup left SELinux enforcing, no
failed units and unchanged package database, boot tables and security policy.

The test ran as a non-root user inside the sandbox with a read-only root,
no external route and a 64-descriptor limit. It used a 1,792 MiB LUKS2
test file, XFS quotas, a delegated cgroup and private network and mount
namespaces. A separate trial exercised the new startup checks and Docker
Compose on encrypted storage. The checks refused a substitute executable
registered as `runsc`. Repeating Compose creation reused the container.

In this separate temporary-service test the daemons ran under the service's
SELinux domain with a private journal socket, cgroupfs and no bridge.
The temporary service stopped the engines after each workload. Both
monitoring profiles still need a complete installation and startup test.

The [Rocky RPM build tools](../tools/engine-rpm/README.md) reproduced the
same four unsigned packages in two builds and matched a separate packaging
run. The verifier compared the headers and all 27 decompressed files. The
containerd unit starts the packaged binary at `/usr/bin/containerd`. Only the
exact private libseccomp dependency is filtered from the RPM requirements.

On Rocky Linux 10.3, a disposable offline test used a copy of the package
database, a private filesystem layer and a temporary signing key. The
installer's signature and header checks rejected an incorrect fingerprint,
unsigned packages and a changed file inventory. DNF added exactly four
packages and removed none. All 27 installed files matched, and a second
install left their file identities and contents unchanged. RPM verification
passed. Both SELinux deny modules compiled in a private policy store. The
empty, locked Docker group was checked against synthetic accounts.

The package test discarded the signing key and signed packages. It left the live
RPM database and SELinux policy unchanged. It did not start either engine daemon.
Operating-system prerequisites were already present in the copied database.
Release signing, live policy and service activation, and a clean-VM installation
are still outstanding.

**Installation remains blocked.** No Debian or Rocky version has passed the
complete clean installation and recovery sequence. The replacement tools
passed limited Go dependency scans. They still need source and native code
review, current image scans, integration tests and signed distribution.

The latest Rocky Linux 10.3 checks ran with SELinux enforcing. A 512 MiB
disposable volume exercised the unlock and mount commands generated from the
installer's boot records. Wrong and missing keys both failed. Two successful
unlock cycles retained the same 16 KiB record. Two additional VM reboots
exercised the same noninteractive unlock options in a temporary service. The
dependent test service started after a successful unlock and stayed stopped
with the wrong key. Offline status worked while locked. Recovery preserved
the record, a repeat left the service start times unchanged and cleanup
left no failed units or changes to the host boot tables.

The restricted quota service ran on a separate disposable encrypted XFS
volume. Its read-only root and writable subdirectories passed the new service
checks. It rejected unauthenticated telemetry, returned authenticated health
data and confirmed a 16 MiB allocation. A repeated request used the same
directory and project. A conflicting size was refused.

The offline engine tests exercised eight executables, library resolution,
the fifteen-service Compose model, the containerd configuration and gVisor
registration. Docker validated the resulting configuration in an isolated
directory. These checks used temporary paths and synthetic inputs. They did
not start Docker or containerd or qualify a signed installation. The refreshed
Go dependency scan found no reported issues across 1,427 entries in sixteen
candidate binaries. An older scanner used as a control produced ten findings.
Refresh the scan before release and check first-party and native code separately.

## Earlier encrypted storage checks

A Rocky Linux 10.3 VM with SELinux enforcing completed two real reboots with
a disposable 512 MiB LUKS2 volume and two temporary systemd services. The
first boot mounted XFS and verified the test record before the dependent
service started. The second boot used a wrong key. SSH remained available,
the volume stayed locked and the dependent service never ran. Restoring
access preserved the 16 KiB record. Repeating recovery left both service
start times unchanged. The fixture was removed and the original boot tables
matched their pre-test hashes.

The test redirected the recovery command to fixture metadata and a dedicated
mapping. It did not boot an installed platform. In a separate private mount
namespace, Rocky's systemd generators accepted the new boot records. The
generated dependencies required the encrypted mount for the journal and
test consumer while allowing the host to continue without it. Eight more
checks exercised the engine storage guard against real encrypted storage,
including changed configuration, a missing journal and an unexpected bind
mount. No engine was started. Another 480 Linux checks passed across the
installer, service, storage and packaging suites.

## Earlier December 19 installation checks

On Rocky Linux 10.3 with SELinux enforcing, 81 checks passed across rendering,
preserving an existing systemd unit, guarded startup, shell dispatch and mount
recovery. The tests used real files and Bash with simulated service, storage and
container actions. The VM did not reboot or change its installed services.

In a separate Rocky test, the recovery code used a disposable 512 MiB LUKS2
file and an XFS filesystem in a private mount namespace. Only the metadata
directory and mapping name were redirected to the fixture. A wrong key left
the file locked. A correct key restored the original 16 KiB test record.
A second call issued no further open or mount. The mapping and test files
were removed. This test did not exercise systemd boot or service ordering.

Separate Linux runs under WSL passed 767 cases across 49 installer suites,
including the Rocky cases. The native retention entry required an ext4 fixture
after correctly refusing temporary memory storage. The new CI checks for source
installation, readback and host file placement also passed as an unprivileged
user against the local public export.

The [foundation worker](company-foundation-entry.md) now places a verified
recovery command outside the encrypted volume. Linux tests exercised that
copy with the encrypted library absent and a simulated recovery interpreter.
The installer and verifier both reject conflicting encrypted boot entries.
An additional Rocky fixture exercised exclusive command creation, boot record
updates and disabling a synthetic swap entry. It preserved the file mode,
SELinux context and unrelated lines, rejected a duplicate mount target and
left the VM's actual boot tables unchanged.

The measured Compose configuration retained all 15 services and 11 networks.
Only Caddy's restart policy changed. Docker leaves it stopped until guarded
startup checks the dependencies. Manual and systemd commands now share an
exclusive lock with certificate publication. If the final checks fail after a
confirmed Caddy start, the platform tries to stop that exact process and reports
whether it succeeded. A listener can be reachable during verification. After a
crash, IT must inspect the failure and use the
[guarded recovery command](company-boot-persistence.md). If Docker fails to
confirm startup, the command warns that HTTPS may still be public. It does
not retry or stop an unidentified process.

The status command includes stopped containers, flags ambiguous results and
never starts services. The replacement Docker CLI queried a simulated local
socket with the expected project filter and returned the requested fields for
running, unhealthy and stopped containers. It kept a multiline service label
on one line. A live Docker check is still required.

The installation catalog now includes the status and certificate renewal
helpers. The foundation has 64 files and the full projection has 65. Previously
signed catalogs with the smaller file sets must be regenerated for new installs.
Source installation and readback check descriptors around each operation, sample
the host at five-second intervals during file loops and force fresh host checks
at phase boundaries. This lets a complete fixture finish within the existing
host probe limit.

## Component evidence

The earlier results below describe the versions tested on their original dates.
The [current security findings](#security-blockers) supersede earlier clean scans.

| Area | Verified so far | Still required |
|---|---|---|
| Test OS | The disposable VM upgraded to Rocky 10.3 and rebooted into the expected kernel with working access services and enforcing SELinux. Obsolete kernel packages and boot entries were removed after evidence preservation. | Platform installation, encrypted-volume reboot and failed-unlock recovery. |
| Host security | The actual 408-package inventory had no reported vulnerabilities in the November 30 scan. Signed vendor comparisons found no matching package below its fixed version. | Current bundled-tool and configuration coverage. Packages with no matching advisory are not guaranteed safe. |
| Prerequisites | The package phase and guided delivery passed their Linux checks. The entry handles the VM's low inherited file-handle limit, with 65 related Linux checks passing. A read-only trial through the original parent confirmed two matching observations of the actual 408-package host, raised only its soft limit and left the host package database unchanged. | A qualified production profile. The trial used an isolated journal and did not install packages or start the foundation. |
| Runtime bootstrap | A separate company-generated phase can add missing Python/OpenSSL packages from an authenticated local RPM set. Its 30 Linux component checks passed, including interrupted-action refusal, a spent-packet check and a read-only status command that works before Python is installed. Status distinguishes recorded completion from uncertain actions and does not authorize retries. | An actual eligible missing-runtime host, reviewed package closure and native package-transition acceptance. No runtime packages were installed by these fixtures; Debian bootstrap remains unqualified. |
| Delivery packaging | Schema3 compresses the delivery and selected ACME program captures, preserving original checksums, schema1/schema2 compatibility and existing size limits. All 72 affected checks passed on Linux, including 14 compression cases and actual native, guided, public-service and boot package assembly. The subsequent renewal integration passed 134 distinct component checks and its full fixture package leaves 576,478 bytes of worker capacity. | A qualified signed delivery. The parent shell still needs separate factoring before more stages are added; fixture packaging does not establish installation acceptance. The earlier capacity regression and its fix are retained as separate evidence. |
| Container engines | Seven replacement binaries compiled offline with Go 1.27.5. Their 706 focused tests and subtests passed. The [replacement scan](#security-blockers) matched all 667 expected Go library entries. | Validate the replacement binaries against target host libraries, exercise daemon and container behavior, review main sources, native libraries, configuration and licenses, and qualify signed packages and catalogs. |
| gVisor | The replacement build produced nine binaries. All 19 selected upstream test targets passed. Rocky verified all nine packaged files and rejected a changed companion. | Review native code and main sources, exercise the Docker and containerd integration and qualify the complete sandbox policy. No runtime is approved or installed. |
| Scanner | The replacement passed 65 focused tests and reproduced all ten findings in the previous scanner. Its own 382 Go entries matched the build information with no reported findings. | Obtain independent coverage, public trust, sandbox and cache tests, redistribution review and a qualified catalog. The older scanner's detection and TLS tests do not qualify the new binary. |
| Administration | Source checks cover setup guidance, progress after reload, scrolling and access errors. | Live owner password/TOTP enrollment, app-local users, real certificates/DNS and nontechnical administrator acceptance. |
| Worker and database readiness | Thirty readiness and shutdown tests passed. The private worker health endpoint requires completed startup, an active RabbitMQ consumer and readable storage. Broker-side cancellation clears readiness and reconnects. MySQL health checks use a shared small query instead of loading all records and event history, including through the Redis notification adapter. Shutdown drains admitted work. | Verify the query, health check and reconnection behavior with the installed MySQL/RabbitMQ services. The tests do not establish complete platform startup. |
| Service startup | A company-generated service package can continue the same installation session through the ten public services, retaining the five verified private services. The pinned Compose binary produced its complete configuration. All 69 affected component checks passed, including all five public startup workflow cases and refusal after stale or uncertain actions. | Qualify artifacts and demonstrate actual startup, SELinux transitions and client access. The current checks use synthetic effects; no platform services were started. Reboot acceptance and operational scheduling remain separate work. |
| Boot persistence | An optional ninth installer stage binds the existing fifteen containers to a guarded systemd unit. Component checks cover interrupted enablement, stale confirmations, protected unit/link handling and startup without fresh AI pricing. | Verify real service activation, listener timing after abrupt loss of power, reboot and failed unlock. Docker may restore the other fourteen services before the unit. Credential rotation and operational timers remain separate work. |
| Certificate renewal and boot recovery | The earlier 54 Linux checks covered guarded renewal, real OpenSSL certificate generation, local TLS verification, retained keys and old certificates, and interrupted finalization. The retained ACME adapter subsequently passed 134 distinct component checks across two runs, after correcting a test fixture's service-file binding. It validates the exact saved state, independently confirms renewed output, retains the key and previous certificate, and serializes publication against shutdown. Unfinished or ambiguous child records block boot start while retained-service shutdown remains available. | Live renewal and reboot acceptance. Guarded ACME renewal still refuses before changes until Lego and its storage lifecycle are qualified. The passing tests used isolated fixtures and did not rotate host certificates or restart platform services. |
| Certificate tool | The December 1 upstream Lego 5.8.2 image had seven Medium and four Low base-system findings. Its separate static prototype now has High Go findings. The [5.10.3 replacement](https://github.com/go-acme/lego/releases/tag/v5.10.3) matched the published Linux archive digest. All 214 Go entries matched and had no reported findings. Seven offline checks ran as UID/GID 10001, including the installer flags and Route 53, Google Cloud DNS and cPanel/WHM provider help. | Package and verify the replacement image and trust bundle, check source and notices, and exercise DNS, TLS, issuance and renewal. No provider or ACME account was used. |

The [November evidence record](installation-evidence-2026-11.md) preserves the
detailed observations, component test counts and limitations. Component checks
do not substitute for a complete signed installation or OS acceptance matrix.

The December 1 continuation passed all 28 focused PID-limit cases against the
previous gVisor build. Its earlier failed test-runner attempts remain recorded.
The cilium/ebpf 0.22.0 dependency update subsequently resolved for both engine
source trees and gVisor, with offline checksum and version checks. The affected
containerd, shim and runc binaries rebuilt successfully. Their fresh dependency
scan positively observed all 182 expected library and standard-library entries
and reported no findings. Six affected host-library checks subsequently passed
on Rocky: all three versions, containerd/runc library loading and runc features.
The replacements still need daemon and container behavior checks plus
main-source/native-library coverage. The earlier gVisor graph matched all
nine release targets. Independent checks verified its source, SDK and recorded
outputs. The first graph attempt
stopped at capacity admission before creating a workspace or container; a fresh
attempt succeeded on an additional build volume without deleting prior evidence
or lowering storage reserves.

The subsequent offline compilation produced all nine updated binaries, with
successful target events and a zero compiler exit status. Post-build verification
stopped at a compiler-command comparison. The complete execution trace, binaries
and original refusal are preserved; the exact stopped build container was removed
and the builder baseline restored. On December 19, independent readback matched
all nine binaries. The verifier accounted for all 2,759 commands, including
eight Go linker response files and one GCC response file with 20 exact
arguments. Main sources and three native-only companions remain outside the
Go dependency scan.

## Security blockers

The December 19 vulnerability database identified **113 High occurrences**
across the 15 earlier binaries. Six Go standard-library advisories affected all 15.
Two also affected the separate `golang.org/x/net` module in 11 binaries.
The scanner itself had one additional compression-library advisory. Two
unknown-severity occurrences remain recorded. These counts describe the
artifacts tested, without asserting that every vulnerable function is reachable.

| Candidate | High occurrences | Unknown |
|---|---:|---:|
| Seven engine binaries | 56 | 0 |
| Six Go binaries in the earlier gVisor build | 40 | 1 |
| Private scanner | 9 | 1 |
| Static Lego 5.8.2 | 8 | 0 |

Use the [Go security releases](https://go.dev/doc/devel/release), the
[x/net advisory](https://pkg.go.dev/vuln/GO-2026-7051) and the
[compression advisory](https://github.com/advisories/GHSA-fpmh-frq8-7rj8)
when rebuilding. Recheck each final binary and image using current feeds.

The replacement scanner, Trivy 0.76.2-doxentriq.3, passed module verification,
65 focused tests and Go vet. With the December 19 database it reproduced all
nine High and one unknown-severity findings in the previous scanner. Across
the seven new engine binaries, the runtime service, Lego 5.10.3 and the new
scanner itself, all 1,275 expected Go library entries matched. The scan
reported no findings in those entries. This includes a self-scan and covers
only Go library dependencies and standard libraries. It cannot authorize
release or establish coverage of the full images.

All seven engine replacements compiled offline using Go 1.27.5 and updated
module pins including x/net v0.65.0. The dependency scan matched all 660
module entries and seven standard-library entries against build information
and reported no findings. The builds passed focused tests and Go vet.
Compose 5.7.0+doxentriq.3 reproduced the
[guarded configuration](company-public-services.md) byte for byte.
The Linux version checks used an isolated WSL environment with Rocky compiler
libraries for the dynamically linked binaries. No daemon was started and no
new package was signed or installed.

The separate Doxentriq runtime service now targets Go 1.27.5 with
`github.com/klauspost/compress` v1.20.2. The Linux build passed module
verification, tests and vet. Dedicated root and UID 10001 checks exercised
the privileged feed and source permission fixtures. Its new binary matched
all 12 expected library and standard-library entries with no reported findings.
The pinned Go builder must include `/usr/bin/python3` when running tests as
root. The feed-lock tests exercise the Python writer. The packaged runtime
image and production sandbox still need verification.

The earlier, ineligible engine binaries use Go 1.27.3. Their scan found seven Medium
occurrences of [CVE-2026-97054](https://pkg.go.dev/vuln/GO-2026-6859), fixed in
Go 1.27.4. The scanner labels three engine cilium/ebpf findings Low. Other
advisory sources classify the same issue Medium. Those three older engine
artifacts and the earlier gVisor artifact remain held. The replacement engine
binaries embed v0.22.0 and their fresh dependency scan no longer reports this
finding. The updated gVisor shim also embeds v0.22.0. Original severity values
and reports are retained.

Official upstream advisory review also identified these blockers:

- Docker Engine 29.9.3 is affected by Medium
  [CVE-2026-135124](https://github.com/moby/moby/security/advisories/GHSA-vfmq-r373-x89f),
  fixed in 29.10.1. It concerns copying files into running containers with
  read-only bind mounts.
- runc 1.5.2 is affected by High
  [CVE-2026-119101](https://github.com/opencontainers/runc/security/advisories/GHSA-g2c3-j8g3-7gpw),
  fixed in 1.5.3 on that release line. It concerns container checkpoint/restore.
- The retained `github.com/moby/sys/user` v0.4.1 occurs in the earlier CLI, Compose,
  containerd, dockerd, runc and scanner binaries. Medium
  [CVE-2026-135844](https://github.com/moby/sys/security/advisories/GHSA-ffh6-8jcg-cjmw)
  covers versions through v0.5.0; v0.5.1 repairs incomplete limits when reading
  user/group files.

The new scanner candidate embeds v0.5.1. New engine candidates were also built
with the reviewed fixes. Both remain under qualification; earlier artifacts and
their findings are preserved separately.

The maintained runtime source, image build and company test entry now require
Go 1.27.5. This compiler requirement does not qualify an image or replace the
remaining runtime checks. A small container acceptance probe compiled with that
SDK and passed 18 source test cases plus vet. Its static binary and private image
archives are prepared; the probe has not yet run in a candidate runtime.

A separate read-only engine-fixture probe checks the proposed outer test
environment's namespace identities, root directory and resource limits. It
compiled with the admitted Go 1.27.4 SDK and passed all 51 native source cases
plus vet. Execution in the proposed fixture and independent mount/device
verification remain pending. The probe does not start engines or establish
container-runtime acceptance.

Updating Go alone cannot qualify these candidates. Main-source and native-library
coverage must accompany dependency scanning, including the Rust standard library
linked through libpathrs into runc. Its vendor provenance is identified, but its
source patches and advisory coverage are still under review. Original findings remain recorded;
build completion or an empty partial scan does not approve a release.

The official gVisor `20261123.2` archive had 31 Medium-or-higher occurrences in
its earlier scan. The December 19 check of `20261214.0` verified the SHA-512
checksum and nine-file layout, then matched all 152 Go entries. It reported 52
High, nine Medium and two Low occurrences. Both archives remain blocked.
See [runtime archive verification](runtime-archive-verification.md).

### Replacement gVisor build

Offline resolution verified 416 dependencies with Go 1.27.5. Nine versions
changed. The SDK patch passed 33 focused type-checker tests and subtests.
The rebuilt graph mapped the nine deliverables to their release paths.
All nine files matched the compiler trace. All 2,764 recorded commands
matched the planned arguments, including nine response files. Another 21
planned commands had no recorded execution. The comparison does not establish
an independent reproducible build.

All 19 selected upstream test targets passed. A verbose filesystem test run
recorded 117 passes and two skips involving pidfs and user namespaces. The
six Go binaries matched 152 library and standard-library entries with no
reported findings. This scan excludes the main source and three native
companions. None of the nine final ELF files had an executable stack or a
writable executable load segment. An intermediate signal-handler link
warned about a writable executable segment. The vDSO compiler flags defined
the fortification level twice. Review both before release.

Two packaging runs produced identical archives from the same binaries.
Rocky checked the format and the nine installed-file hashes in an isolated
test directory. Changing one byte in a companion caused rejection. Restoring
the byte allowed the check to pass again. A rootless systrap container under
WSL ran the expected version command. The first attempt hit a logical file
size limit on sparse memory. The retry allowed 2 GiB per logical file while
retaining the 1 GiB memory cap and bounded writable filesystems.

On Rocky Linux 10.3, the first temporary runtime launch failed with an
execution permission error. Applying the system's expected executable
labels to the test copies allowed the rootless workload to start with
SELinux enforcing. The workload checked its non-root identity, private root,
protected input file, loopback-only network and a 64-descriptor limit.
It released the descriptors and read back the unchanged input.

The installer now places runtime files directly from the validated sealed
input, checks their permissions and restores and verifies SELinux labels.
The [runtime placement checks](runtime-archive-admission.md) passed for
all nine actual files in a private Rocky mount namespace. That run refused
a second placement over existing files and passed 11 native regression cases.
The tests did not register a runtime with Docker, start a daemon or change
the VM's installed runtime.

## Release blockers

1. **Distributable bootstrap.** `scripts/install.sh` delegates to a trusted
   `/opt/autosoft-company/bootstrap/company-install.sh` which a checkout does not
   supply. Deliver the authenticated bootstrap, signed source/image bundle and
   documented trust fingerprint. No production package catalog has been qualified.
2. **Complete installation.** The default foundation entry is incomplete. An
   opt-in company-generated package now connects private infrastructure, initial
   identity, quota support and public service startup, but has no complete live
   installation acceptance. Qualify its artifacts and verify the full path on
   encrypted storage, including persistent startup and operational scheduling.
3. **Recovery.** Demonstrate data-preserving rerun, interrupted-install
   reconciliation, reboot and failed unlock using the actual signed artifact.
   Pending mutations must not be replayed blindly.
4. **First use.** Verify admin/apps/identity URLs, owner password change and TOTP,
   protected credential delivery, recovery instructions, app-local accounts and
   ordinary administrator workflows without trial-only browser mappings.
5. **Operations.** Demonstrate certificate renewal, fresh security feeds,
   scheduled backups, isolated restoration and actionable telemetry.
6. **OS matrix.** Repeat clean installation and recovery on Debian 12/13 and
   Rocky Linux 9/10. These remain source targets; none has complete installation
   acceptance yet. Use supported minor releases rather than historical vault
   packages to work around expired qualification.

The [prerequisite contract](company-prerequisites.md),
[native prerequisite adapter](company-prerequisite-admission.md),
[foundation entry](company-foundation-entry.md),
[guided installer](guided-private-installation.md),
[service startup](company-public-services.md) and
[boot persistence](company-boot-persistence.md), together with
[private-session recovery](private-session-recovery.md) describe the existing
component boundaries and remaining limits.

## Safe inspection from a checkout

These commands display help or read-only status; they do not install the platform:

```sh
bash scripts/install.sh --help
bash scripts/autosoft.sh --help
sudo bash scripts/install.sh --status
sudo bash scripts/install.sh --status --json
```

After the maintenance command is installed, use `sudo autosoft installation-status`.
Status reports retained sessions, incomplete stages and inconsistent records
without reading credentials or the volume key. It is advisory and does not
authorize recovery or mark a foundation-only installation complete. IT must
reconcile uncertain effects before continuing.

## Next acceptance milestone

Complete one community installation on a fresh Rocky Linux 10 VM using
independently verified artifacts intended for external IT operators. No personal
signing key is required for this path. Keep the company signing workflow separate.
Verify working URLs and owner enrollment,
data-preserving rerun, interrupted-install recovery, reboot and failed-unlock
recovery. Then have a nontechnical administrator create and publish an app,
invite a local user, request an update and understand its approval or failure
messages. Restore its backup into an isolated target. Repeat the same artifact
and acceptance workflow on the remaining OS targets.
