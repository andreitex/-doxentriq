# Installation readiness

Reviewed November 30, 2026. The repository is a development preview. It does
**not yet provide a complete installer that an independent IT operator can run
on a clean VM**. The existing trial must not be described as clean-install
acceptance for a public release.

The November 20 test-VM prerequisite checks captured the exact 315-package Rocky
10.2 baseline and verified 95 installed package-manager source files. The
capture's temporary service was closed, the host package database was unchanged,
and SELinux remained enforcing. BaseOS, AppStream and CRB metadata was
downloaded from the release-specific 10.2 endpoints; all three repository
signatures and the 34 retained files passed verification. No packages were
installed by these checks. That metadata's 24-hour retrieval validity has
expired. On November 30, the release-specific download returned HTTP 404:
Rocky has moved 10.2 to its historical vault and lists 10.3 as the supported
minor release. The installer work must use supported release inputs; fetching
old vault metadata would not establish current security eligibility. See the
[official move notice](https://dl.rockylinux.org/pub/rocky/10.2/README.txt) and
[Rocky release policy](https://docs.rockylinux.org/releases/).

A separate November 30 acquisition verified the Rocky 10.3 release key and
all three repository signatures, retaining 35 files. This supplies supported
repository inputs; it does not verify the current VM, qualify RPM payloads or
perform an operating-system upgrade.

A November 30 read-only planner verified the full five-file RPM database set,
empty write-ahead log and all 315 package identities through a private copy.
It calculated the explicit 10.2-to-10.3 transition and all 23 prerequisites:
187 upgrades and 98 additions, preserving the running kernel and rejecting
removals or downgrades. Its isolated temporary directory supports repository-key
verification without changing host temporary storage. The temporary service
was closed and the host package database remained unchanged. The successful
calculation does not authorize applying it. All 285 selected
RPMs were subsequently downloaded with matching metadata checksums and passed
isolated signature and exact-header checks. The inspection retained file and
script inventories and left the host package database unchanged. A subsequent
isolated check verified all 30,142 non-ghost payload entries against those signed
headers and rehashed the inert content blobs. It did not install files or run
package scripts. Scriptlet/license review, numerical ownership mapping and
security eligibility remain separate checks. Transaction-impact review must
also cover outgoing installed-package scripts and retained triggers, including
conditional boot-image, bootloader, service and cache changes.

A subsequent finite observation verified the unchanged installed package set,
boot-file hashes, relevant service states and selected helper provenance. This
VM uses BIOS boot with a separate `/boot`; existing normal, rescue and kdump
boot images remain in the upgrade's impact scope. Active networking, firewall
and SSH services may be interrupted by package-driven changes. Samba cache is
absent and the observed SSSD cache directories are empty. These observations
make the impact report more specific; they are not a recovery backup or an
applied upgrade.

A private native RPM database now represents the complete proposed 10.3 system:
128 retained packages and 285 incoming packages, with all 413 identities and
serialized headers checked after import. Both old and new kernel packages
remain visible. The job closed its temporary service and left the installed
package database unchanged. An offline scan recognized all 413 packages and
reported 1,895 package findings: 10 Critical, 1,675 High, 205 Medium and five Low.
All 1,890 Medium-or-higher findings belong to the five retained old kernel
packages; none was reported in the incoming upgrade packages or other retained
packages. These counts represent 379 distinct vulnerabilities, including 378
Medium-or-higher vulnerabilities repeated across those five kernel packages.
Every reported package, vulnerability and fixed-version tuple matches the
authenticated Rocky advisory metadata. The complete report was preserved after exceeding
the diagnostic export limit, and the stopped test container was removed without
repeating the scan. The proposed upgrade therefore still retains known
vulnerabilities. It requires a verified boot into the new kernel, removal of the
old kernel packages, reconciliation of normal/rescue/kdump boot files and a new
scan. Signed vendor-advisory coverage and the running host remain separate
checks; this metadata-only scan does not establish whole-host security.

The disposable test VM subsequently completed the exact 285-RPM upgrade to
Rocky 10.3: all 413 expected software packages, the sole verified repository key
and incoming tool hashes matched afterward. The transaction reported no callback
errors, SELinux stayed enforcing, and its completed service was closed. An
independent observation confirmed the new kernel's signed image, generated
initramfs and selected boot entry, plus working SSH, networking, firewall and
other critical services. A subsequent explicit reboot returned on the expected
new kernel with a changed boot ID, all 413 packages intact, healthy access
services and enforcing SELinux. The five obsolete kernel packages were then
removed, leaving exactly 408 software packages and the sole authenticated Rocky
signing-key record. The current kernel, boot default and access services remained
healthy. A finite boot-file audit confirmed removal of the old normal kernel,
initramfs, modules and kdump artifacts. Four stale rescue files were independently
hashed and preserved in a private, verified archive before removing their boot
entry and payloads. That archive contains a known vulnerable old kernel and is
retained as inert evidence; it is not approved for boot restoration. No replacement
rescue image was created on this disposable VM, which retains its agreed OS
reinstallation fallback. These are OS upgrade and boot checks; they do not qualify
platform startup or encrypted-volume recovery.
An earlier launch failed during output-log setup before the worker ran. Its
unchanged package database was verified and the failed service closed before a
separate corrected launch used the system journal. All evidence was preserved.

An offline scan of the actual post-removal RPM database reported no known
vulnerabilities. Positive coverage was checked against every captured software
and source-package identity, plus the authenticated Rocky signing-key record.
The first parser expected only software records and refused the extra key row;
a corrected parser requires that exact key, rejects missing or unexpected rows,
and retains findings associated with either software or the key. Its 23 regression
cases passed, and it revalidated the unchanged scan report without another scan.
This result covers the captured package inventory only. A separate native RPM
version comparison checked all matching security entries in the three signed
Rocky repository metadata sets: 855 package/advisory rows were at the fixed
version (93) or above it (762), with none below. Those entries cover 144 installed
software identities; the other 264 remain explicitly listed as having no matching
vendor security entry, which is not a security guarantee. Checks of separately
bundled tools and host configuration, and complete installer qualification,
remain separate requirements.

The November 30 scan of the private scanner image, using a freshly downloaded
feed, reported 25 Medium-or-higher package findings (six High and 19 Medium),
four Low findings and one Unknown. The image remains ineligible for production.
The registry check confirmed the same image digests as November 20, when the
older feed reported 26 Medium/High findings: the new count is an advisory change,
not a repaired image. Successful scan execution does not qualify the scanner's
publisher provenance or complete coverage. Qualifying the patched scanner and
qualifying the installer package set precede the full encrypted-storage
installation, rerun, reboot and failed-unlock tests below.

The patched scanner candidate resolves 995 dependency downloads with matching
checksums and the five intended OpenTelemetry updates. Its private offline
binary, version `0.76.2-doxentriq.1` built with Go 1.27.4, has matching records for
all 381 linked dependencies. All four focused test packages completed with 65
passing test cases and no failures or skips, using the unchanged binary.
An offline binary scan subsequently enumerated those 381 dependencies and the
Go standard library, reporting no Medium, High or Critical findings. It retained
one Unknown finding, [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932): the seven
OpenPGP package paths named by the official advisory are absent from this exact
build's package list. The original finding remains recorded. A separate pair
of synthetic Debian inventories passed the expected vulnerable/fixed boundary
for CVE-2023-38545; that does not imply those inventories have no other findings.
The same binary passed a static ELF dependency check. A private minimal OCI
layout now contains that binary and an authenticated CA bundle, with no shell
or distribution package manager. The bundle's original certificate bytes are
preserved, including certificates that produced a serial-number warning during
parsing. Four offline source cases passed in the private image: known
vulnerable/fixed JavaScript and Python dependencies, with positive and negative
Dockerfile and synthetic-secret controls. Findings unrelated to the selected
advisory stayed visible, including findings in the specific fixed-version
controls. All owned test containers and the temporary image were removed, and
the original build environment was verified afterward. A private replay through
the exact maintained parser declarations retained all 15 findings in those four
reports. The version change existed only in that test copy; the production
version gate still rejects the candidate. Both parser test copies passed 160
named checks on Windows Go 1.26.4. A subsequent Linux Go 1.27.4 run passed 162
named checks, including that parser replay and actual scanner TLS tests against
an isolated loopback registry. The synthetic trusted-root case succeeded;
untrusted-root and wrong-hostname cases failed before HTTP. All 118 packaged CA
certificates parsed, and the unchanged image parser retained all 58 findings in
the deliberately vulnerable test image. The container was removed and original
inputs preserved. These tests do not establish public-endpoint trust or complete
production gVisor/source-fixture coverage. The corresponding sources for all 381
linked modules were subsequently copied read-only and rehashed against the
retained dependency records, preserving the original cache. The authenticated
CA source contains all 118 shipped certificate values; its full referenced
license texts and original copyright notices are now retained. A private
source/notice archive now contains 2,139 files, with every member and the complete
archive rehashed; the original build environment passed its final check. Public
redistribution review and complete offline-build verification remain open. This
candidate has not been promoted to the installed scanner catalog.

The official gVisor `20261123.2` archive was also acquired and inspected as data.
Its nine executables include six Go binaries and three other companions. A fresh
scan with positive dependency-inventory checks reported 31 Medium-or-higher
occurrences (14 High and 17 Medium), two Low and one Unknown. The blocking
occurrences represent 19 distinct reported advisory identifiers; aliases were
not collapsed. The original report and findings remain retained. This upstream
runtime is blocked, and a company-patched build still needs source review,
dependency updates, complete scanning and sandbox-behavior qualification. Layout
support alone does not make it eligible. See
[runtime archive verification](runtime-archive-verification.md).

The latest retained company engine builds also need renewal: seven Go binaries
for Docker CLI/Compose, dockerd/proxy, containerd/shim and runc were built with
Go 1.27.3 on November 7–8. Their earlier zero-finding scans used a feed that expired
November 9. A November 30 scan checked all 659 embedded dependency occurrences
and all seven standard-library inventories. It reported seven Medium findings:
the same standard-library advisory, [CVE-2026-97054](https://pkg.go.dev/vuln/GO-2026-6859),
in each binary, fixed in Go 1.27.4. Three Low findings in cilium/ebpf remain recorded and do not block under
the Medium-or-higher policy. The scan executed none of the products, preserved
the original binaries and feed, and removed its temporary container. Embedded
main versions remain `(devel)`, so this scan does not establish coverage of the
main project source. Packaging, main-source and native-library coverage, and
behavior tests remain required alongside rebuilding with the qualified toolchain.

The IT configuration questionnaire retries invalid URLs, duplicate service
origins, certificate/SSO choices and spending limits while retaining accepted
answers. It keeps credentials in protected input and stops on cancellation or
an unavailable protected terminal. Both model keys cannot be left blank before
entering the native configuration stage. This improves the existing setup stage;
it does not activate the unfinished complete installer.

## What currently works in the source

The foundation code prepares dependencies, a new LUKS2 backing file, encrypted
Docker/containerd storage and journals, gVisor, resource checks, and startup
guards. Existing backing files and partial installation records are preserved.
The configuration wizard collects separate admin, app and identity URLs,
certificate/SSO settings, model credentials, budgets, timezone and backup options.
The maintenance CLI has read-only help and installation-status commands:

```sh
bash scripts/install.sh --help
bash scripts/autosoft.sh --help
sudo bash scripts/install.sh --status
sudo bash scripts/install.sh --status --json
# After the maintenance command has been installed:
sudo autosoft installation-status
```

These commands do not install anything. Status works from the source checkout
before a bootstrap or full installation exists. It reports retained sessions,
stages with an intent but no confirmation, inconsistent records, and missing
bootstrap prerequisites. It checks only the presence of protected configuration
and the volume key; it never reads their contents. The result is advisory: it
does not authenticate installation effects, authorize recovery, or report a
foundation-only installation as complete. Preserve pending records and storage
and have IT reconcile the reported stage before continuing. Other maintenance
commands require an existing installation and root access.
Everyday application management belongs in the administration website.

The [prerequisite profile data contract](company-prerequisites.md) checks exact
package projections and current readback, with 31 component tests passing on
Windows and Linux. Its version 2 contract represents command aliases separately
from measured executables, including Rocky's `python3` alias, and rejects changed
targets or missing current alias observations. The separate
[native prerequisite admission adapter](company-prerequisite-admission.md)
checks hosts whose authenticated profile requires no package changes. Its 12
component tests passed on Windows and Linux. Six Linux packaging and registry
checks also passed, confirming exact source inclusion and unchanged worker size
limits. The subsequent 44-case Linux suite passed for protected external profile
data, worker-bound actions and prerequisite journal confirmation after two
matching fresh readbacks. Seven cases exercised real Bash and parent-process
checks inside private mount namespaces, with synthetic prerequisite effects.
Mismatched readbacks, failed children and substitution of old prerequisite
records prevent confirmation. Optional profile data stays outside the worker's
fixed size limit. These tests do not supply a qualified profile, install missing
Python or execute package transactions. The remaining ambient package phase,
actual host qualification and complete installer activation remain open.

## Release blockers

| Requirement | Current evidence and missing work |
|---|---|
| Install from a public release | `scripts/install.sh` delegates to `/opt/autosoft-company/bootstrap/company-install.sh`. A checkout does not supply that trusted installed entry. Publish a verified bootstrap and signed source/image bundle with a documented trust fingerprint. |
| Qualified host packages | The [foundation and configuration consumers](company-foundation-entry.md) now accept a company schema2 catalog captured in an independently authenticated worker. Missing catalogs, altered packages, signature-check failures and changed installed files are refused. Qualification hashes remain trusted company assertions; no production catalog or actual RPM installation is qualified by the component tests. Company Debian execution remains unavailable. |
| Complete platform setup | `deploy/installer/company-install.sh` accepts only `--foundation-only`. `scripts/install.sh` explicitly stops the retained full-install function before service deployment. Experimental companions cover [configuration and placement](native-configuration-stage.md), [repository seeding](native-repository-seed.md), [runtime initialization](native-runtime-pair.md), [retained-source startup inspection](native-stored-startup.md) and [native rendering](native-rendering.md). The [private initializer](native-private-initialization.md) connects retention, rendering, five private services and independent initial identity-policy verification under one live parent. Its combined [quota companion](native-private-quota.md) adds the restricted quota unit, dependency and independent process verification. Actual signed execution on an encrypted VM, public service startup, owner browser MFA, backups and recovery still need one complete accepted installer. |
| Safe rerun and interruption recovery | Read-only `--status` reports retained stages and missing confirmation. The [guided private installer](guided-private-installation.md) can continue after a completed foundation or preparation by independently verifying its current effects under a new session. Preparation and [private-session recovery](private-session-recovery.md) reattach unfinished sessions and verify recorded execution before continuing. Pending mutations are never replayed; missing execution, partial verification and uncertain identity workspaces stay blocked for IT inspection. Genuine signed-VM reconciliation, later private-phase continuation and complete installation resume remain open. |
| Clean-install OS matrix | Debian 12/13 and Rocky Linux 9/10 are source targets. Retained Rocky 10.2 foundation and reboot reports cover a limited earlier configuration. They do not establish complete clean-install, rerun, or failed-unlock recovery on any of the four targets. |
| Usable first sign-in | A new installation must reach the admin URL, force owner password change and TOTP enrollment, and explain how to recover access. Test real DNS/certificate configuration, including the identity hostname and application subdomains, without trial-only browser mappings. |
| Routine operations | [Quota startup controls](quota-service-startup.md) now order Docker after the ready quota service and bounded build mount, preserve the socket directory and drain admitted requests during shutdown. Linux helper tests and systemd syntax/dependency validation passed; actual installation and reboot remain unqualified. Demonstrate certificate renewal, fresh security feeds, scheduled backups and isolated restoration using the released installer. |

Source locations: [foundation phases](../scripts/install.sh),
[company shell entry](../deploy/installer/company-install.sh),
[full CLI](../deploy/installer/company_full_cli.py),
[source-owned execution](../deploy/installer/company_source_owned_execute.py),
[configuration and verification](../scripts/bootstrap.py),
[maintenance commands](../scripts/autosoft.sh).

## Next executable milestone

Finish **one complete signed installation on a fresh Rocky Linux 10 VM** using
the same published artifacts an external IT operator receives. Use a disposable
VM with an agreed OS-reinstallation fallback. If existing data must be preserved,
use a verified recovery copy and a working recovery path before changing the host. Removing
application files from an existing host is not a clean operating-system install.
Record the installer commands and versions,
then verify these outcomes:

1. One guided command completes and reports working admin/apps/identity URLs,
   protected owner credentials, certificate trust steps and recovery instructions.
2. A rerun preserves configuration, accounts and data; an interrupted run gives
   a precise recovery action without requiring source edits.
3. Reboot restores services. A failed encrypted-volume unlock leaves container
   services stopped; restoring the key restores access without formatting.
4. A nontechnical administrator creates and publishes an app, invites a local
   user, requests an update and understands any required approval or failure.
5. Backup restoration into an isolated target preserves documents and app state.

After this passes, repeat the same artifact on the other three OS targets. Do
not replace a failing safety check with a bypass to complete this milestone.

## Checks run during this review

The completed-preparation continuation passed 72 distinct Linux component
cases across retained runs: 63 earlier cases plus nine cases after a fixture-only
correction. The failed run is preserved. Tests cover current configuration, Git
seed and runtime-pair checks, genuine new Bash parent admission, preserved old
records, no replay and guidance for the actual unfinished phase. Signed-source
acquisition and host effects remain modeled; no VM installation, reboot or public
startup is qualified by these cases.

The guided foundation continuation passed 43 distinct Linux component cases.
The checks exercise genuine Bash parent handling and the original record and
effect readers; signed-source acquisition and host effects are modeled. They
do not install packages, create encrypted storage or qualify recovery on the VM.

[Source-scan coverage](source-scanner-coverage.md) now checks the exact immutable
dependency lock and scanner report structure instead of treating an empty
report as sufficient evidence. It passed 69 meaningful component cases plus
one process helper, including the intended UID/GID 10001 filesystem permissions.
Live Trivy, sandbox and SELinux acceptance remain open. Combined reports now
require a consistent feed snapshot, with passing Go, Python and control API
component tests. Feed refresh remains disabled pending bounded acquisition,
safe activation and live scanner compatibility checks.

The administration interface passed type checking, 116 distinct UI cases and a
local build. One case was rerun successfully outside a restricted Windows
temporary directory after a filesystem permission failure, without a code
change. A subsequent loopback browser check used the actual control service and
built interface with fresh development data and no configured model credentials
or runtime broker. It confirmed the first-request setup pause and progress after
reload. It also found and corrected welcome-screen scrolling, access-error
guidance and a telemetry text encoding issue. The updated source passed type
checking, a build, 25 affected regression cases and browser checks of all three
fixes. These Node 22.19 development checks do not establish Node 24 production
acceptance, real owner sign-in, first-time user acceptance or live deployment.

A fresh Rocky Linux 10.2 VM passed 42 network-control tests (162 including
subtests), 11 native installer-source cases and five shell syntax checks. Three
Git-dependent source cases were skipped because Git was not installed on the
base VM. After the current archive-layout update, the
[runtime archive verifier](runtime-archive-verification.md) passed all 23 native
cases on that VM. The [storage fault harness](storage-fault-qualification.md)
also passed all 12 component cases, including four private mount-namespace
fixtures using the original guard and library. These 35 cases had no skips;
SELinux remained enforcing, and the host mount table was unchanged. They used
synthetic configuration, executed no runtime binary or cryptsetup operation,
and did not install the platform, create its encrypted volume or qualify reboot
recovery. The remaining release and activation blockers above still apply.

The initial security gate also refuses unavailable advisory coverage for bundled
third-party host runtimes; a clean distribution-package scan alone is insufficient.

The five existing installation-budget controls passed locally. They verify
finite positive limits and reject malformed/zero/infinite inputs before secrets
are written. Bash syntax and both new help paths passed on Windows Git Bash;
the missing-bootstrap path returned a clear error before performing any install
action. These checks do not qualify native Linux installation or reboot.

Nine installation-status tests cover fresh and partial state, retained foundation
completion, inconsistent confirmations, unreadable/linked/oversized records,
secret exclusion, no filesystem changes, and early shell dispatch. Complete-source
archive tests preserve Apache/public metadata and CI workflows byte-for-byte and
continue to reject credential paths. Native installation acceptance remains open.

The schema4 installed host projection now also includes the signed status
checker. The legacy 44-file release catalog is unchanged. Across seven Linux
suites, 113 component cases passed without skips, including the copied
maintenance command resolving its installed path through configuration, reporting
a pending quota stage, rejecting conflicting records and leaving fixture data
and parent mounts unchanged. Signing and ownership collaborators were synthetic;
this does not establish full VM installation or recovery.

Further component checks exercise the actual Source terminal journal filename,
the initialized runtime pair, and the captured owner identity dependency. The
source terminal fix passed five native cases plus 50 backend controls; the pair
passed ten native filesystem/Bash cases using synthetic authority or host state.
[Captured identity checks](captured-owner-identity.md) cover the full dependency
chain. These results do not substitute for a signed installation, live owner
login or VM reboot test.

[Native rendering](native-rendering.md) adds 36 reviewed component cases covering
the original renderer's actual file writes and independent readback, real
OpenSSL, fixed synthetic Docker responses, package assembly and genuine Bash
admission with synthetic effects. They do not establish complete signed-worker,
actual Caddy/SELinux or encrypted-VM acceptance.

The preparation continuation passed 50 Linux cases without skips: 16 journal and
record controls, eight private mount-namespace entry/recovery cases, and 26
affected configuration, runtime and package controls. The native cases used the
original parent-process checks with synthetic effects; parent mounts and source
files were unchanged. They cover interrupted execution/verification, changed
requests, tampered records, stale confirmation and interrupted finalization.
These checks qualify the preparation components only. Signed execution against
real infrastructure, identity, public startup and VM recovery remain pending.

The [private initialization composition](native-private-initialization.md) passed
115 Linux fixture cases with zero skips. They cover the six-stage live-parent
sequence, stale confirmations and interrupted children, current engine-catalog
binding, isolated identity provisioning and independent policy readback. Combined
filesystem cases retain the original source verifier, infrastructure inputs and
storage records across identity workspace creation, and reject source/storage
changes. Source inputs and the parent mount namespace remained unchanged.
Signatures, Docker/Keycloak, mount proof and some journal admission collaborators
were explicitly synthetic. These results do not qualify actual signed setup,
public access, browser MFA, backups, reboot or the supported OS matrix.

The [runtime loader check](company-runtime-loader.md) now accepts the actual
compiled runc/libseccomp pair's documented loader dependency while retaining
exact authenticated dependency matching. Seven actual-binary data checks and
54 Linux component tests passed. Neither check executed a runtime product or
qualified package installation, OS compatibility or reboot recovery.

The [private quota continuation](native-private-quota.md) passed 112 Linux cases
without skips: 36 new quota/closed-identity cases and 76 affected regressions.
These cover the seven-stage original-parent sequence, exclusive unit files,
separate-process journal locks, PID/Unix peer checks and changed-unit/identity
refusal during the bounded supervisor. No actual systemd service, Docker, VM or
encrypted-volume operation ran. Inputs and parent mounts remained unchanged.
This is component evidence; full installation and public startup remain
unqualified.

The [private-session recovery continuation](private-session-recovery.md) passed
57 distinct Linux component cases without skips: 17 recovery cases in the first
run, then one corrected fixture assertion and 39 affected cases. The prior
failure remains recorded. Actual Bash/parent guards and the actual identity
file helper verify no replay and preserve unknown effects; synthetic workers
supply the installation effects inside private mount namespaces. These checks
do not qualify signed-VM interruption recovery or a complete public installer.
