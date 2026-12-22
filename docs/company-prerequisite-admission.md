# Native prerequisite admission without package changes

`deploy/installer/company_prerequisite_runtime.py` observes an exact prerequisite
profile that requires **no package changes**. Its code and the schema module are
included in the company packager's closed source registry, with matching worker
allowlist and byte checks. The worker has an optional, parent-authorized
readback entry; packages with authenticated no-op metadata bind it into the
shell parent's prerequisite stage and require two matching fresh observations.
No real prerequisite profile is included in a released company package. It does not install
Python, OpenSSL or other prerequisites, qualify evidence, grant approval, or
record installation completion.

The company-authenticated worker supplies the schema module, native station,
platform observer, installation-lock authority check and independent digests.
Administrator request data cannot select these collaborators or authenticate a
profile, backend or database companion.

## Data and trust boundaries

First validate the profile with `company_prerequisites.bind`. Then call
`bind_noop` with that binding, an independently authenticated database companion,
its expected digest, and the independently authenticated backend digest. The
adapter rejects a nonempty transaction, any artifact, or any difference between
baseline and final package, tool or alias identities.

The canonical JSON database companion contains exactly:

| Field | Required value |
|---|---|
| `schemaVersion` | `1` |
| `scope` | `COMPANY_PREREQUISITE_RPMDB_BASELINE` |
| `profileSha256` | The independently authenticated profile digest |
| `packagesSha256` | Digest of the complete canonical baseline software inventory |
| `databasePath` | `/usr/lib/sysimage/rpm` on Rocky 10 or `/var/lib/rpm` on Rocky 9 |
| `files` | Sorted, unique `{name, bytes, sha256}` records for the complete frozen directory |

The matched platform fixes the physical RPM database directory. The reader
refuses other directories and symlink substitutions. Both versions allow
`rpmdb.sqlite`, `rpmdb.sqlite-wal`, `rpmdb.sqlite-shm` and `.rpm.lock`.
Rocky 10 additionally allows `.rpmdbdirsymlink_created`. The main file must be present and match
the profile. A present WAL must be empty. The complete set is limited to
256 MiB. An unexpected member, including a rollback journal, fails admission.
The producer must establish the complete logical inventory and coherent
database capture; this consumer does not manufacture that evidence.

The full database binds auxiliary records, including installed public keys.
They are not counted as software packages. Binary package epochs stay intact;
this adapter neither calls nor qualifies the separate source-only host
remediation decoder.

## Observation and independent verification

`readback` uses the existing native station's protected file observations and
descriptor ledger. It holds every database directory ancestor and file, checks
complete directory membership and permissions, hashes the database twice, and
rejects replacement or drift. Empty lock/WAL files are supported without
relaxing checks on ordinary executables.

Each executable is measured at its physical path. A schema 2 alias is measured
as a root-owned symlink with an exact same-directory literal target, checked
before and after observation. The target must already be a separately measured
physical executable; the adapter does not follow an alias to discover its
target. For example, `/usr/bin/python3` may explicitly point to `python3.12`
while `/usr/bin/python3.12` carries the executable byte digest.

The current platform, OS release bytes, complete frozen database, tools and
aliases must match the profile. Installation-lock authority is checked
throughout the bounded observation. Evidence freshness is checked at admission
and completion of the readback. The operation has a 120-second deadline and a
1-GiB aggregate read bound. Descriptor-close failures retain the native station's
unknown-resource ledger and prevent success.

The adapter calls the schema's baseline and final readback validators. Because
the complete database is byte-identical to the authenticated companion, it can
reuse that producer's complete software inventory without opening SQLite or
querying the live RPMDB. It executes no package manager or measured tool and
writes no host files.

The caller must perform a separate fresh `readback` before accepting earlier
evidence with `verify_evidence`. Both results keep
`qualificationEvidenceVerified`, `applyAuthorized` and `completionRecorded`
false. Only the separately implemented authenticated installer may decide
whether evidence is sufficient and write its stage confirmation.

## Protected external inputs and worker action

For a company engine catalog, both `build-package.py` and
`build-guided-private-package.py` require `--prerequisite-profile` and
`--prerequisite-snapshot`, their separate `--prerequisite-*-sha256` arguments,
and an independently chosen `--prerequisite-platform` such as
`rocky:10.3:x86_64`. The catalog must contain an exact match for this platform.
Both input files must be protected absolute paths outside the source
tree. The producer checks their digests and no-op contract, and binds the
profile's backend identity to the actual embedded runtime module bytes.

For a [Rocky 9 prerequisite profile](company-prerequisites.md#rocky-9-interpreter-requirements)
the producer binds the guided, foundation, preparation and initialization
commands to `/usr/bin/python3.12` before hashing the delivery. Keep
`/usr/bin/python3` under OS control. The authenticated foundation checks the
standard library TOML decoder before opening an installation session.
Use a fresh delivery when the target or prerequisite evidence changes.

The emitted worker includes only a bounded metadata record: schema 1, scope
`COMPANY_EXTERNAL_NOOP_PREREQUISITE_INPUTS`, expected platform, backend digest,
and the size and digest of each input. The canonical data files are emitted
separately as `<profile-sha256>.profile.json` and
`<snapshot-sha256>.rpmdb.json`; they are not embedded in the worker. A company
deployment must stage those exact root-owned, mode `0400` files under
`/opt/autosoft-company/bootstrap/prerequisites/`, with protected ancestors.
The containing `prerequisites` directory must have mode `0700`. The
[guided placement command](guided-private-installation.md) creates this
directory and verifies both files when copying the delivery to the host.

The authenticated worker's `--prerequisite-action` entry derives the
`prerequisites-readback-v2` action from the exact request, full worker digest,
input digests, backend and metadata. Its `--prerequisite-readback` entry requires
the existing live installation parent, stage `prerequisites`, and that exact
action. It holds and verifies both data files while observing the current host.
The closed installation request cannot supply file paths, expected digests,
modules, collaborators or qualification decisions. Without optional company
metadata these entries refuse to run. The vendor-v1 foundation path remains
separate; company-v2 package installation requires this authenticated input.

`company_prerequisite_inputs.verify_previous` obtains another fresh readback
itself before comparing an earlier observation. It cannot accept a caller's
assertion of a current result. Neither this API nor the worker entry writes
`prerequisites.confirmed`, other installation markers, or package state.
Their outputs retain `independentConfirmationRecorded` and
`completionRecorded` as false. The existing historical prerequisite-v1 journal
format is not relabeled or accepted as this new action.

For a package containing this metadata, `company-install.sh` invokes the full
readback twice under the same live action. The first invocation uses the stage
API; the second uses the independent verification API. Each returns only the
digest of its full deterministic observation. The parent writes those results
exclusively to mode `0600` files named `first` and `second` in a new mode `0700`
`observations-<session>` directory alongside the input files. It checks and
syncs the records, compares both exact digests, then writes the prerequisite
stage confirmation. No overall installation completion follows from this
prerequisite stage alone. Failures preserve the observation files and unresolved
intent; there is no automatic replay or adoption of partial observations.

The metadata-bearing path refuses a missing Python or OpenSSL executable with
`supported_prerequisite_bootstrap_required`; it never falls back to an ambient
package installation. Packages without this metadata retain the historical
v1 branch for compatibility. That historical fallback remains unqualified for
clean-install acceptance. Completed-foundation inspection uses the exact v2
action when metadata is embedded and refuses an absent or substituted v1
prerequisite stage. Metadata-absent workers retain their original v1 parser.

## Company-v2 package phase

Before any company-v2 package-phase effects, the worker requires the exact v2
prerequisite intent and confirmation already held by its live foundation
parent. It then holds the external inputs and measures the complete no-op
baseline again. The resulting observation digest must equal the separately
confirmed digest, with current freshness, database, executable and alias
checks still passing. A historical confirmation alone cannot start this phase.

The worker binds those exact action and observation digests into the fixed
signed Bash phase. The phase no longer installs distro prerequisites through
ambient repositories. Its four verified local company RPMs are installed with
DNF plugins and all repositories disabled and cache-only resolution; missing dependencies fail
instead of being fetched. Existing signature, package-content, runtime-gate
and independent installed-package checks remain in force. Vendor-v1 retains
its existing behavior and is not treated as this v2 evidence.

Post-install verification requires the same held prerequisite confirmation,
then measures the installed engine packages. It does not incorrectly demand
that the pre-install database still match after the intended RPM transaction.
This integration supplies a prerequisite precondition, not company release
authority or security qualification. No real profile or engine catalog is
issued by these components.

## Remaining integration

No real profile, database companion, authenticated backend or producer decision
is shipped here. Embedding module source and optional input metadata does not
supply that missing authority. The company must qualify and authenticate a real
profile and companion. The shell integration can confirm only the exact no-op
measurement; it does not qualify a producer's security, licensing or provenance
evidence. Native synthetic parent tests are separate from actual profile and
signed-foundation acceptance. The read-only worker entry cannot itself make
the parent confirmation decision.
The existing 512-KiB worker and 32-KiB shell entry limits remain unchanged.

A host that already has Python and all prerequisite packages does not prove
installation on a fresh minimal VM. The separate additive Rocky runtime phase
is implemented but still requires a real packet and native transition
qualification; it does not add transaction authority to this no-op adapter.
This module does not make the ambient apt/dnf fallback a qualified path.
The guided producer now accepts the same five prerequisite input arguments and
forwards them to its separately packaged foundation worker. Its version 2
delivery receipt includes exactly two additional members under
`prerequisites/`: the hash-named profile and database companion. Their names,
sizes and digests come from the authenticated foundation metadata. Delivery
inspection parses those literal assignments and verifies captured source hashes
as data; it does not execute delivered source to discover file names.

The guided entry, request intake and pre-Python placer verify that same closed
member set. Placement creates a mode `0700` prerequisite directory, holds its
identity while copying the mode `0400` files, and records the version 2 receipt
and 13-file count. An incomplete copy or replaced directory cannot be adopted
or completed on a rerun. Legacy delivery-v1 retains its exact 11-file placement
and does not accept v2 data members. The 4-MiB package and existing entry limits
remain unchanged.

The guided foundation handoff invokes the same metadata-bearing packaged
worker. The native-retention module's raw foundation template is only a utility
in later stages, so no unused prerequisite modules were added there. These
delivery controls do not qualify a real profile, bootstrap missing Python, or
complete signed foundation and full-platform acceptance.

Run the focused tests as an ordinary user:

```sh
python3 -I -B tests/test_company_prerequisite_runtime.py
python3 -I -B tests/test_company_prerequisite_packaging.py
python3 -I -B tests/test_company_prerequisite_inputs.py
python3 -I -B tests/test_company_prerequisite_parent.py PortableTests
python3 -I -B tests/test_company_prerequisite_limits.py PortableTests
python3 -I -B tests/test_company_prerequisite_phase.py Tests
python3 -I -B tests/test_company_guided_prerequisites.py PortableTests
```

The tests use synthetic profile and filesystem collaborators. They cover
database/WAL and alias drift, content replacement, unknown sidecars, mismatched
independent digests, lost authority, expiring evidence and descriptor cleanup.
The external-input tests also exercise producer emission and worker dispatch,
input tampering, request-injected authority and fresh readback verification.
The seven native parent cases require a protected Linux root test directory
and a private mount namespace; they exercise the original Bash lock and Python
parent verifier with a synthetic worker. They never query an RPMDB or install
packages. Root-controlled native qualification runs these cases separately.
They do not install packages or substitute for native VM acceptance.
The phase tests exercise stale or missing confirmations, changed current
inputs and the actual worker dispatch with synthetic collaborators. Two
additional Linux Bash cases use a stub package command to verify rejection
without proof and the exact four-file, repository-disabled arguments.
The guided tests cover exact v2 membership, source/data tampering, v1 downgrade
attempts and data-only literal parsing. Their separate native cases use only a
private `/opt` mount for placement, directory-race checks and synthetic request
intake; no package, service or encrypted-storage action is performed.

The November 30 Linux delivery runs completed 66 checks across two runs: 48
passed in the first run, and the corrected follow-up passed the remaining 13
legacy guided cases plus five protected-fixture admission regressions. The
original failure was the legacy test's `/srv`-only fixture assumption; protected
`/root` scratch directories are now accepted with canonical paths, root ownership,
nonwritable ancestry and mode `0700` leaves. Symlinks and writable ancestry are
refused. The second run confirmed the original builder baseline and unchanged
source. These results cover delivery and synthetic handoffs, not a qualified
real prerequisite profile or a complete platform installation.

The authenticated prerequisite entry also checks its process file-descriptor
limit before creating admission records or taking the installer lock. If its
finite soft limit is below 4096, it raises only that original Bash process's
soft limit, within the inherited hard limit, and verifies both values again.
An insufficient hard limit, failed change or changed hard limit refuses the
entry. The check does not edit host limits configuration. The legacy entry
without prerequisite metadata retains its existing behavior.

This follows a read-only test-VM observation of an inherited soft limit of 1024
and hard limit of 524288. The November 30 Linux regression run passed all 65
related checks, including six real Bash limit cases and the existing parent,
packaging and guided delivery cases, with no skips. The original builder
baseline and all source hashes were unchanged afterward. These are component
checks; the primitive VM observation and these tests alone do not issue a
prerequisite profile or establish complete installation acceptance.

A subsequent November 30 test consumed an explicitly issued no-op profile on
the actual Rocky 10.3 VM. The real packaged worker checked its 408 software
packages, complete five-file RPMDB, two executables and one alias twice under
the original Bash admission lock. Both digests matched a separate actual-host
readback, and only the prerequisite stage was confirmed. The test deliberately
started the child with soft limit 1024; the original Bash raised it to 4096 while
the hard limit remained 524288. Boot, kernel, SELinux enforcement and database
contents remained unchanged.

The test used private `/etc` and `/opt` mount views for journal and input files,
with the real host database and executables visible. It created no host package
transaction or installer completion. Its decision used the original security
evidence expiry and authorized only this read-only test. The full company entry,
engine catalog, production profile and complete foundation acceptance remain
separate requirements.

The preceding additive Rocky runtime phase is documented in
[company-runtime-bootstrap.md](company-runtime-bootstrap.md). Its company
producer mode resolves the pre-Python authentication boundary separately from
no-op admission. It is not authorized by the prior no-op trial and requires its
own fresh, reviewed package closure and native qualification.
