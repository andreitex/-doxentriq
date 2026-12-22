# Prerequisite profile data contract

`deploy/installer/company_prerequisites.py` validates a proposed offline Rocky
prerequisite package set and compares it with supplied host observations. It is
an **inactive data component**. No qualified profile, package producer, native
package runner or installer integration is supplied by this module. It cannot
download, install, authorize or confirm a package transaction.

## Required inputs

The company producer or consumer must independently authenticate the profile
SHA256 and expected platform. The profile cannot select either trust anchor.
It must also supply the current UTC Unix time and a trusted native RPM EVR
comparator, which returns `-1`, `0` or `1` for two validated package identities.
Neither the comparator nor its implementation comes from profile data.

The version 1, 2 and 3 documents use scope `COMPANY_PREREQUISITE_PROFILE_DATA` and bounded,
canonical JSON: sorted object keys, compact separators, ASCII encoding and one
trailing newline. Duplicate keys, additional fields and noncanonical bytes are
refused. Its fields describe:

| Field | Required contents |
|---|---|
| `platform` | Exact Rocky 10 minor release or Rocky 9.4 and later 9.x minor release on `x86_64`, matching independently supplied company policy. Syntax acceptance does not establish vendor support. |
| `backendSha256` | Digest of the separately authenticated native backend. The decoder does not load or execute it. |
| `baseline` | OS-release and frozen RPM-database digests, complete sorted package identities, and expected tool file identities and package owners. |
| `changes` | Exact additions or paired upgrades, each bound to one RPM artifact digest. Downgrades, reinstalls, kernel changes, renames and architecture changes are refused. |
| `finalPackages` | The exact projected package set, preserving every unchanged baseline package. |
| `finalTools` | Expected tool paths, sizes, SHA256 hashes, ordinary executable modes and package owners, including Python and OpenSSL for request intake. |
| `baseline.toolAliases`, `finalToolAliases` (versions 2 and 3) | Explicit, sorted alias paths, literal targets and package owners. Each alias points directly to a separately measured executable in the same directory. Both arrays are required, including when empty. |
| `roots` | Exact ordered coverage of the 23 common prerequisite packages. On Rocky 9 append `python3.12` and `python3.12-libs` in that order. |
| `artifacts` | One bounded, content-addressed RPM per changed package, with signature, security, licensing, scriptlet and payload-evidence digests. |
| `evidence` | Metadata, solver, qualification, advisory, licensing, scriptlet and payload-report digests, plus actual retrieval, qualification and expiry times. |

Metadata retrieval must be at most 24 hours old; qualification cannot predate
retrieval or lie in the future, and validity cannot exceed 24 hours. Original
vendor publication times belong in the pinned metadata report. Renewing dates
changes the profile digest and cannot repair an independently authenticated old
profile. These checks do not inspect the referenced reports or prove that their
contents establish security eligibility.

The baseline and final `rocky-release`, `rocky-repos` and `rocky-gpg-keys`
identities must match the same externally selected minor release. Moving an old
baseline to a newer minor release requires a separate, explicit host-upgrade
plan; a prerequisite profile cannot silently perform that transition. Historical
profiles remain data only and do not establish current support or qualification.

Version 2 represents Rocky 10's `/usr/bin/python3` alias separately from its physical
`/usr/bin/python3.12` executable. The alias retains the exact literal target
`python3.12`; the executable retains its own content hash, size, mode and owner.
Both owners must be in the corresponding package inventory. Aliases cannot
replace a measured file, point outside their directory, form chains, or select an
unmeasured target. Required command paths must be present either as regular
executables or as these explicitly validated aliases. Version 1 retains its
original regular-file-only contract and refuses alias fields.

Version 3 preserves those alias rules and adds one narrow vendor-mode case:
`/usr/bin/mount` and `/usr/bin/umount` may have exact mode `04755` only when
their declared package is `util-linux-core` for `x86_64`. Each still requires
the independently bound package inventory, size, content hash and actual mode.
Versions 1 and 2 continue to require `0755`; other paths, owners and special
mode combinations are refused. This does not strip vendor bits or authorize a
mount operation. The no-op runtime compares the same held physical files and
never executes these tools. Synthetic checks include preservation of the
two exact modes and refusal after their bits change. No new native profile has
been issued by these tests.

### Rocky 9 interpreter requirements

The [enterprise Linux 9 Python packaging guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/installing_and_using_dynamic_programming_languages/index)
describes the system Python 3.9 and the parallel 3.12 suite introduced in 9.4.
The [Rocky 9 AppStream directory](https://download.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/Packages/p/)
lists the versioned packages. Keep the system alias pointing to `python3.9`
and measure both physical executables. The second executable must be
`/usr/bin/python3.12` owned by `python3.12`. Its standard library package must
match the executable package's epoch, version, release and architecture.

Rocky 9 accepts only schema 3 with identical starting and final package,
executable and alias inventories, empty changes and empty artifacts. The
company must provide a matching engine catalog. The [additive runtime
bootstrap](company-runtime-bootstrap.md) can render a separate Rocky 9.9 plan
to add missing interpreters and OpenSSL. Its package packet and the resulting
prerequisite baseline both need independent qualification. No live Rocky 9 installation or
security qualification has been demonstrated.

This data validation performs no filesystem resolution. The native producer and
consumer must independently verify protected ancestry, the alias's symlink type
and exact `readlink` bytes, its package ownership, and the target's regular-file
type and measured content. A matching profile does not make following an
unchecked live symlink safe.

## Readback and remaining implementation

`decode(...)` checks the document and complete package projection. `bind(...)`
returns a deeply immutable data binding. Signature verification, qualification,
installation and apply-authorization flags remain false.

`verify_readback(...)` compares fresh observations against either the baseline or
final profile. Baseline admission also requires the frozen RPM-database digest.
Final readback compares exact package and tool identities without assuming that
physical RPM-database bytes are unchanged after a transaction. A successful
comparison grants no authority, writes no completion record and cannot reconcile
unknown package-manager effects. Evidence expiry is checked again at readback.
Version 2 also requires a fresh explicit alias observation for either phase and
returns its digest. A changed alias is refused even when its new target is another
measured executable. No alias observations are accepted under version 1.

The [no-op prerequisite consumer](company-prerequisite-admission.md) now supplies
protected file, complete frozen-database and literal-alias observations, an
independently authenticated companion, and the original install-lock parent's
two-readback confirmation. Its company-v2 package phase requires fresh matching
proof and installs only verified local engine RPMs with repositories disabled.
The guided producer, placement and request intake carry the same exact versioned
inputs through to that foundation worker. A November 30 trial on the actual
Rocky 10.3 test VM consumed an issued, time-limited no-op profile for its 408
software packages, two executable tools and one literal alias. The unchanged
prerequisite functions and packaged worker performed two readbacks under the
original Bash admission parent and confirmed only that prerequisite stage.
Its journal and protected input paths used private mount views; the actual host
database and tools were read and remained unchanged. The full company entry and
foundation were not invoked. This is consumer acceptance for that test profile,
not a production profile or complete VM installation.

The company must still establish backend/comparator provenance, authenticated
current repository and RPM inputs, dependency closure, reviewed scriptlets and
licenses, fresh security evidence and independent verification of pinned reports.
The [additive Rocky runtime bootstrap](company-runtime-bootstrap.md) now has a
separate company producer mode and pre-Python Bash implementation; a real
reviewed packet, clean-OS transaction and recovery qualification remain pending.
It does not authorize nonempty transactions through this no-op adapter.
Historical vendor-v1 fallbacks retain their
compatibility behavior and remain unqualified for clean installation. This
module does not change [installation readiness](installation-readiness.md).

## Tests

Run from the repository root as an ordinary user:

```sh
python3 -I -B tests/test_company_prerequisites.py
```

The same command runs in the `source-hygiene` job of
`.github/workflows/public-source-readiness.yml`. The 37 component tests cover
malformed or modified profiles, exact platform and package projection, expiry,
root/artifact coverage, forbidden changes, immutable bindings and changed host
observations, plus exact alias/target bindings, missing or changed aliases,
traversal, chains, ownership, version compatibility and a no-change package plan.
Fixtures and the RPM comparator are synthetic. These tests perform
no native package operations and do not qualify an installer, operating-system
profile or recovery procedure.
