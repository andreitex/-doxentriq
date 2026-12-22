# Additive Rocky runtime bootstrap

The guided company producer can emit a preceding Bash phase for a Rocky 9.9
or Rocky 10.3 host that lacks Python or the OpenSSL command. This avoids requiring Python to
authenticate the plan that installs Python. The IT operator must authenticate
the emitted entry through the company delivery channel before running it.
The entry accepts only the optional `--status` command, downloads nothing, and contains only
closed tables compiled from an independently authenticated company plan.

This is implementation under qualification. No production bootstrap plan or
RPM packet has been issued, and the phase has not installed packages on a clean
VM. The original Rocky test VM already contained Python and lacked the OpenSSL
command; its later no-op prerequisite test does not qualify this transition.
Rocky 9.9 has synthetic coverage only. No OS version has passed the full
bootstrap, installation and recovery sequence.

## Company preparation

Use the existing `deploy/installer/build-guided-private-package.py` producer
with `--runtime-bootstrap-plan` and `--runtime-bootstrap-plan-sha256`, the
company fingerprint, source root and a fresh output directory. This mode emits
only `doxentriq-runtime-bootstrap.sh`. It cannot be combined with an engine
catalog, an already-issued prerequisite profile, request defaults or a guided
placement output. Normal guided v1/v2 delivery membership and limits are
unchanged.

The plan is canonical ASCII JSON, at most 512 KiB, with scope
`COMPANY_ADDITIVE_ROCKY_RUNTIME_BOOTSTRAP` and schema version 1. It binds
one exact Rocky x86-64 platform, the complete prior and proposed software inventory,
the complete frozen RPMDB with empty WAL, OS-release bytes, physical RPM
tools, expected final Python/OpenSSL executables, a literal Python alias, one
vendor key, and exact RPM artifact hashes and sizes. The public-key record is
explicitly separate from software inventory. The key description hash is for
the exact native `rpm -q gpg-pubkey --queryformat '%{DESCRIPTION}\n'` bytes and
must be measured during qualification; it cannot be guessed from an armored
key's presentation.

| Target | Physical RPM database | System Python alias | Additional runtime |
|---|---|---|---|
| Rocky 9.9 | `/var/lib/rpm` | `python3.9` | `python3.12` and the matching `python3.12-libs` package |
| Rocky 10.3 | `/usr/lib/sysimage/rpm` | `python3.12` | None |

Both plans bind `.rpm.lock`, `rpmdb.sqlite`, `rpmdb.sqlite-shm` and
`rpmdb.sqlite-wal`. Rocky 10.3 also requires `.rpmdbdirsymlink_created`.
The generated entry checks this exact set before and after the package
transaction. The release file digest and literal OS name and version must
match the selected target. Keep the system alias unchanged when adding
[the Rocky 9 interpreter](company-prerequisites.md#rocky-9-interpreter-requirements).
The producer checks each physical executable against its exact package owner.
Before importing a key or installing software, the entry rechecks the approved
bytes of existing tools and refuses occupied destinations for missing ones.

The company must independently review the referenced metadata, solver,
qualification, security, license, scriptlet, payload and recovery reports.
Their digests and original evidence timestamps belong in the plan. The producer
checks consistency, independent plan digest, company identity and freshness;
it does not manufacture report authenticity, security qualification or a
signing decision. Replacing timestamps does not refresh evidence.

Only missing packages may be added: at most 32 RPMs and 256 MiB in total.
The full final inventory must equal the baseline plus those exact packages,
and must provide both Python and OpenSSL. Replacements, erasures, multiple
installed versions and additions affecting the kernel, release, RPM/DNF,
glibc, systemd or SSH stack are refused. A dependency requiring an upgrade
needs a separate reviewed host-maintenance transition.

Deliver the independently reviewed packet to the fixed path printed by the
producer, `/opt/doxentriq-runtime-bootstrap/<plan-sha256>`. It must be
root-owned mode `0700`, containing only `vendor-key.asc` and the numbered
`00.rpm`, `01.rpm`, etc. files described by the plan, each root-owned mode
`0400`. The generated entry checks exact membership, sizes, hashes, ownership,
ancestry and stable file identities. Package payloads stay outside the existing
4 MiB guided source package. The producer does not acquire or install them.

The separate packet directory keeps `/opt/autosoft-company` available for
[guided placement](guided-private-installation.md) after the host has its
final prerequisites. Older deliveries that used a directory inside
`/opt/autosoft-company` retain their original paths and receipts. If an earlier
attempt created that directory, preserve it for IT review. Moving an old packet
or rerunning it under a new path cannot establish a fresh installation.

## Runtime and interruption

The original Bash installer admission lock remains held by the original
parent. A fresh, protected evidence directory under
`/var/lib/doxentriq-runtime-bootstrap/<plan-sha256>` is required, with at least
3 GiB initially free. The phase copies the frozen RPMDB and queries only the
private copy for its preflight inventory. A separate private key database must
contain exactly the approved key and description. Every RPM must match its
declared identity and pass native signature verification with explicit signature
requirements. An exit code alone is insufficient. The verbose result must show
a successfully verified signature. Missing signature evidence, digest-only
output and failed signatures stop the phase.

If the live key is absent, its import is a separately journaled host mutation.
The parent confirms it only after a fresh private snapshot proves the exact
software inventory plus that key. The offline RPM transaction first performs
its native test, then installs the exact local closure with normal vendor hooks.
There is no dependency download, autoremove, replacement switch or skipped
scriptlet. Native RPM access, including its test operation, can change database
metadata; the implementation does not claim that such access is byte-neutral.

Each live mutation gets an original-parent intent before invocation. A failed
or interrupted stage remains unconfirmed and blocks another session. An existing
evidence directory also blocks replay. Timeout or lost transport is an uncertain
outcome requiring inspection of the saved operation, never a reason to run the
same bootstrap again. The helper does not implement automatic repair or a
package rollback. Recovery must follow the independently reviewed plan.

Run the same authenticated entry with `--status` to read its original-parent
journal before Python is available. It explains whether key import, package
installation or final confirmation is recorded, what remains unconfirmed and
the safe next step for IT. Missing, malformed or orphaned records cannot produce
a success claim. Status performs no RPM query, package action, stage confirmation
or lock acquisition. It can describe an expired packet's historical records;
this neither refreshes its evidence nor authorizes resume or replay. A confirmed
journal record describes the earlier observation, not current installed state.

After installation, fresh private inventory and key readback must match the
exact final state, and physical Python/OpenSSL plus the Python alias must match
their approved bytes. Only this runtime phase is completed. A new prerequisite
profile based on the actual resulting host is still required before foundation
installation. No earlier no-op profile authorizes these package actions.

The admission lock serializes Doxentriq installers; it does not prevent an
independent root administrator from running RPM. Native package-manager locks
and repeated state checks remain necessary. This phase trusts the qualified
base operating system, native package tools/configuration and reviewed vendor
hooks. Logs are retained; it does not impose a file-size limit on the package
process, because that would also limit files being installed. It does not claim
sandbox containment of an arbitrary malicious package or root administrator.

## Component checks

Run the portable contract tests with:

```sh
python3 -I -B tests/test_company_runtime_bootstrap.py ContractTests
```

The Linux root fixture cases run with a fresh protected test directory through
`DOXENTRIQ_NATIVE_TEST_ROOT`. They execute the actual emitted Bash functions and
original admission lock with controlled commands, verifying distinct key and
package stages, unconfirmed-operation replay refusal, packet tampering and
symlink rejection. They do not invoke RPM, import a host key or install a package.
Passing these checks does not replace native format, signature, transaction,
reboot or clean-OS qualification of a real company packet.

On December 1, the isolated Linux run passed all 24 component checks: 12
bootstrap data contracts, seven emitted-Bash phase cases and five existing
guided producer cases. Both completed and interrupted packet attempts were
covered, including refusal of a spent packet before a new admission session.
The original builder baseline and all 123 source pins remained unchanged, and
the fixture directory was empty afterward. No host package command ran.
CI runs the portable contracts as an ordinary user and the Bash fixture suite
in its existing Linux root job.

A subsequent December 1 run passed 30 checks, including six added status cases
for completed, unconfirmed, malformed, missing and orphaned journals. Current
package queries and time-based admission were disabled in those status fixtures;
status still reported only historical records and preserved the journals. The
same source and builder-baseline checks passed. This remains component evidence,
not qualification of a real missing-runtime package transition.

On December 20, all 33 bootstrap contract and Bash fixture tests passed on
Linux. The additional tests checked Rocky 9.9 package closure, exact OS and
database selection, collisions at runtime destinations and signature evidence.
These fixtures did not install RPMs or run a native Rocky 9.9 package manager.
