# Guarded ACME work in progress

Guarded ACME execution is still refused before certificate changes. The tested
self-signed refresh does not authorize creation of a Lego container. Initial
ACME issuance must also finish before the company installer can confirm public
service startup. Its producer/consumer branch and required output manifest are
now implemented, but the explicit native qualification gate remains closed.

`company_acme_authority.py` is an inactive data contract for the existing company
parent. It projects the held signed Compose/image configuration, installation
settings, exact provider-specific DNS input identities, observed local image
identity and phase-specific network identity. Initial issuance binds the exact
observed ordinary Docker bridge while the engine is otherwise empty. Renewal
requires the retained `autosoft_outbound` bridge; neither phase may use the
other's network or fall back to host networking. The contract grants no authorization and executes
nothing. An arbitrary caller cannot set its authorization, native qualification
or producer-action flags to true. The proposed resource profile remains subject
to testing with the actual qualified Lego image.

Render action reconstruction now has a distinct initial-issuance digest that
includes the protected installation bytes. The existing self-signed digest and
parent confirmation format remain unchanged. The initial renderer consumes that
action and original-parent confirmation; renewal still needs its separate
retained maintenance binding. The native operation uses one owned container, a durable
create/start intent, exact profile readback, bounded output and execution,
terminal reconciliation and exact stopped-container cleanup. Unknown issuance
outcomes must not trigger a new order automatically. Credentials must remain out
of command arguments, logs and exported inspection records. Old boot records
must not be treated as permission to create this new maintenance container.

The lifecycle source declares one create/start operation, retains ambiguous
results, validates captured state before publication, and never repeats an
unknown order. Provider-specific literal credential keys exclude arbitrary Lego
hooks/configuration overrides. A separate captured-byte verifier uses sealed
key/chain descriptors and in-memory TLS with explicit trust, exact DNS names,
key retention and expiry checks; it does not claim that a live endpoint served
the certificate.

Writable state is being integrated through a preallocated 512 MiB XFS image on
encrypted storage, with exact loop-device and daemon-visible mount checks.
Sampling a bind directory is not a capacity limit. Successful bounded state
export must precede exact unmount/detach and removal of that operation's backing
file. Failed or uncertain images remain for IT reconciliation. No-op daily
checks must not create these images. Native filesystem/SELinux enforcement,
retention recovery and the separate renewal consumer remain pending. Successful
state is copied to root-owned, read-only files and fully reread before backing
storage is released. Input credentials use separate captured, read-only files.
An uncertain start, detach, publication or descriptor close cannot be replayed
or recorded as a completed operation.

Storage executable pins are projected from the existing independently
authenticated prerequisite profile and companion. Schema 3 permits the signed
`util-linux-core` mount and umount files to retain their exact `04755` mode;
losetup and mkfs.xfs retain `0755`. A missing profile does not adopt installed
files, renew evidence dates, or qualify these effects. The normal Docker/Compose
transport keeps its original executable set; the packaged ACME subclass adds
only these four exact roles and checks their modes.

The official Lego v5.5.2 source was retained at commit
`452dc82113609488fb680acf8fc72712b1794f8d`. Its
[run implementation](https://github.com/go-acme/lego/blob/452dc82113609488fb680acf8fc72712b1794f8d/cmd/cmd_run.go)
handles both initial orders and renewal; the
[renewal implementation](https://github.com/go-acme/lego/blob/452dc82113609488fb680acf8fc72712b1794f8d/cmd/cmd_run_renew.go)
supports retaining the existing leaf key. This source inspection does not
authenticate a container image or qualify its native profile. The acquired
release image configuration declares `/lego`, working directory `/`, and
`EXPOSE 80`; that last field is image metadata, while every actual host port
binding remains forbidden. The development Dockerfile's different entrypoint
is not accepted as the release layout.

Eighty-three ACME checks passed both locally and in the isolated Linux fixture run: 13 input contracts, 17
lifecycle/render-action cases, ten Docker profile cases, six loop/mount checks,
six authenticated tool projections, 13 command/cleanup cases, eight captured
state cases and ten producer/render integration cases. Eleven additional Linux
fixtures passed with real offline certificate verification and owned file
copies. Across two retained runs, 206 of the original 207 affected checks
passed. The remaining check measured the packaged worker 6,123 bytes above its
reserved 1536 KiB capacity target, while still below the 2 MiB delivery limit.
The original missing-template failure and the capacity result are preserved.
Both runs' independent before/after observations matched all eight host fields,
including the complete 408-package database evidence; no installation occurred.

A schema 3 package transport compresses captured ACME programs
while retaining each original source size and SHA256. Legacy package formats,
the 128 KiB decoded program limit, the 1 MiB decoded delivery limit and both
worker size checks remain unchanged. The new 72-case affected Linux packet
passed without skips, including the original capacity target, real legacy and
schema 3 loading, malformed compressed inputs, and native, public, boot and
guided producer bindings. Its nested output hashes and all 174 captured source
pins were independently checked; all eight host observations remained equal
and the fixture directory was empty. These overlapping regression cases are
reported separately from the historical 206 passes. Real ACME effects remain
disabled. The recorded 72-case run covered the earlier nine-program set.

The retained renewal increment adds a distinct tenth program and a schema 2
boot binding. Only the original authenticated public/boot producer can bind
the initial issuance receipt, exact exported state cursor, existing public
key, provider inputs, source modules and four storage tools. The previous
no-ACME and exact nine-program packages remain accepted; partial or unknown
sets are rejected before any captured program executes. Installer evidence
dates remain historical records, not renewed installation authority.

The consumer reads only the bound operation's export, checks every captured
file, preserves the existing key, and uses the existing bounded ACME lifecycle.
A certificate that is not due creates no ACME workspace. Publication and the
final boot-binding update take the same exclusive lock as guarded maintenance;
shutdown holds the same exclusive directory lock and never needs ACME state or credentials.
The exact new export is read again before its cursor can replace the old one.
Incomplete or uncertain child records block another renewal and boot start;
they do not authorize a retry or prevent exact retained shutdown. Status reports
recorded completion only, not current certificate or service health.

This increment remains behind an unconditional live qualification refusal,
before a pending record or certificate edit. Its 134 distinct Linux component
checks passed across two retained runs: 32 in the first run and the remaining
102 in a fresh successor. The first run exposed a test fixture that patched a
different loaded module's unit path; the correction changes only that fixture,
and the original failure is preserved. The new coverage comprises 20 portable
authority/compatibility cases and 13 protected state/publication cases; 101
affected regression cases retain the existing self-signed, boot, public and
package behavior. There were no skips. Both runs' nested output hashes and all
179 source captures were audited, all eight host observations remained equal,
and fixture retention was empty. These component counts overlap earlier
regression evidence and are not added to it as new distinct coverage.

The full inert catalog/public-and-boot producer emits a 1,520,674-byte worker,
below the unchanged 1536 KiB target and 2 MiB limit. Its quota parent remains
32,716 bytes. The synthetic retained boot binding is 12,226 bytes and the full
unit is 16,963 bytes, below their existing 16 KiB and 32 KiB limits. These size
fixtures issue no catalog or profile authority. No live renewal, DNS provider,
storage mount or Lego image is qualified by these tests.

No fixture executes mount, loop, XFS, Lego, DNS or Docker actions. The actual
Lego image, DNS providers, storage effects, initial issuance and renewal remain
unqualified. Real effects remain disabled; the retained maintenance consumer
still refuses ACME before certificate changes.

```text
python -I -B tests/test_company_acme_authority.py
python -I -B tests/test_company_acme_lifecycle.py
python -I -B tests/test_company_acme_profile.py
python -I -B tests/test_company_acme_storage.py
python -I -B tests/test_company_acme_tools.py
python -I -B tests/test_company_acme_commands.py
python -I -B tests/test_company_acme_io.py
python -I -B tests/test_company_acme_render.py
python -I -B tests/test_company_acme_renewal.py
```
