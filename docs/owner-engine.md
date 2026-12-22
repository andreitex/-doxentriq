# Verify an owner-reviewed engine bundle offline

Use the [engine inspection tool](../scripts/owner_engine.py) to compare a
delivered Docker, containerd, Compose and gVisor bundle with an independently
reviewed manifest. An ordinary IT account can run it without a signing key
or network connection. Nothing in the bundle is executed, extracted or
installed. The public source checkout does not include these binaries.

A successful check means the reviewed bytes match. It leaves service
activation, vulnerability checks, license review, system compatibility and
production approval to separate stages. The company's package-signing
requirements are unchanged.

## Before you start

Use a trusted copy of the script, Linux Python 3.11 or newer and the
distribution's `libzstd.so.1`. Rocky 9 uses `/usr/bin/python3.12` from the
[OS prerequisite step](owner-prerequisites.md). Debian 12 and 13 and Rocky
10 use `/usr/bin/python3`. Use a regular file for each input, with canonical
absolute paths. Do not use symlinks, hard links, devices or pipes.

Select the intended x86-64 OS release explicitly. Examples include
`debian:12`, `debian:13`, `rocky:9.9` and `rocky:10.3`. Rocky targets must
include the exact minor release, starting at 9.4 or 10.1. The target is a
declaration bound into the review. The command can run on a different
inspection machine and does not infer the destination from the local OS.

## On the review machine

Set the paths for your reviewed build. Use a new filename in a protected
directory for the manifest. In Bash, the following example refuses to
overwrite an existing file.

```bash
PYTHON=/usr/bin/python3
TARGET=debian:13
BUNDLE=/srv/review/engine.tar
MANIFEST=/srv/review/engine-debian13.json

(umask 077
 set -o noclobber
 "$PYTHON" -I -B scripts/owner_engine.py plan \
   --target "$TARGET" --bundle "$BUNDLE" > "$MANIFEST")
```

Check the exit status before reviewing the file. A refused plan can leave
an empty file created by the shell. Review all file identities, versions and
supporting build evidence against your approved inputs. Verify upstream
source, linkage and security evidence independently. To read the JSON
without changing its bytes, use `"$PYTHON" -I -B -m json.tool "$MANIFEST"`.

After approval, use `sha256sum -- "$MANIFEST"` and record the 64 hexadecimal
characters in a trusted deployment record separate from the delivery.
Transfer the original manifest and tar file intact. A digest supplied only
alongside an untrusted download provides no independent evidence of origin.
Never regenerate the approval from the received bundle to fix a mismatch.

## At receipt

Set `PYTHON`, `TARGET`, `BUNDLE` and `MANIFEST` for the receiving machine.
Use the same target as the reviewer. Set `APPROVED_SHA256` to the digest
from the independent deployment record.

```bash
"$PYTHON" -I -B scripts/owner_engine.py verify \
  --target "$TARGET" --bundle "$BUNDLE" --manifest "$MANIFEST" \
  --manifest-sha256 "$APPROVED_SHA256"
```

Exit code 0 returns a JSON receipt with `integrityVerified` set to true.
It includes the target, bundle and manifest hashes, engine and runtime file
counts, and whether a health probe was present. The fields
`signatureVerified`, `productionAuthorized`, `installed` and `servicesStarted`
remain false. Any other exit code means verification did not complete.
Preserve the inputs and ask the reviewer to reconcile the discrepancy.

The receipt describes files as observed during verification. A later
installer must independently recheck the inputs it actually consumes.

## Transport format for builders

- Supply an uncompressed tar containing ordinary root-owned files with
  canonical USTAR headers, zero padding and no explicit outer directories,
  links or extended metadata. Use relative member names beginning with
  `usr/` for the 27 engine files. The manifest displays their absolute
  destination names for review.
- Use the exact paths listed by
  [the maintained payload inventory](../tools/engine-rpm/producer.py).
  The eight executable files use mode `0755`. The remaining 19 files
  use `0644` and include the private libseccomp library, systemd units,
  SELinux policy sources and license materials. The total is limited to
  1 GiB. Every file gets its own byte count, mode and SHA-256 in the manifest.
- Include one `gvisor.tar.zstd` with mode `0600`. Use a single Zstandard
  frame with a declared decompressed size. The compressed limit is 128 MiB.
  The inner USTAR must use an exact
  [supported runtime layout](runtime-archive-verification.md) with two,
  seven, eight or nine executables, mode `0755` and at most 512 MiB of
  file contents. The manifest includes both SHA-256 and SHA-512 of the
  compressed archive plus an individual entry for every executable.
- The VM test transport also accepts `fixture/gvisor.tar.zstd` in place
  of the top-level runtime. An optional `fixture/health.tar` must be a
  mode `0600` USTAR of at most 16 MiB containing just the root directory
  `.` at `0755`, the file `fixture` at `0444` and the executable `health`
  at `0555`. All probe files are included in the review. The verifier
  never runs the probe.
- The tool checks x86-64 ELF headers for executable members and libseccomp.
  Support files and license materials are measured as opaque data. Security
  scans, ABI checks and actual execution tests remain necessary.

Run the synthetic Linux tests with
`"$PYTHON" -I -B tests/test_owner_engine.py`. They require no engine,
privileged operations, external services or signing credentials.
