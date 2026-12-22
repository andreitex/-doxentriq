# Assemble an engine bundle offline

The [owner bundle assembler](../scripts/owner_engine_pack.py) packages
previously built Docker, containerd, runc, Compose and gVisor files for
review. It creates a deterministic `engine.tar` and a target-specific
`manifest.json`. It requires no network connection, running Docker daemon,
root access or personal signing key.

This is a packaging step. The checkout does not contain production binaries
or their approvals. You must already have the reviewed build outputs, four
inventory files and five independent SHA-256 digests. The assembler does
not compile software, install packages, run any supplied binary or start
services.

Assembly, bundle inspection, installation and engine verification block the
affected private libseccomp 2.6.1 build with SHA-256
`0b6fa97c5d7a662a2e1133c9ed67a85fd5dc73813439dcb2cd31d98c3be3b5eb`.
Preserve any existing installation and approval records. Request a reviewed
engine rebuild with the [upstream libseccomp security fixes](https://github.com/seccomp/libseccomp/releases/tag/v2.6.2)
and fresh evidence. Other builds still require independent security review.

## Prepare the review workstation

Use an unprivileged account on a controlled Linux workstation. Keep the
trusted checkout intact. The assembler uses the existing
[per-role path list](../tools/engine-rpm/producer.py),
[ELF verifier](../deploy/installer/company_engine_elf.py) and
[transport verifier](owner-engine.md). It requires Python 3.11 or newer
and the system `libzstd.so.1`. On Rocky 9 use `/usr/bin/python3.12`.
Allow several GiB of RAM and enough space for a new uncompressed bundle.

Use canonical absolute paths and regular files without symlinks or hard
links. The account or root must own the inputs. Other accounts must have
no write permission. Choose an absent output directory outside both input
directories, under an existing protected directory you own.

## Check the five inputs to the review

The inventory directory must contain exactly these four files. Each digest
covers the complete file, including its final newline.

| Filename | Independent digest variable |
|---|---|
| `doxentriq-engine.payload.json` | `ENGINE_SHA256` |
| `doxentriq-cli.payload.json` | `CLI_SHA256` |
| `doxentriq-containerd.payload.json` | `CONTAINERD_SHA256` |
| `doxentriq-compose.payload.json` | `COMPOSE_SHA256` |

The [RPM producer](../tools/engine-rpm/README.md) emits these canonical
schema 2 files under `INVENTORIES/`. Their scope is
`COMPANY_ENGINE_PACKAGE_PAYLOAD`. The scope identifies the inventory format.
It grants no company authorization. Each inventory fixes the role, package,
version, x86-64 architecture, file paths, sizes, modes, owner IDs and
SHA-256 digests. All four must share the same build revision and original
package release suffix. The containerd inventory also declares the private
libseccomp linkage used by runc.

Each role must also include its build record at
`/usr/share/licenses/<package>/SOURCE.json`. The assembler reads this ASCII
JSON file directly from the captured payload. It rejects duplicate keys
and checks the package, upstream version, role and license archive digest.
Every executable and the private libseccomp library must appear exactly
once in `inputs.files`. The destination, byte count and SHA-256 must match
the captured bytes. Executables require a recorded version. The assembler
never runs them to obtain or confirm that version.

After replacing a binary, regenerate the source record and the matching
inventory before obtaining new review digests. A stale record blocks
assembly even when the new binary and its inventory agree. Preserve the
previous bundle and its records for review.

The fifth input is the approved `gvisor.tar.zstd`. Set `GVISOR_SHA256`
to its independently reviewed SHA-256. The assembler checks its frame,
runtime layout and ELF headers. It does not include any health fixture.

Obtain the five lowercase hexadecimal values from a separate protected
review record. A digest computed only from the files you received cannot
establish who built them or whether approval is still current. These
inventory documents have no expiry field. Check the current release decision,
component provenance, license evidence and security findings with your
reviewer before using the digests.

## Choose a layout and target

The default `tree` layout reads the 27 approved relative paths under
`$INPUTS/usr/`. If you already have the producer's staged tree, set
`INPUTS` to its `SOURCES` directory and pass `--layout sources` to read
`$INPUTS/doxentriq-<role>/usr/...`. Files must match the declared modes,
`0755` for executables and `0644` for support files. Unrelated files in
the build tree are never included.

Choose the intended target explicitly, for example `debian:12`,
`debian:13`, `rocky:9.9` or `rocky:10.3`. The original RPM release suffix
identifies the build inputs. The target records which VM will receive
the portable files. A target declaration does not prove that the binaries
are compatible with that distribution. Retain separate integration test
results for the chosen OS.

## Build and verify

Run from the root of the reviewed checkout. Replace the example paths and
set the five digest variables before running the command.

```bash
PYTHON=/usr/bin/python3
TARGET=debian:13
INPUTS=/srv/review/tree
INVENTORIES=/srv/review/INVENTORIES
GVISOR=/srv/review/gvisor.tar.zstd
OUTPUT=/srv/review/bundle-debian13

"$PYTHON" -I -B scripts/owner_engine_pack.py \
  --target "$TARGET" --inputs "$INPUTS" --inventories "$INVENTORIES" \
  --engine-sha256 "$ENGINE_SHA256" --cli-sha256 "$CLI_SHA256" \
  --containerd-sha256 "$CONTAINERD_SHA256" --compose-sha256 "$COMPOSE_SHA256" \
  --gvisor "$GVISOR" --gvisor-sha256 "$GVISOR_SHA256" \
  --output "$OUTPUT"
```

Exit code 0 produces a JSON receipt. The assembler has read the finished tar
back through the public verifier, checked all 27 files against the inventories
and verified the runtime digest. The output directory is `0700` and the two
files are `0600`. Rebuilding with the same bytes and layout produces the same
tar. The target is bound into the manifest.

The receipt reports `independentReviewRequired` as true. Review the
manifest before recording its `manifestSha256` in your deployment record.
Transfer the two files intact and follow the
[separate receiver verification steps](owner-engine.md). Do not use the
assembler's own receipt as independent approval.

Any other exit code means the output is unconfirmed. Keep any partial files
for inspection, resolve the problem and choose a new output directory. Never
overwrite an earlier approved bundle.

## Development tests

Run `"$PYTHON" -I -B tests/test_owner_engine_pack.py` on Linux. Tests use
temporary files, synthetic ELF data and the existing schema 2 inventory
producer. They do not download or execute any supplied software.
