# Assemble an offline maintenance tool image

The [tool image assembler](../scripts/owner_tool_image.py) turns one reviewed
Lego or Trivy executable and a public CA bundle into a local Linux amd64
OCI image layout. Use it on an isolated build workstation. The command
needs no root access, signing key, Docker daemon or registry. It never pulls
an image, runs the supplied binary or uploads anything.

## Inputs

Use a trusted Linux checkout with Python 3.11 or newer. Use
`/usr/bin/python3.12` on Rocky 9. Have the reviewer supply SHA-256 digests
for both files independently of the files you receive. Each digest must be
64 lowercase hexadecimal characters.

- Choose `lego` or `trivy`. The selection sets the output name and entrypoint.
  Review the source revision, tool identity, build options and dependency
  evidence separately. The assembler checks a static x86-64 ELF header,
  executable entry point and load segments. It refuses interpreter and
  dynamic-loader segments, writable executable segments and executable stacks.
  The executable input limit is 1 GiB.
- Supply a reviewed PEM bundle containing only public CA certificates and
  whitespace, up to 8 MiB. The parser rejects keys, comments, duplicates and
  blocks it cannot read back as CA certificates. A valid certificate format
  alone does not establish that the issuer belongs in your trust policy.
  Keep DNS credentials and private keys outside the build inputs.
- Use canonical absolute paths to ordinary files with a single link.
  Use the actual file paths instead of symlinks. The output must be a new
  directory under a protected parent you own.

## Build one candidate

Set `BINARY_SHA256` to the reviewed digest for this tool and `CA_SHA256`
to the approved trust bundle digest. Run from the checkout root.

```bash
PYTHON=/usr/bin/python3
TOOL=trivy
BINARY=/srv/review/bin/trivy
CA_BUNDLE=/srv/review/public/ca-certificates.crt
OUTPUT=/srv/review/oci-trivy

"$PYTHON" -I -B scripts/owner_tool_image.py \
  --tool "$TOOL" --binary "$BINARY" --binary-sha256 "$BINARY_SHA256" \
  --ca-bundle "$CA_BUNDLE" --ca-sha256 "$CA_SHA256" --output "$OUTPUT"
```

For Lego, set `TOOL=lego`, select its binary and digest, and choose a new
output directory. Exit code 0 returns a JSON receipt. Save its
`manifestDigest` with the reviewed input hashes. `configDigest` and
`layerDigest` identify the other two blobs. The command reads each file
back and checks its digest. On any failure, preserve partial outputs for
inspection and choose a fresh destination after resolving the error.

## What the image contains

The directory holds `oci-layout`, `index.json` and three SHA-256 blobs.
One manifest references the image configuration and a single uncompressed
USTAR layer. Fixed paths, modes, ordering and zero timestamps make repeated
assembly deterministic. The layer contains the executable at
`/usr/local/bin/lego` or `/usr/local/bin/trivy`, the CA bundle at
`/etc/ssl/certs/ca-certificates.crt`, their parent directories and a private
`/tmp`. There is no shell, package manager or credential file.

The entrypoint is the absolute tool path. Its numeric user and group are
`65534:65534`. The working directory is `/`. Both `HOME` and `TMPDIR` point
to `/tmp`. Supply command arguments directly to the entrypoint.

## Before deployment

This is a candidate. The receipt always leaves `productionAuthorized` and
`securityQualified` false. Review licensing and current scan evidence, then
test each tool under the intended sandbox, network, mount and resource
restrictions. The OCI configuration alone cannot enforce a read-only
filesystem, dropped capabilities, isolated networking or gVisor.

Test write access explicitly. Use a private writable temporary mount at
`/tmp` for a read-only root. Lego needs a dedicated writable ACME directory
and access to separately supplied DNS credentials. Trivy downloads need
isolated writable scratch space and a controlled transfer of validated
databases to the protected cache. Existing root-owned cache and ACME mounts
may deny the numeric user. Do not make them publicly writable or assume
the current maintenance services can use these images unchanged.

Run `"$PYTHON" -I -B tests/test_owner_tool_image.py` for local tests using
temporary files, inert ELF metadata and a public CA from the system store.
No candidate binary is included in those tests.
