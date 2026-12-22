# Check community maintenance images offline

IT can use [the compatibility check](../scripts/owner_tool_check.py) on a
fresh owner installation before connecting an ACME account or configuring
scheduled scans. It tests local Trivy and Lego images under gVisor. It uses
synthetic Debian package records and the Lego candidate itself. Keep client
data, DNS credentials and existing certificate directories out of this check.

## What to prepare

1. Verify the encrypted XFS volume and the owner engine first. Use the
   installed Linux amd64 VM, with its local Docker service already running,
   the containerd image store and the reviewed `runsc` runtime. Check that the
   VM clock is correct.
2. Use the [owner tool image assembler](owner-tool-image.md) for each reviewed
   executable. Have IT preload both images offline. Record the **OCI manifest
   digests** independently of Docker. Tags, indexes and image configuration
   digests cannot identify these candidates for this check.
3. Keep an independently reviewed archive of that same Lego image. Use an
   uncompressed USTAR containing the assembler's five ordinary files
   (`index.json`, `oci-layout` and three files under `blobs/sha256/`).
   Omit directory entries and leading `./`. A Docker compatibility
   `manifest.json` may point to the same config and single layer. The Trivy
   build must support reading this archive with `image --input`.
4. Obtain an approved, fresh Trivy v2 database and associated `metadata.json`.
   The checker accepts the directory containing these two files. No refresh
   or download takes place. Obtain separate SHA-256 values for the archive,
   `trivy.db` and `metadata.json` from the reviewer. Computing new approvals
   from files received on the VM would defeat the check.
5. Use canonical paths under the same encrypted mount directly below
   `/srv`. Inputs and parent directories must be root-owned with no group or
   public write access. Use ordinary files without links. The new work
   directory needs room for a copy of the archive and database, plus
   evidence. Input limits are 1,100 MiB for the archive, 2 GiB for the
   database and 64 KiB for metadata.

## Run from the trusted checkout

Use a root shell and Linux Python 3.11 or newer. Use `/usr/bin/python3.12`
on Rocky 9. Keep `maintenance_scanner.py` beside the checker in the same
reviewed checkout. Set `DATA_DIR` to the verified encrypted mount and
provide both `sha256:` manifest digests and three lowercase 64-digit file
hashes through the variables below. Choose an unused work path.

```bash
PYTHON=/usr/bin/python3
"$PYTHON" -I -B scripts/owner_tool_check.py \
  --trivy-manifest "$TRIVY_MANIFEST" --lego-manifest "$LEGO_MANIFEST" \
  --lego-archive "$DATA_DIR/review/lego.tar" --archive-sha256 "$ARCHIVE_SHA256" \
  --db-dir "$DATA_DIR/review/feed/db" --db-sha256 "$DB_SHA256" \
  --metadata-sha256 "$METADATA_SHA256" \
  --work "$DATA_DIR/tool-check-01" --run-offline
```

Default expected versions are `0.76.2-doxentriq.3` and `5.10.3`. For new
reviewed builds, supply `--trivy-version` and `--lego-version` without a
leading `v`, alongside their new manifest digests. The same checks apply.

## What runs

The checker verifies local image descriptors, config and layer bytes against
the pins. It creates 11 short-lived containers and checks each configuration
before starting it. Both profiles use user and group 65534, a read-only
root, private IPC, no capabilities, no privilege escalation, no network,
no pulls and a private 128 MiB non-executable `/tmp`. No host directory is
writable from a container. Docker receives a fresh empty local CLI config.

| Tool | Limits | Evidence |
|---|---|---|
| Trivy | 1 GiB, 2 CPUs, 128 processes, 300 seconds per command | Version, Debian advisory boundary, Lego image scan and Go package inventory |
| Lego | 256 MiB, 1 CPU, 64 processes, 60 seconds per command | Version, help for Route53, Google Cloud DNS and cPanel, renewal flags and an empty account list |

Trivy sees read-only copies of the cache and each input. SELinux relabeling
is confined to the copies. The check verifies the hashes again and rejects
expired feeds, including expiration during testing. The synthetic inventory
must show CVE-2023-38545 for `libcurl4` version `7.88.1-10` and omit that
specific advisory for `7.88.1-10+deb12u4`. Other findings can exist in both
synthetic records. The Lego image scan rejects suppressed findings, unknown
severities and Medium or higher findings. It must recognize the Go binary.

Lego lists accounts at `/acme` using an empty, private, 1 MiB temporary
filesystem. This exercises the path without exposing a real account.
Provider help cannot establish DNS access or prove issuance and renewal.
The community profiles are independent of company admission policies.

## Read the result

Progress goes to standard error. Exit zero returns JSON on standard output
and saves `compatibility.json` in the work directory. Check both exit status
and `functionalChecksPassed`. This receipt never grants security clearance,
approves publication or authorizes a live certificate request.

On failure, preserve the private work directory. Compare per-step intent,
created ID and removal records. A missing removal record requires IT to
inspect the full container ID and the `io.doxentriq.owner-tool-check`
operation label before recovery. Never prune unrelated containers. Restore
approved inputs or correct the host issue, then use a **new** work directory.
The checker keeps the copies and records for review. Plan storage accordingly.

Run `"$PYTHON" -I -B tests/test_owner_tool_check.py` for local control tests.
They use temporary files and simulated daemon responses. The VM command
above is required to exercise the actual images.
