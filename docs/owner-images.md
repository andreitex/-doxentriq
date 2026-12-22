# Check the Doxentriq image inventory

Use this read-only check before installing a self-built release on an
x86-64 Linux VM. It answers two questions. Does the image lock match the
approved build? If Docker is already running, can the local engine find the
exact Linux amd64 images?

Run Python 3.11 or newer from a trusted checkout. On Rocky Linux 9 use
`/usr/bin/python3.12` in place of `python3` in every command below. The
prerequisites install it alongside the distribution interpreter.

Keep the tool and its sibling modules separate from incoming files. The
check never pulls images, contacts registries, signs releases, starts
containers or edits configuration. It requires no credentials. Keep the
output with your private IT records.

## Verify a private mirror

The internal copy step in `scripts/owner_mirror.py` requires an isolated
receiver with a single writer. The installation runner must first approve the
complete mirror list, check the source image in the local engine, verify the
security evidence and provide an export on protected encrypted storage.
The seven-step preparation wizard stops before this operation.

`scripts/owner_mirror_source.py` checks the local image archive before
any upload. It matches the manifest, configuration, platform and layer
descriptors to the inspected image and checks the stored bytes. It compares
the uncompressed layer identifiers in the configuration with those reported
by Docker. It does not decompress or execute the image.

The copy step uses the [OCI Distribution upload protocol](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md#post-then-put)
over loopback TLS. It uses a tag derived from the entire approved manifest
digest. It refuses to overwrite a conflicting tag and checks an existing
copy again before reporting success. This assumes exclusive access to the
receiver throughout the transfer. No host alias, Docker login or system CA
installation is needed for this operation. Runtime pulls by other software
need separate network and trust checks. After an interruption, preserve both
the registry and the original archive for review.

After the receiver stops, `scripts/owner_registry_storage.py` can compare
the initial registry files with the independently verified exports. This
internal check requires exclusive access and a verified encrypted mount.
The registry root and its `docker` child must both be private directories
owned by root with mode `0700`. Step 6 prepares both directories
and records their identities. The current wizard verifies only empty
registry storage. Keep it empty until the installer supports a separately
approved first upload. A registry that already holds published apps
needs its own inventory and recovery procedure.

**If setup reports transfer records, stop.** Keep the receiver stopped.
Preserve the encrypted volume, the original exports, the approval and
both records for IT review. Never remove a record to make setup continue.

- `owner-seed.intent.json` records the exact targets and the original
  storage identities before any transfer. A missing completion record means
  the outcome is uncertain, even if the directory looks empty.
- `owner-seed.ready` binds completion to that review and the verified
  directory. Its presence alone cannot prove a successful upload. The
  stopped receiver's entire file inventory must match the approved exports.

These records belong to the internal installer library. It has no standalone
upload command. The caller must enforce the installation lock, check the
release, broker, service files and security policy, and obtain an exact,
time-limited approval. Mount only the private `docker` child for writing.
Changing the parent directory's label or permissions invalidates the
original approval. Never apply the Compose stack to perform this step.

The internal readback helper in `scripts/owner_registry.py` is for the
trusted installation runner. It checks a copy after a push. The inventory
command below does not start the registry, write tags or copy images.
The complete activation workflow still needs separate approval and tests.

The caller supplies the approved target digest and tag, the independently
inspected single-platform image, the installation CA and the registry
password in memory. The helper connects only to loopback port 5000 and checks
the TLS certificate for `registry` before sending credentials. It does
not use the host's HTTP proxy settings, follow redirects or run credential
helpers. It checks the manifest, configuration, layer sizes and SHA-256
of each layer. It then checks the manifest by digest and by tag a second
time. The limits are 128 layers, 2 GiB per layer and 6 GiB total per image.

If readback fails, keep both copies. Check the original release, registry
health and certificate, then determine which bytes are already present.
Do not overwrite a tag or retry a push based on a failed read alone.
Successful readback proves content identity at the time of the check.
It does not establish image safety or authorize service startup.

## Check files offline

For an [owner-staged release](owner-source.md), set `STAGE` to the absolute
stage directory and `APPROVED_SHA256` to the independently approved digest
of `release.json`. This method rechecks the entire staged release, including
the Compose file, service manifest and mirror mappings. The staged release
selects its [monitoring profile](owner-source.md#choose-monitoring).
Do not pass `--profile` with `--destination`.

```sh
python3 -I -B scripts/owner_images.py check \
  --destination "$STAGE" --release-sha256 "$APPROVED_SHA256"
```

For an earlier inventory check, you can supply just `images.lock.json`.
Record its SHA-256 on the trusted build machine after reviewing the release.
Transfer that digest separately through your trusted deployment records.
Using the digest of the newly received file as its own approval defeats the
check.

Set `LOCK` to the canonical absolute path and `LOCK_SHA256` to the approved
64-character lowercase digest. Use a single regular file owned by the operator
and their primary group in a directory with the same ownership. Ancestors must
belong to root or that account. Symlinks and group or public writes are refused.

```sh
python3 -I -B scripts/owner_images.py check \
  --lock "$LOCK" --lock-sha256 "$LOCK_SHA256" --profile core
```

For a full lock, use `--profile full` or omit the option. The standalone
check defaults to full. A missing Grafana image fails a full check. Only
choose core for a release reviewed as core.

A standalone lock only covers the entries in that file. Use the staged
check for the full release. You can also add `--lock-sha256 "$LOCK_SHA256"`
to the staged check to verify a second independent record.

## Check images on the VM

After IT has verified storage and the engine is already running, repeat
either command with `--live`. Use an authorized operator who already has
access to the protected local Docker socket, the daemon's process identity
and the approved inputs. On a root-managed VM, use a root-owned stage and
run the check as root from a protected checkout. Keep Docker access
restricted to trusted IT personnel.

```sh
python3 -I -B scripts/owner_images.py check \
  --destination "$STAGE" --release-sha256 "$APPROVED_SHA256" --live
```

The check requires an active `docker.service` running `/usr/bin/dockerd`,
a protected `/run/docker.sock` and [Docker Engine API](https://docs.docker.com/reference/api/engine/)
v1.48 support. Unset `DOCKER_HOST`, `DOCKER_CONTEXT` and `DOCKER_API_VERSION`
for this command. It uses only local image list and inspect requests.
It checks the repository and digest together, the image ID and Linux amd64
metadata, then repeats the inventory to detect changes. An inactive engine,
unavailable inspection or inconsistent evidence blocks verification.
Ensure other operators are not updating or restarting the engine during this check.

## Read the result

Check `monitoringProfile` in the JSON report. Under `services` expect 14
regular Compose services for core, or 15 for full including Grafana.
Each points to an image key in `images`. Use that key to find the exact
approved reference in the private lock. The report omits registry addresses,
environment values and raw Docker errors.

| Status | What IT should do |
|---|---|
| `pinned` | File checks passed for the listed entry. Run the live check to verify local availability. |
| `matched` | The approved image was found locally. Verify scan coverage and all startup requirements separately. |
| `missing` | If the lock failed, obtain its complete approved version. Otherwise supply the approved image through your controlled distribution process. |
| `changed` | The repository has another digest. Check the build and restore the approved digest without substituting a tag. |
| `blocked` | Read `actions`. Check file integrity, the daemon, missing digest evidence or unsupported image metadata. Stop until resolved. |

For example, a missing `platform` image affects both `control` and `worker`.
The `runtime` image supplies both `broker` and `packager`. The inventory also
checks `lego`, `trivy`, `node`, `python` and every optional locked image.
The staged check adds `base_node` and `base_python` from the approved mirror
sources. Additional sources for the same language get numbered entries, such
as `base_node_2`. Private registry target verification remains a separate step.

Exit code 0 means the requested check passed. Exit 1 indicates a blocked
inventory. Exit 2 indicates incorrect invocation or an unsupported environment.
For automation require both `status: "matched"` and `inventoryVerified: true`
before treating local images as available. An offline check alone cannot
supply that proof.

This inventory covers local image metadata. It cannot verify the running
services, layer contents, registry mirrors, vulnerabilities or feed freshness.
`securityVerified`, `activationAuthorized` and `productionAuthorized` remain
false even when every image matches. Keep all existing integrity and security
checks in force, including blocking Medium or higher findings and unavailable
scans. Repeat the check after any change to the release or local images.

For a developer test with temporary fixtures and simulated Docker responses,
run `python3 -I -B tests/test_owner_images.py`.
