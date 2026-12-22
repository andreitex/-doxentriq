# Rebuilding the Rocky engine packages

These are maintainer tools for the x86-64 Rocky Linux package pipeline.
Customer administrators do not run them. The tools stage prebuilt files,
build unsigned RPMs twice and compare the results. They never sign packages,
change the host package database or start services.

## Prepare an isolated builder

Use an unprivileged user in a dedicated Linux builder with network access
disabled, bounded memory, CPU and scratch space, trusted RPM macros and no
signing credentials. Provide Python 3.11 or newer, Rocky's RPM build tools,
Zstandard support, standard shell utilities and a working `/proc/self/fd`.
Use an empty private output location with a simple absolute path. RPM expands
macros and constructs shell commands from build paths. Keep the builder
exclusive to this job and preserve any failed workspace for investigation.

The caller supplies a prebuilt tree rooted at `usr/`, a canonical manifest
and a separately reviewed SHA-256 for that manifest. Obtain them through the
company release process. The public checkout contains no production package
inputs. Hashing unreviewed inputs locally does not establish their origin.

| Role | Main inputs |
|---|---|
| Engine | dockerd, docker-proxy, docker-init, service and socket units, three SELinux source files |
| CLI | docker |
| Containerd | containerd, shim, runc, service unit, private libseccomp |
| Compose | Docker Compose CLI plugin |

Each package also includes `LICENSES.tar.gz`, `NOTICE` and `SOURCE.json`
under its own directory in `/usr/share/licenses/`. Preserve attribution and
document changes to upstream service files. The containerd unit must start
`/usr/bin/containerd`. Review the complete library sources, relinking materials,
third-party notices and distribution terms separately.

The canonical manifest is schema 2 with scope `COMPANY_ENGINE_RPM_PAYLOAD`.
Use the ordered roles and exact path lists from [producer.py](producer.py).
The manifest includes the Rocky version, revision, source epoch, file sizes,
SHA-256 digests, modes, dependency and provenance evidence references, and
the containerd linkage contract. The serializer sorts JSON keys, uses compact
ASCII JSON and appends one newline. The [fixture](test_producer.py) illustrates
the format using inert test data. Never use fixture digests as approvals.

## Run a comparison

Run from the repository root with the approved paths and digest supplied by
the release process. The output directory must be new.

```sh
python3 -I -B tools/engine-rpm/build.py \
  --manifest "$MANIFEST" --sha256 "$APPROVED_SHA256" \
  --inputs "$INPUTS" --output "$OUTPUT"
```

The runner stages only the 27 declared files, generates the recipes,
pins the build timestamp and host label, then builds in separate `first`
and `second` directories. Both runs must match the original manifest and
each other, including every RPM digest. The runner compares each header,
dependency list, activation metadata and decompressed CPIO payload. Review
the role logs in each build directory and the final `comparison.json`.
Keep partial outputs and rerun into a fresh directory after a failure.

For staging alone, use `producer.py` with the same arguments and a new output
directory. To recheck a completed build independently, run the verifier with
the source epoch from the reviewed manifest.

```sh
python3 -I -B tools/engine-rpm/verify.py \
  "$OUTPUT/INVENTORIES" "$OUTPUT/first/RPMS/x86_64" --epoch "$SOURCE_DATE_EPOCH"
```

Each directory must contain exactly four matching files. The optional
`--headers-only` mode skips payload comparison and cannot establish a full
match. A comparison cannot authenticate its own input inventories.

## Review before release

Keep the output unsigned until independent review covers the sources, builds,
dependency closure, software bills of materials, license obligations, current
security checks and integration tests. After signing, independently verify
the final signatures and payloads, then bind the final archive digests and
inventories to a reviewed catalog. The [installer contract](../../docs/company-foundation-entry.md)
requires a protected delivery tree. Never place a temporary test key or a
test-signed RPM in that tree. See the [installation status](../../docs/installation-readiness.md)
for the limits of the isolated Rocky acceptance run.

## Run the development tests

Run these checks as an unprivileged Linux user. They use synthetic inputs
and require no engine daemons or signing material.

```sh
python3 -I -B tools/engine-rpm/test_producer.py
python3 -I -B tools/engine-rpm/test_build.py
python3 -I -B tools/engine-rpm/test_verify.py
```
