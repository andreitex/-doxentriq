# Preparing a self-built Doxentriq release

An operator can stage a complete open-source build **without a personal
signing key**. The operator chooses exactly one reviewed build by the SHA-256
of its `release.json`. The [owner source tool](../scripts/owner_source.py)
checks that digest, the source archive, deployment files and image references
before creating a private copy.

This is the source preparation step. It does not install system packages,
configure storage, download images, start services or grant production approval.
The existing [signed release workflow](company-release-trust.md) remains
separate. A bundle containing `release.sig` is refused here, even if its digest
matches. Never remove a signature to work around a failed verification.

## Choose monitoring

The unsigned community builder defaults to **core** with OpenTelemetry,
Prometheus and Loki. For **full**, set `WITH_GRAFANA=1` on the build machine
to include Grafana. Signed and legacy company builds require full.

| Profile | Upstream images | Image lock | With language mirror sources | Regular services |
|---|---:|---:|---:|---:|
| Core | 13 | 16 | 18 | 14 |
| Full | 14 | 17 | 19 | 15 |

These counts exclude optional connectors and the MySQL recovery image.
The lock adds platform, runtime and dependency proxy images. Staging also
checks the Node.js and Python base mirror references. These totals count
references, so two names can share a digest. Both builds retain all source
and deployment templates.

Core records `"monitoringProfile":"core"` in `runtime-manifest.json` and
omits Grafana from the image lock and service map. An absent profile field
means full. Removing an image cannot switch profiles. For a different
profile, prepare a new build and review its digest independently.

## Prepare a complete build

Use your own reviewed, clean checkout and controlled Linux x86-64 build
machine. The [build script](../scripts/build-company-release.sh) already
produces a schema-4 release with no signature when `COMPLETE_PLATFORM_REVISION`
is set and `SIGNING_KEY` is unset. A public source ZIP alone lacks the build
manifest and image lock needed by this command.

The build runs as root in a dedicated environment with Docker, Python,
OpenSSL, Git supporting `--no-lazy-fetch`, access to vulnerability feeds
and a private registry you control. It builds, scans and **pushes images**
to that registry. Set the following variables on that machine.

| Build input | Value |
|---|---|
| `COMPANY_REGISTRY` | Your authenticated registry host and repository prefix |
| `RELEASE_VERSION` | The identifier for this build |
| `COMPLETE_PLATFORM_REVISION` | The reviewed 40-character commit ID matching the clean checkout |
| `WITH_GRAFANA` | Leave unset or use `0` for community core. Use `1` for full. |
| `GO_IMAGE`, `DOCKER_CLI_IMAGE` | Reviewed builder image references ending in immutable SHA-256 digests |
| `GIT_VERSION`, `ZLIB_VERSION` | Exact reviewed Alpine package versions for the Docker CLI base |
| `OUTPUT` | A new absolute directory outside the checkout |

Use an exclusive builder with the gVisor `runsc` runtime and Linux amd64 support for Docker's
`image save --platform` and `image inspect --platform`. To review patched
upstream inputs, set both `REVIEWED_UPSTREAM_LOCK` (the exact JSON map of
13 core or 14 full upstream roles to immutable references) and `REVIEWED_UPSTREAM_SHA256`
(an independently recorded digest of that file). If neither is present,
the builder resolves the source catalog. Pinning a replacement does not
waive the scan or establish its provenance. Standalone source refresh,
resolver and scan checks default to full. Supply `--profile core` explicitly
for core inputs when running those checks separately.

Every selected upstream and built image must pass, including Grafana for
full. The builder checks saved layers against their configuration, compares
the package inventory to the image and checks both advisory databases. Unknown
severity or Medium and above, missing coverage, stale data and unsupported
archives stop the build. The current reader accepts raw or gzip layers up
to 8 GiB each and 16 GiB total uncompressed. The builder rechecks the full
set before the first upload and the local tag before each push. A later
failure can leave unpublished candidate images in the registry. Preserve
the reports and use a new version for a changed build.

Review language lockfiles, embedded web assets, source, licenses and behavior
separately. A package inventory alone cannot authorize production. For the
target VM use [guided release preparation](owner-platform.md).

From the root of the trusted checkout, after exporting the build inputs, run

```sh
unset SIGNING_KEY
: "${COMPLETE_PLATFORM_REVISION:?Choose the reviewed source commit}"
: "${OUTPUT:?Choose a new build output path}"
bash scripts/build-company-release.sh "$OUTPUT"
```

The build script includes instructions for the optional company signing
workflow. The owner path uses the unsigned schema-4 output directly. Inspect
the build result, the reviewed commit, image references, provenance and scan
reports. Stop if the build failed or any required security check was unavailable.

On the trusted build machine, after review, record the approved digest.

```sh
sha256sum -- "$OUTPUT/release.json"
```

Keep it in an independently protected deployment record. Pass it to the
target operator through a trusted channel independent of the bundle. A hash
computed from the received files alone cannot establish their origin or
whether a release is still approved.

Arrange separate delivery of any images that require authentication. The
community installer uses an empty Docker client configuration and cannot
reuse the builder's registry credentials. Keep private images restricted
and preserve the exact repository and digest for each image.

Transfer the following eight files to a separate protected directory on the
target VM. Keep build logs, registry credentials and caches off the delivery
path.

- `release.json`
- `images.lock.json`, `runtime-manifest.json` and `approved-mirrors.json`
- `company-sources.json` and `company-deployment.json`
- `platform-sources.json` and `platform-sources.tar.gz`

The two catalog filenames come from the existing schema. They describe the
required installer and deployment files and carry no signing authority.

## Stage and verify

Use a trusted copy of the tooling and its sibling modules from a reviewed
checkout separate from the incoming bundle. Use an x86-64 Linux host with
Python 3.11 or newer. On Rocky Linux 9 use `/usr/bin/python3.12` in place
of `python3` in both commands below. The prerequisites install it alongside
the distribution interpreter.

An ordinary local account can run the tool. Keep the bundle and destination
parent owned by that account and its primary group.
Ancestors must belong to root or that account and be protected against group
and public writes. Use canonical absolute paths with no symlinks. Keep
production data on encrypted storage.

Set `BUNDLE` to the delivery directory, `STAGE` to a new directory outside
that delivery, and `APPROVED_SHA256` to the independently recorded digest.
Run these commands from the trusted tooling checkout.

```sh
python3 -I -B scripts/owner_source.py stage \
  --bundle "$BUNDLE" --destination "$STAGE" --release-sha256 "$APPROVED_SHA256"

python3 -I -B scripts/owner_source.py check \
  --destination "$STAGE" --release-sha256 "$APPROVED_SHA256"
```

The first successful stage reports `"created":true`. A successful check or
unchanged rerun reports `"created":false`. Each command reports the source
revision, tree and count, with `signatureVerified`, `productionAuthorized`
and `servicesStarted` all false. The standalone check needs only the stage and
the independent pin. Every check recomputes integrity from the release bytes.

The stage contains `release/`, the source tree under `source/`, and
`owner-source.json`. File permissions are `0400`, directory permissions
are `0500` and the archive records original Git modes. A failed operation
preserves any partial directory. Do not copy missing files in by hand. Keep
the directory for inspection and choose a new destination after resolving
the cause. A different approved release always needs a new destination.

## Using the checked bytes

The verifier uses the trusted local parsers. It never imports or runs scripts
from the delivery. It authenticates the manifest against the independent
pin before parsing, checks all seven referenced payloads, verifies the
archive structure and Git tree, and cross-checks the 46 installer and ten
deployment entries. It checks service and scanner image pins against the
image lock, plus the runtime and connector mirror mappings.

A downstream tool can call `owner_source.check(destination, approved_sha256)`
from a trusted copy of the module. Use the returned immutable `files`,
`git_modes`, `release` and `receipt` bytes directly. The result is a snapshot.
The on-disk files may change after the command returns. An unchecked pathname,
a receipt by itself or the owner digest in place of a signing key cannot
authorize an installer operation.

A full owner-controlled launcher still needs to connect this snapshot to
host provisioning and service startup. That path must preserve package
signature checks, encrypted storage, exact image digests, current security
gates and recovery checks. Source verification alone cannot establish that
an image exists in a registry, passed a current scan or runs successfully.
