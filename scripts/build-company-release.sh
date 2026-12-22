#!/usr/bin/env bash
# Trusted company pipeline. Run on a Linux build VM; signing key never enters a container.
set -Eeuo pipefail
umask 077
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
source "$SCRIPT_DIR/lib.sh"
require_root
[[ "$(uname -s)" = Linux && "$(uname -m)" = x86_64 ]] || die 'Company release production requires a trusted amd64 Linux builder.'
for name in docker openssl python3 sha256sum; do require_command "$name"; done
: "${COMPANY_REGISTRY:?Set an authenticated company registry hostname/project}"
: "${RELEASE_VERSION:?Set a release version}"
: "${GO_IMAGE:?Immutable supported Go builder image digest}"
: "${DOCKER_CLI_IMAGE:?Immutable current Docker CLI Alpine image digest}"
: "${GIT_VERSION:?Exact Alpine git package version for the Docker CLI base}"
: "${ZLIB_VERSION:?Exact reviewed Alpine zlib package version for the Docker CLI base}"
[[ "$COMPANY_REGISTRY" =~ ^[a-zA-Z0-9][a-zA-Z0-9./:_-]+$ && "$RELEASE_VERSION" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]+$ ]] || die 'Invalid registry/release identifier.'
[[ "$GO_IMAGE" =~ @sha256:[a-f0-9]{64}$ && "$DOCKER_CLI_IMAGE" =~ @sha256:[a-f0-9]{64}$ ]] || die 'Company builder images must be immutable.'
[[ "$GIT_VERSION" =~ ^[0-9]+(\.[0-9]+){1,3}-r[0-9]+$ && "$ZLIB_VERSION" =~ ^[0-9]+(\.[0-9]+){1,3}-r[0-9]+$ && ${#GIT_VERSION} -le 64 && ${#ZLIB_VERSION} -le 64 ]] || die 'Git and zlib require exact stable Alpine package versions, such as 2.54.0-r0 and 1.3.2-r1.'
OUT=$(realpath -m -- "${1:-"$ROOT_DIR/deploy/releases/$RELEASE_VERSION"}")
# Only unsigned, complete community source bundles may omit Grafana.
profile=full
if [[ -n "${COMPLETE_PLATFORM_REVISION:-}" && -z "${SIGNING_KEY:-}" ]]; then
  case "${WITH_GRAFANA-0}" in
    0) profile=core ;;
    1) profile=full ;;
    *) die 'WITH_GRAFANA must be 0 or 1.' ;;
  esac
elif [[ "${WITH_GRAFANA-1}" != 1 ]]; then
  die 'Company and signed releases require the full monitoring profile.'
fi
readonly profile
printf 'Preparing the %s monitoring profile.\n' "$profile"
if [[ -n "${COMPLETE_PLATFORM_REVISION:-}" ]]; then
  [[ "$COMPLETE_PLATFORM_REVISION" =~ ^[a-f0-9]{40}$ && "$OUT" != "$ROOT_DIR" && "$OUT" != "$ROOT_DIR/"* ]] || die 'A complete source release requires an exact reviewed Git revision and output outside its clean checkout.'
  python3 -I -B "$SCRIPT_DIR/release-manifest.py" --producer-preflight
  export COMPLETE_PLATFORM_REVISION
fi
[[ ! -e "$OUT" ]] || die 'Release output must be a new directory; existing releases are never overwritten.'
install -d -m 0700 "$OUT"
install -d -m 0700 "$OUT/reports" "$OUT/scan-cache"
if [[ -n "${REVIEWED_UPSTREAM_LOCK:-}${REVIEWED_UPSTREAM_SHA256:-}" ]]; then
  # Resolve neither tags nor networks from an incomplete approval. This path
  # supports private patched images without editing the publisher catalog.
  : "${REVIEWED_UPSTREAM_LOCK:?Set the path to the reviewed upstream lock}"
  : "${REVIEWED_UPSTREAM_SHA256:?Set its independently reviewed SHA-256}"
  python3 -I -B "$SCRIPT_DIR/resolve-images.py" --reviewed-upstream "$REVIEWED_UPSTREAM_LOCK" \
    --reviewed-sha256 "$REVIEWED_UPSTREAM_SHA256" --output "$OUT/upstream.lock.json" --profile "$profile"
else
  python3 -I -B "$SCRIPT_DIR/refresh-sources.py" --output "$OUT/images.sources.json" --profile "$profile"
  python3 -I -B "$SCRIPT_DIR/resolve-images.py" --sources "$OUT/images.sources.json" --output "$OUT/upstream.lock.json" --upstream-only --profile "$profile"
fi
lock_sha=$(sha256sum -- "$OUT/upstream.lock.json")
lock_sha=${lock_sha%% *}
readonly lock_sha
NODE_IMAGE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["node"])' "$OUT/upstream.lock.json")
TRIVY_IMAGE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["trivy"])' "$OUT/upstream.lock.json")
PYTHON_IMAGE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["python"])' "$OUT/upstream.lock.json")
MYSQL_IMAGE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["mysql"])' "$OUT/upstream.lock.json")
python3 -I -B - "$OUT/upstream.lock.json" "$profile" >"$OUT/scan-inputs.tsv" <<'PY'
import json, sys
with open(sys.argv[1]) as source:
    images = json.load(source)
expected = set('mysql redis rabbitmq registry caddy node python keycloak lego prometheus loki otel trivy'.split())
if sys.argv[2] == 'full':
    expected.add('grafana')
if sys.argv[2] not in ('core','full') or type(images) is not dict or set(images) != expected:
    raise SystemExit('The upstream images must exactly match the monitoring profile.')
for role in sorted(images):
    print(role, images[role], sep='\t')
PY
while IFS=$'\t' read -r name image; do
  docker pull --platform=linux/amd64 "$image"
done <"$OUT/scan-inputs.tsv"
# Download publisher feeds before scanning. Java advisories are currently close
# to 1 GiB compressed, and the downloader keeps duplicate temporary archives.
# These trusted downloads have bounded memory and no host socket or credentials.
for feed in vulnerability java; do
  if [[ "$feed" = java ]]; then download=(--download-java-db-only); memory=4g; temporary=3g
  else download=(--download-db-only); memory=2g; temporary=512m; fi
  docker run --rm --pull=never --runtime=runsc --network=bridge --read-only --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges --memory="$memory" --pids-limit=128 --tmpfs "/tmp:size=$temporary,mode=1777" --volume "$OUT/scan-cache:/cache:z" "$TRIVY_IMAGE" image --cache-dir /cache "${download[@]}"
done
if [[ -n "${SIGNING_KEY:-}" ]]; then
  SIGNING_KEY=$(realpath -e -- "$SIGNING_KEY")
  [[ "$SIGNING_KEY" != "$ROOT_DIR/"* && "$SIGNING_KEY" != "$OUT/"* ]] || die 'The offline signing key must remain outside the source and mounted release directories.'
fi
context_sha=$(python3 -I -B "$SCRIPT_DIR/release-manifest.py" --check-scan-inputs "$OUT" "$lock_sha" --profile "$profile")
readonly context_sha
declare -A scan_refs=() checked_evidence=()
scan_image() {
  local image=$1 name=$2
  docker image save --platform=linux/amd64 "$image" --output "$OUT/$name.tar"
  docker run --rm --pull=never --runtime=runsc --network=none --read-only --user "$(id -u):$(id -g)" \
    --cap-drop=ALL --security-opt=no-new-privileges --memory=4g --pids-limit=150 \
    --tmpfs /tmp:size=1g,mode=1777 --volume "$OUT/$name.tar:/input/image.tar:ro,z" \
    --volume "$OUT/scan-cache:/cache:ro,z" "$TRIVY_IMAGE" image --config= --ignorefile= \
    --cache-dir /cache --cache-backend memory --skip-db-update --skip-java-db-update --offline-scan \
    --input /input/image.tar --list-all-pkgs --severity UNKNOWN,MEDIUM,HIGH,CRITICAL --exit-code 1 \
    --skip-check-update --skip-vex-repo-update --skip-version-check --disable-telemetry --no-progress \
    --parallel 1 --timeout 5m --scanners vuln --format json > "$OUT/reports/$name.json"
  python3 -I -B "$SCRIPT_DIR/release-manifest.py" --verify-image-scan --role "$name" --archive "$OUT/$name.tar" \
    --report "$OUT/reports/$name.json" --cache "$OUT/scan-cache" --reference "$image" \
    --context "$context_sha" --profile "$profile" >"$OUT/reports/$name.inventory.json"
  scan_refs[$name]=$image
  checked_evidence[$name]=$(<"$OUT/reports/$name.inventory.json")
  rm -- "$OUT/$name.tar"
}
recheck_image() {
  local name=$1 image=$2 observed
  # With containerd the inspect ID may be a manifest digest instead of the
  # config digest. Read back the selected config and every layer in both stores.
  docker image save --platform=linux/amd64 "$image" --output "$OUT/$name.recheck.tar"
  observed=$(python3 -I -B "$SCRIPT_DIR/release-manifest.py" --verify-image-scan --role "$name" \
    --reference "${scan_refs[$name]}" --context "$context_sha" --profile "$profile" \
    --archive "$OUT/$name.recheck.tar" --report "$OUT/reports/$name.json" --cache "$OUT/scan-cache")
  [[ "$observed" = "${checked_evidence[$name]}" && "$observed" = "$(<"$OUT/reports/$name.inventory.json")" ]] \
    || die "Image or package evidence changed for $name. Stop and rescan."
  rm -- "$OUT/$name.recheck.tar"
}
# The scanner and all upstream inputs must pass before any platform build.
while IFS=$'\t' read -r name image; do scan_image "$image" "upstream-$name"; done <"$OUT/scan-inputs.tsv"
for component in platform runtime proxy; do
  tag="$COMPANY_REGISTRY/$component:$RELEASE_VERSION"
  # Installer mirrors one approved amd64 manifest; scan reports and signed release metadata remain separate.
  args=(build --pull --platform=linux/amd64 --provenance=false --file "$ROOT_DIR/deploy/Dockerfile.$component" --tag "$tag")
  if [[ "$component" = runtime ]]; then
    args+=(--build-arg "GO_IMAGE=$GO_IMAGE" --build-arg "DOCKER_CLI_IMAGE=$DOCKER_CLI_IMAGE" --build-arg "GIT_VERSION=$GIT_VERSION" --build-arg "ZLIB_VERSION=$ZLIB_VERSION")
  else args+=(--build-arg "NODE_IMAGE=$NODE_IMAGE"); fi
  if [[ "$component" = platform ]]; then
    # Do not reuse a cached network advisory result for a new company build.
    platform_scan_nonce=$(python3 -I -B -c 'import uuid; print(uuid.uuid4().hex)')
    args+=(--build-arg "SECURITY_SCAN_NONCE=$platform_scan_nonce")
    for platform_base_name in PLATFORM_NODE_PRODUCTION_DEPENDENCY_IMAGE PLATFORM_NODE_RUNTIME_IMAGE; do
      platform_base_value=${!platform_base_name:-}
      if [[ -n "$platform_base_value" ]]; then
        [[ "$platform_base_value" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$ ]] || die 'Platform production bases require exact immutable image digests.'
        args+=(--build-arg "${platform_base_name#PLATFORM_}=$platform_base_value")
      fi
    done
  fi
  docker "${args[@]}" "$ROOT_DIR"
  scan_image "$tag" "$component"
done
if [[ "${WITH_SAMBA_CONNECTOR:-0}" = 1 ]]; then
  require_root
  connector_tag="$COMPANY_REGISTRY/samba-connector:$RELEASE_VERSION"
  fixture_tag="autosoft-samba-fixture:$RELEASE_VERSION"
  docker build --pull --platform=linux/amd64 --provenance=false --file "$ROOT_DIR/deploy/Dockerfile.connector" --build-arg "PYTHON_IMAGE=$PYTHON_IMAGE" --tag "$connector_tag" "$ROOT_DIR"
  scan_image "$connector_tag" samba-connector
  docker build --pull --platform=linux/amd64 --provenance=false --file "$ROOT_DIR/deploy/Dockerfile.samba-fixture" --build-arg "PYTHON_IMAGE=$PYTHON_IMAGE" --tag "$fixture_tag" "$ROOT_DIR"
  scan_image "$fixture_tag" samba-fixture
  python3 "$SCRIPT_DIR/qualify-samba.py" "$connector_tag" "$fixture_tag" "$OUT/reports/samba-protocol.json"
fi
if [[ "${WITH_MYSQL_RECOVERY:-0}" = 1 ]]; then
  recovery_tag="$COMPANY_REGISTRY/mysql-recovery:$RELEASE_VERSION"
  docker build --pull --platform=linux/amd64 --provenance=false --file "$ROOT_DIR/deploy/Dockerfile.recovery" --build-arg "MYSQL_IMAGE=$MYSQL_IMAGE" --tag "$recovery_tag" "$ROOT_DIR"
  scan_image "$recovery_tag" mysql-recovery
fi
if [[ "${WITH_FILESYSTEM_CONNECTOR:-0}" = 1 ]]; then
  require_root
  filesystem_tag="$COMPANY_REGISTRY/filesystem-connector:$RELEASE_VERSION"
  docker build --pull --platform=linux/amd64 --provenance=false --file "$ROOT_DIR/deploy/Dockerfile.filesystem-connector" --build-arg "PYTHON_IMAGE=$PYTHON_IMAGE" --tag "$filesystem_tag" "$ROOT_DIR"
  scan_image "$filesystem_tag" filesystem-connector
  python3 "$SCRIPT_DIR/qualify-filesystem.py" "$filesystem_tag" "$OUT/reports/filesystem-protocol.json"
fi
# Recheck the whole set before the first upload, then the actual tag immediately
# before each push. Exclusive use of the trusted builder is still required.
for name in "${!scan_refs[@]}"; do recheck_image "$name" "${scan_refs[$name]}"; done
python3 -I -B "$SCRIPT_DIR/release-manifest.py" --check-scan-inputs "$OUT" "$lock_sha" "$context_sha" --profile "$profile"
docker tag "$NODE_IMAGE" "$COMPANY_REGISTRY/base-node:$RELEASE_VERSION"
docker tag "$PYTHON_IMAGE" "$COMPANY_REGISTRY/base-python:$RELEASE_VERSION"
uploads=(platform runtime proxy base-node base-python)
if [[ "${WITH_SAMBA_CONNECTOR:-0}" = 1 ]]; then uploads+=(samba-connector); fi
if [[ "${WITH_MYSQL_RECOVERY:-0}" = 1 ]]; then uploads+=(mysql-recovery); fi
if [[ "${WITH_FILESYSTEM_CONNECTOR:-0}" = 1 ]]; then uploads+=(filesystem-connector); fi
for component in "${uploads[@]}"; do
  tag="$COMPANY_REGISTRY/$component:$RELEASE_VERSION"
  recheck_image "${component/#base-/upstream-}" "$tag"
  docker push --platform=linux/amd64 "$tag"
done
python3 -I -B "$SCRIPT_DIR/release-manifest.py" "$OUT" "$COMPANY_REGISTRY" "$RELEASE_VERSION" "$lock_sha" "$context_sha" --profile "$profile"
if [[ -n "${COMPLETE_PLATFORM_REVISION:-}" ]]; then
  if [[ -n "${SIGNING_KEY:-}" ]]; then /bin/bash "$SCRIPT_DIR/sign-company-release.sh" "$OUT" "$SIGNING_KEY" --complete-platform-source "$ROOT_DIR"
  else printf 'Unsigned source prepared. Follow docs/owner-source.md for independent digest review and staging.\n'; fi
else
  if [[ -n "${SIGNING_KEY:-}" ]]; then /bin/bash "$SCRIPT_DIR/sign-company-release.sh" "$OUT" "$SIGNING_KEY" --complete-deployment
  else printf 'Unsigned complete-deployment release prepared. Move it to the offline signer and run scripts/sign-company-release.sh BUNDLE KEY --complete-deployment.\n'; fi
fi
printf 'Company release prepared at %s. Build reports retain the real scanner output.\n' "$OUT"
