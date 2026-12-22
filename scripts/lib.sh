#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
require_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || die 'Run as root (sudo).'; }
require_command() { command -v "$1" >/dev/null || die "Missing command: $1"; }

# Use the vendor standard library, including tomllib. Rocky 9 keeps its
# original system Python for dnf and runs these checks side by side.
engine_python_path() {
  case "$1:$2" in
    rocky:9.[4-9]|rocky:9.[1-9][0-9]) printf '%s\n' /usr/bin/python3.12 ;;
    rocky:10.[1-9]|rocky:10.[1-9][0-9]|debian:12|debian:13) printf '%s\n' /usr/bin/python3 ;;
    *) die 'No approved engine Python path for this operating system.' ;;
  esac
}

engine_python() {
  # Read only the two literal fields needed here. Do not execute shell
  # expressions from a replaced release file during boot or a daily check.
  local id='' version='' line interpreter
  local id_pattern="^ID=([\"']?)([a-z]+)\\1$" version_pattern="^VERSION_ID=([\"']?)([0-9.]+)\\1$"
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      ID=*) [[ -z "$id" ]] || die 'Ambiguous operating system.'; id=$line ;;
      VERSION_ID=*) [[ -z "$version" ]] || die 'Ambiguous operating system version.'; version=$line ;;
    esac
  done < /usr/lib/os-release || return 1
  [[ "$id" =~ $id_pattern ]] || die 'Invalid operating system.'
  id=${BASH_REMATCH[2]}
  [[ "$version" =~ $version_pattern ]] || die 'Invalid operating system version.'
  version=${BASH_REMATCH[2]}
  interpreter=$(engine_python_path "$id" "$version") || return 1
  [[ -x "$interpreter" ]] || die 'The required engine Python runtime is missing.'
  if [[ "$interpreter" = /usr/bin/python3.12 && -L "$interpreter" ]]; then
    die 'Expected the original Rocky 9 Python 3.12 executable.'
  fi
  "$interpreter" "$@"
}

require_host_capacity() {
  local mode=${1:?installation mode required} memory_kib=${2:?memory required} cpus=${3:?CPU count required}
  [[ "$memory_kib" =~ ^[0-9]+$ && "$cpus" =~ ^[0-9]+$ ]] || die 'Host memory and CPU inventory is unavailable.'
  if [[ "$mode" = full ]]; then
    # Nominal 16 GiB allows up to 1 GiB reserved by the kernel and firmware.
    [[ "$memory_kib" -ge 15728640 ]] || die 'Full platform requires at least 16 GiB configured RAM (15 GiB MemTotal after kernel/firmware reservations), with 32 GiB recommended. Foundation-only tests do not accept a production installation.'
    [[ "$cpus" -ge 4 ]] || die 'Full platform requires at least 4 vCPUs.'
  elif [[ "$mode" = --foundation-only ]]; then
    [[ "$memory_kib" -ge 4194304 ]] || die 'Foundation tests require at least 4 GiB RAM.'
  else
    die 'Unknown installation mode.'
  fi
}

load_installation() {
  local expected_root=${1:-} expected_data=${2:-} recorded_root recorded_data
  require_root
  [[ -f /etc/autosoft/installation.json ]] || die 'No installation metadata.'
  recorded_data=$(python3 -I -B -c 'import json;print(json.load(open("/etc/autosoft/installation.json"))["data_dir"])')
  recorded_root=$(python3 -I -B -c 'import json;print(json.load(open("/etc/autosoft/installation.json"))["install_root"])')
  [[ -z "$expected_root" || "$recorded_root" = "$expected_root" ]] || die 'Recorded execution root differs from the independently authenticated root.'
  [[ -z "$expected_data" || "$recorded_data" = "$expected_data" ]] || die 'Recorded data root differs from the independently authenticated root.'
  DATA_DIR=$recorded_data; INSTALL_ROOT=$recorded_root
  export DATA_DIR INSTALL_ROOT
  assert_encrypted
  DOCKER_CONFIG="$DATA_DIR/secrets/docker-client"
  export DOCKER_CONFIG
}

assert_encrypted() {
  [[ "$DATA_DIR" = /* && "$DATA_DIR" != / ]] || die 'Invalid data directory.'
  mountpoint -q -- "$DATA_DIR" || die 'Encrypted data is not mounted; startup refused.'
  local source
  source=$(findmnt -n -o SOURCE --target "$DATA_DIR")
  [[ "$(readlink -f -- "$source")" = "$(readlink -f /dev/mapper/autosoft-data)" ]] || die 'Data directory is not the expected encrypted mapping.'
  cryptsetup status autosoft-data >/dev/null || die 'LUKS mapping is unavailable.'
  [[ -f "$DATA_DIR/.autosoft-encrypted" ]] || die 'Missing encrypted installation marker.'
}

compose() {
  assert_encrypted
  docker compose --env-file "$DATA_DIR/config/compose.env" -f "$INSTALL_ROOT/deploy/compose.yaml" "$@"
}

validate_pins() {
  python3 -B "$INSTALL_ROOT/scripts/resolve-images.py" --validate "$DATA_DIR/config/images.lock.json"
}

verify_runtime_storage() {
  local actual
  actual=$(docker info --format '{{.DockerRootDir}}')
  [[ "$actual" = "$DATA_DIR/docker" ]] || die 'Docker storage is outside the encrypted mount.'
  [[ $(docker info --format '{{.LoggingDriver}}') = journald ]] || die 'Docker logs must use the encrypted seven-day journal.'
  mountpoint -q /var/log/journal || die 'Encrypted persistent journal is not mounted.'
  [[ $(stat -c %d /var/log/journal) = $(stat -c %d "$DATA_DIR/journal") ]] || die 'Journal mount is outside encrypted storage.'
  [[ $(findmnt -n -o FSTYPE --target "$DATA_DIR/runtime/builds") = tmpfs ]] || die 'Bounded build tmpfs is unavailable.'
  [[ $(findmnt -n -o SIZE --bytes --target "$DATA_DIR/runtime/builds") -le 2147483648 ]] || die 'Build tmpfs exceeds the approved capacity.'
  grep -Fq "root = \"$DATA_DIR/containerd\"" /etc/containerd/config.toml || die 'Containerd storage is outside the encrypted mount.'
  verify_effective_sandbox
}

verify_effective_sandbox() {
  docker info --format '{{json .Runtimes}}' | /usr/bin/python3 -I -B -S -c '
import json,sys
def unique(rows):
    obj=dict(rows)
    if len(obj) != len(rows): raise ValueError()
    return obj
def invalid(_):
    raise ValueError()
try:
    raw=sys.stdin.buffer.read(1048577)
    if len(raw)>1048576: raise ValueError()
    record=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)["runsc"]
    if type(record) is dict:
        record.pop("status",None)
        if record=={"path":"/usr/local/bin/runsc","runtimeArgs":["--platform=systrap"]}: sys.exit(0)
except (KeyError,TypeError,ValueError,RecursionError):
    pass
sys.exit("Docker must use the approved gVisor executable with the systrap platform.")
' || die 'Check Docker runtime registration before starting applications.'
}

validate_startup() {
  assert_encrypted
  validate_pins
  verify_runtime_storage
  python3 -B "$INSTALL_ROOT/scripts/bootstrap.py" verify "$DATA_DIR"
  compose config --quiet
}
