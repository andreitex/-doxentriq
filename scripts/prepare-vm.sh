#!/bin/bash -p
# Interactive front end for independent, digest-bound host proposals.
set -Eeuo pipefail
set +x +v
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC

usage() {
  printf '%s\n' 'Doxentriq VM preparation preview for IT' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --status    Check the current stage offline' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --guided    Review packages and storage on a fresh VM' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --engine status    Check the lab engine' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --engine status --runtime-features    Inspect installed gVisor support' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --engine guided --bundle PATH --manifest PATH --manifest-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --engine recover --manifest-sha256 HEX' \
    'Use recover only after reboot when status confirms activation finished without a startup permit.' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform guided --release DIR --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform status --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform configure --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform settings-status --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform stage-inputs --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform prepare-data --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform prepare-broker --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform service-check --release-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform scan-status --release-sha256 HEX --evidence DIR --evidence-sha256 HEX' \
    '  sudo /bin/bash -p scripts/prepare-vm.sh --platform export-ca --release-sha256 HEX' \
    'Export writes only the verified public CA to stdout for private HTTPS. Client trust stays unchanged.' \
    'Configure seals the settings. Use test credentials for this preview.' \
    'After separate approval, stage-inputs writes readable passwords and keys on the mounted encrypted volume.' \
    'Prepare-data creates empty service directories and seeds Redis access rules after a separate review.' \
    'After prepare-data, prepare-broker requests separate approval for deployment broker storage.' \
    'The platform step stages reviewed source and checks images. Downloads require a separate confirmation.' \
    'The optional offline engine step starts Docker and containerd on a dedicated lab VM.' \
    'Use a trusted root-owned checkout on a dedicated Linux VM.' \
    'No personal signing key is needed. Platform services remain uninstalled.'
}

stop() { printf 'Preparation stopped. %s\n' "$*" >&2; exit 1; }

protected_tool() {
  local p=$1 owner
  [[ -f $p && $(stat -c %h -- "$p") == 1 ]] || stop "Missing or linked tool at $p."
  while :; do
    [[ ! -L "$p" ]] || stop "Unexpected symbolic link at $p."
    owner=$(stat -c '%u:%g:%a' -- "$p")
    [[ $owner =~ ^0:0:([0-7]{3,4})$ ]] && (( (8#${BASH_REMATCH[1]} & 8#022) == 0 )) ||
      stop "Use a trusted checkout owned by root, with no other writers at $p."
    [[ $p != / ]] || break
    p=${p%/*}; p=${p:-/}
  done
}

confirm_step() {
  local verb=$1 reply
  printf '\nType %s to accept this exact proposal, or press Enter to stop. ' "$verb"
  IFS= read -r reply || reply=''
  if [[ $reply != "$verb" ]]; then
    printf 'Stopped before %s. Previous steps and downloaded packages are preserved.\n' "$verb"
    exit 2
  fi
}

packages() { /bin/bash -p "$tools/owner-prerequisites.sh" "$@"; }
storage() { engine_python -I -B "$tools/owner_storage.py" "$@"; }

show_storage() {
  local current rc=0 state
  current=$(storage status) || rc=$?
  [[ $current ]] || stop 'Storage status is unavailable. Preserve existing files for IT.'
  state=$(engine_python -I -B -c 'import json,sys; print(json.load(sys.stdin)["state"])' <<< "$current")
  case "$state/$rc" in
    ready/0)
      printf '%s\n' 'Encrypted storage is mounted and verified. Existing storage will be preserved.' \
        'This status covers storage only. Package, capacity and service checks are separate.' ;;
    locked/3)
      printf '%s\n' 'Encrypted storage is locked. The platform must remain stopped.' \
        'Use docs/owner-storage.md from the trusted checkout. After IT resolves the unlock cause, run' \
        '  sudo /bin/bash -p scripts/autosoft.sh recover-mount' \
        '  sudo /bin/bash -p scripts/prepare-vm.sh --status' >&2
      return 3 ;;
    *)
      printf '%s\n' "$current" >&2
      stop 'Preserve the recorded installation. Inspect the saved steps before proceeding.' ;;
  esac
}

package_step() {
  local rc=0 plan digest
  packages --status || rc=$?
  [[ $rc == 0 ]] && return 0
  [[ $rc == 3 ]] || stop 'The package inventory could not be verified.'
  [[ $1 == --guided ]] || return 3
  printf '\nStep 1 of 2. Downloading vendor packages for review. This may take several minutes.\n'
  plan=$(packages --plan) || stop 'No packages were installed by this proposal. Review the package manager error.'
  printf '%s\n' "$plan"
  digest=$(awk '/^Approval SHA256 / && NF==3 {print $3}' <<< "$plan")
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || stop 'Expected one package approval digest.'
  confirm_step INSTALL
  packages --install "$digest" || stop 'Inspect the package inventory before retrying.'
  packages --status || stop 'Post-install checks failed. Storage has not been created.'
}

storage_step() {
  local data backing size plan issued digest receipt
  printf '\nStep 2 of 2. Use a new backing file on the root filesystem and a new mount directory.\n'
  printf 'Mount directory under /srv [/srv/doxentriq] '
  IFS= read -r data || stop 'No storage request received.'
  printf 'New .luks file [/var/lib/doxentriq.luks] '
  IFS= read -r backing || stop 'No storage request received.'
  printf 'Volume size in GiB, 32 to 4096 [32] '
  IFS= read -r size || stop 'No storage request received.'
  data=${data:-/srv/doxentriq}; backing=${backing:-/var/lib/doxentriq.luks}; size=${size:-32}
  local -a geometry=(--data-dir "$data" --backing-file "$backing" --capacity-gib "$size")
  plan=$(storage plan "${geometry[@]}") || stop 'Resolve the storage proposal error before retrying.'
  read -r issued digest < <(engine_python -I -B -c '
import json, sys
p=json.load(sys.stdin)
if p["scope"]!="OWNER_FRESH_STORAGE_ONLY" or p["effects"]["startsServices"] is not False:
    sys.exit(1)
print(p["issuedAt"],p["approvalSha256"])' <<< "$plan") || stop 'Invalid storage proposal.'
  [[ $issued =~ ^[0-9]{10}$ && $digest =~ ^[0-9a-f]{64}$ ]] || stop 'Missing storage approval details.'
  printf '\nReview the complete storage proposal below.\n%s\n\n' "$plan"
  printf 'Reserve %s GiB for %s and format the new file with LUKS2 and XFS.\n' "$size" "$backing"
  printf 'Mount it at %s. Create a local unlock key and records under /etc/autosoft.\n' "$data"
  printf '%s\n' 'Append startup records to /etc/crypttab and /etc/fstab. No reboot will be requested.' \
    'A key on this VM cannot protect against theft of the entire VM. Keep a separate recovery copy.'
  confirm_step CREATE
  printf 'Preparing encrypted storage. Leave this session open while the volume is allocated.\n'
  receipt=$(storage prepare "${geometry[@]}" --issued-at "$issued" --approve "$digest") ||
    stop 'Storage may be partially prepared. Preserve all files and use --status.'
  printf '%s\n' "$receipt"
  show_storage
}

main() {
  case "${1:-}" in
    --help|-h|'') usage; exit 0 ;;
    --engine)
      case "${2:-}" in
        guided|plan|install|status|recover) ;;
        *) usage; exit 64 ;;
      esac ;;
    --platform)
      case "${2:-}" in
      guided|status|configure|settings-status|stage-inputs|prepare-data) ;;
        scan-status)
          [[ $# == 8 && $3 == --release-sha256 && $4 =~ ^[0-9a-f]{64}$ && $5 == --evidence &&
             $6 == /* && $7 == --evidence-sha256 && $8 =~ ^[0-9a-f]{64}$ ]] || { usage >&2; exit 64; } ;;
        prepare-broker|service-check|export-ca)
          [[ $# == 4 && $3 == --release-sha256 && $4 =~ ^[0-9a-f]{64}$ ]] || { usage >&2; exit 64; } ;;
        *) usage >&2; exit 64 ;;
      esac ;;
    --status|--guided) [[ $# == 1 ]] || { usage; exit 64; } ;;
    *) usage; exit 64 ;;
  esac
  [[ $EUID = 0 && $- == *p* ]] || stop 'Run a trusted copy with sudo /bin/bash -p.'
  if [[ $1 == --guided || ${2:-} == guided || ${2:-} == recover || ${2:-} == configure ||
        ${2:-} == stage-inputs || ${2:-} == prepare-data || ${2:-} == prepare-broker ]]; then
    [[ -t 0 && -t 1 && -t 2 ]] || stop 'Use an interactive terminal to review each proposal.'
  fi
  tools=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
  local file
  for file in prepare-vm.sh lib.sh owner-prerequisites.sh owner_storage.py; do
    protected_tool "$tools/$file"
  done
  source "$tools/lib.sh"
  if [[ $1 == --platform ]]; then
    for file in owner_platform.py owner_engine_install.py; do protected_tool "$tools/$file"; done
    shift
    engine_python -I -B "$tools/owner_platform.py" "$@"
    return
  fi
  if [[ $1 == --engine ]]; then
    protected_tool "$tools/owner_engine_install.py"
    shift
    engine_python -I -B "$tools/owner_engine_install.py" "$@"
    return
  fi
  printf 'Doxentriq VM preparation preview. This command covers packages and storage only.\n'
  if [[ -e /etc/autosoft || -L /etc/autosoft ]]; then show_storage; return; fi
  require_host_capacity full "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)" "$(nproc)"
  package_step "$1"
  if [[ $1 == --status ]]; then
    printf 'Packages present. Encrypted storage has not been prepared.\n'
    exit 3
  fi
  storage_step
}

main "$@"
