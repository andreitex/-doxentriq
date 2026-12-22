#!/bin/bash -p
# One IT session for the community preparation stages. No activation authority.
set -Eeuo pipefail
set +x +v
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC

usage() {
  printf '%s\n' 'Doxentriq community VM preparation preview' \
    '  /bin/bash -p scripts/setup-vm.sh --check-host    Check OS and sandbox compatibility offline' \
    '  sudo /bin/bash -p scripts/setup-vm.sh --initialize' \
    '  sudo /bin/bash -p scripts/setup-vm.sh --prepare' \
    '  sudo /bin/bash -p scripts/setup-vm.sh --status [RELEASE_SHA256]' \
    '  sudo /bin/bash -p scripts/setup-vm.sh --check-activation RELEASE_SHA256 REPORT_DIR REPORT_SHA256' \
    'Check activation reviews the prepared runtime and package coverage. No services start.' \
    'Use a trusted root-owned checkout and independently reviewed lab inputs.' \
    'Preparation can install packages, create encrypted storage, start the engine,' \
    'stage a release, download images and save test settings.' \
    'Initialize also stages readable service files, service storage and the initial Redis access rules.' \
    'After broker storage approval a read-only check verifies host runtime compatibility.' \
    'Each write requires review. This preview stops before service activation.'
}

stop() { printf 'Setup stopped. %s\n' "$*" >&2; exit 1; }

# The live engine check remains mandatory. Never source the OS metadata as shell code.
host_check() {
  local release=$1 arch=$2 labels=$3 line id='' version='' value
  [[ $arch == x86_64 && -r $release ]] || stop 'Use a supported x86-64 Linux guest with readable OS information.'
  while IFS= read -r line || [[ -n $line ]]; do
    case $line in
      ID=*|VERSION_ID=*)
        value=${line#*=}
        if [[ $value == \"*\" || $value == \'*\' ]]; then value=${value:1:-1}; fi
        [[ $value =~ ^[a-z0-9.]+$ ]] || stop 'Invalid OS identity. Check /etc/os-release.'
        if [[ $line == ID=* && -z $id ]]; then id=$value
        elif [[ $line == VERSION_ID=* && -z $version ]]; then version=$value
        else stop 'Ambiguous OS identity. Check /etc/os-release.'
        fi ;;
    esac
  done < "$release"
  [[ $id:$version =~ ^(debian:(12|13)|rocky:(9\.([4-9]|[1-9][0-9])|10\.[1-9][0-9]?))$ ]] ||
    stop 'Use Debian 12 or 13, Rocky 9.4+ or Rocky 10.1+ for sandbox trials.'
  if [[ $id == rocky && -f $labels && ! -L $labels && -r $labels && $(cat -- "$labels") == 1 ]]; then
    printf '%s\n' "Rocky $version is a candidate for scoped gVisor testing." \
      'Host and Docker SELinux stay enforcing. Only approved gVisor data containers omit SELinux labels.'
    return 0
  fi
  if [[ $id == rocky || -e $labels || -L $labels ]]; then
    printf '%s\n' "Workload startup blocked on $id $version." \
      'Keep SELinux enforcing. The scoped gVisor exception requires a verified Rocky host and Docker policy.' >&2
    return 3
  fi
  printf '%s\n' "Debian $version is a candidate for sandbox testing." \
    'The live engine, resources, encrypted storage and security checks are still required.'
}

digest() {
  [[ $1 =~ ^[0-9a-f]{64}$ && $1 != 0000000000000000000000000000000000000000000000000000000000000000 ]] ||
    stop 'Provide the reviewed 64-character lowercase SHA-256.'
}

check_path() {
  local p=$1 kind=$2 maximum=$3 owner size
  [[ $p == /* && $p != *//* && $p != */ && $p != *[[:cntrl:]]* && $p != *\\* &&
     /"$p"/ != */../* && /"$p"/ != */./* && ${#p} -le 4096 ]] ||
    stop 'Use an absolute, canonical path without symlinks.'
  if [[ $kind = file ]]; then
    [[ -f $p && $(stat -c %h -- "$p") == 1 ]] || stop 'Expected an existing regular file without links.'
    size=$(stat -c %s -- "$p")
    (( size > 0 && size <= maximum )) || stop 'A selected input has an unexpected size.'
  else
    [[ -d $p ]] || stop 'The release directory is missing.'
  fi
  while :; do
    [[ ! -L "$p" ]] || stop 'An installation path contains a symbolic link.'
    owner=$(stat -c '%u:%g:%a' -- "$p")
    [[ $owner =~ ^0:0:([0-7]{3,4})$ ]] && (( (8#${BASH_REMATCH[1]} & 8#022) == 0 )) ||
      stop 'Use root-owned paths with no other writers.'
    [[ $p != / ]] || break
    p=${p%/*}; p=${p:-/}
  done
}

read_field() {
  printf '%s ' "$2" >&2
  IFS= read -r "$1" || stop 'A required installation input was missing.'
}

check_pin() {
  local observed
  observed=$(sha256sum -- "$1")
  [[ ${observed%% *} == "$2" ]] || stop 'The manifest or release digest differs. Verify the delivery before proceeding.'
}

step() {
  local label=$1 rc=0
  shift
  printf '\n%s\n' "$label"
  /usr/bin/env -i PATH="$PATH" HOME=/ LANG=C LC_ALL=C TZ=UTC /bin/bash -p "$driver" "$@" || rc=$?
  case $rc in
    0) return 0 ;;
    2) printf '%s\n' 'Cancelled. Completed steps remain in place.' >&2 ;;
    3) printf '%s\n' 'This stage is incomplete. Follow the status guidance before continuing.' >&2 ;;
    *) printf '%s\n' 'This stage failed. Preserve the existing files and check the reported issue.' >&2 ;;
  esac
  exit "$rc"
}

prepare() {
  local bundle manifest engine_pin release release_pin total=4
  if [[ ${1:-} == --initialize ]]; then total=8; fi
  printf '%s\n' 'Use a disposable VM and lab credentials only. Have both reviewed digests available.' \
    'Enter local file paths below. Do not enter credentials at these prompts.'
  read_field bundle 'Engine tar path'
  read_field manifest 'Engine manifest path'
  read_field engine_pin 'Reviewed engine manifest SHA-256'
  read_field release 'Platform release directory'
  read_field release_pin 'Reviewed release.json SHA-256'
  digest "$engine_pin"
  digest "$release_pin"
  check_path "$bundle" file 1224867840
  check_path "$manifest" file 65536
  check_path "$release" directory 0
  check_path "$release/release.json" file 1048576
  check_pin "$manifest" "$engine_pin"
  check_pin "$release/release.json" "$release_pin"
  printf '%s\n' 'Both document digests match. Each stage checks its payload and asks before making changes.'
  step "1 of $total. Prepare packages and encrypted storage." --guided
  step "2 of $total. Verify and install the reviewed engine." --engine guided \
    --bundle "$bundle" --manifest "$manifest" --manifest-sha256 "$engine_pin"
  step "3 of $total. Stage source and check required images." --platform guided \
    --release "$release" --release-sha256 "$release_pin"
  step "4 of $total. Review and save the private settings." --platform configure --release-sha256 "$release_pin"
  if [[ ${1:-} == --initialize ]]; then
    step "5 of $total. Review private service files on encrypted storage." --platform stage-inputs --release-sha256 "$release_pin"
    step "6 of $total. Review the initial service directories and Redis rules." --platform prepare-data --release-sha256 "$release_pin"
    step "7 of $total. Review storage for the deployment broker." --platform prepare-broker --release-sha256 "$release_pin"
    step "8 of $total. Check runtime compatibility without starting services." --platform service-check --release-sha256 "$release_pin"
  fi
  printf '%s\n' 'Preparation completed. Service activation and security acceptance are still pending.' \
    'No platform login is available from this setup.'
}

status() {
  if [[ $# == 1 ]]; then digest "$1"; fi
  step 'Checking host preparation.' --status
  step 'Checking the engine.' --engine status
  if [[ $# == 0 ]]; then
    printf '%s\n' 'To check the staged release and settings, repeat --status with the reviewed release digest.'
    return 3
  fi
  step 'Checking the release and local images.' --platform status --release-sha256 "$1"
  step 'Checking the private settings.' --platform settings-status --release-sha256 "$1"
  printf '%s\n' 'Release and settings verified. This status does not check workload compatibility or service readiness.'
  if [[ -e /etc/rocky-release || -e /sys/fs/selinux/enforce || -L /sys/fs/selinux/enforce ]]; then
    if [[ -e /etc/rocky-release && -f /sys/fs/selinux/enforce && ! -L /sys/fs/selinux/enforce &&
          $(cat /sys/fs/selinux/enforce) == 1 ]]; then
      printf '%s\n' 'Verify the scoped gVisor exception and Docker policy with --check-activation before startup.'
      return 0
    fi
    printf '%s\n' 'Workload startup is blocked. Keep SELinux enforcing and preserve the prepared volume.' >&2
    return 3
  fi
  printf '%s\n' 'After step 7, use --check-activation with the reviewed release and scan to check the live engine and package coverage.'
}

check_activation() {
  local release=$1 reports=$2 evidence=$3
  # Reject bad input before entering a privileged driver. The scanner
  # independently pins the directory, files and mount via open descriptors.
  digest "$release"
  digest "$evidence"
  check_path "$reports" directory 0
  host_check /etc/os-release "$(uname -m)" /sys/fs/selinux/enforce
  step 'Checking the prepared service files, private storage and live runtime.' \
    --platform service-check --release-sha256 "$release"
  step 'Checking the exact data service images, scan dates and package coverage.' \
    --platform scan-status --release-sha256 "$release" --evidence "$reports" --evidence-sha256 "$evidence"
  printf '%s\n' 'The runtime and package checks passed. No services started.' \
    'Activation is still pending. Complete the native software, registry and startup review before first use.' >&2
  return 3
}

main() {
  case "${1:-}" in
    --check-host)
      [[ $# == 1 ]] || { usage; exit 64; }
      host_check /etc/os-release "$(uname -m)" /sys/fs/selinux/enforce
      return ;;
    --prepare|--initialize) [[ $# == 1 ]] || { usage; exit 64; } ;;
    --status) [[ $# -le 2 ]] || { usage; exit 64; } ;;
    --check-activation) [[ $# == 4 ]] || { usage; exit 64; } ;;
    -h|--help|'') usage; return ;;
    *) usage; exit 64 ;;
  esac
  [[ $EUID = 0 && $- == *p* ]] || stop 'Run with sudo /bin/bash -p on the dedicated VM.'
  local here driver
  here=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
  driver=$here/prepare-vm.sh
  check_path "$here/setup-vm.sh" file 1048576
  check_path "$driver" file 1048576
  if [[ $1 == --status ]]; then shift; status "$@"; return; fi
  if [[ $1 == --check-activation ]]; then shift; check_activation "$@"; return; fi
  [[ -t 0 && -t 1 && -t 2 ]] || stop 'Use an interactive terminal for every decision.'
  # A blocked workload can still be used to test the preparation and recovery steps.
  host_check /etc/os-release "$(uname -m)" /sys/fs/selinux/enforce || [[ $? == 3 ]] || stop 'Host check failed.'
  prepare "$1"
}

main "$@"
