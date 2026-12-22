#!/bin/bash -p
# Initial trust comes from IT's authenticated copy of this launcher and the
# independent company pins. Never import functions from the candidate delivery.
set -Eeuo pipefail
set +x +v
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC TMPDIR=/run

refuse() {
  printf 'Doxentriq bootstrap stopped. %s\n' "$1" >&2
  exit 74
}

usage() {
  printf '%s\n' \
    'Doxentriq bootstrap for IT operators' \
    '  --runtime-status ENTRY_DIRECTORY ENTRY_SHA256' \
    '  --install-runtime ENTRY_DIRECTORY ENTRY_SHA256' \
    '  --placement-status ENTRY_DIRECTORY ENTRY_SHA256 DELIVERY_DIRECTORY RECEIPT_SHA256' \
    '  --place ENTRY_DIRECTORY ENTRY_SHA256 DELIVERY_DIRECTORY RECEIPT_SHA256' \
    'Authenticate this launcher and obtain the hashes independently from the company.' \
    'Use status before changing the VM. Runtime installation can add packages and a vendor key.' \
    'Placement copies the guided delivery. Neither action installs the full platform.'
}

pin() {
  [[ $1 =~ ^[a-f0-9]{64}$ && ! $1 =~ ^0{64}$ ]] ||
    refuse 'An independent lowercase SHA-256 digest is required for each input.'
}

# No symlinks, traversal or untrusted writers anywhere above either input.
protected_directory() {
  local path=$1 current=/ part mode
  local -a parts
  [[ ${#path} -le 1024 && $path =~ ^(/[a-zA-Z0-9_][a-zA-Z0-9._-]*)+$ ]] ||
    refuse 'Use a simple absolute path with no links or traversal.'
  IFS=/ read -r -a parts <<< "$path"
  (( ${#parts[@]} <= 33 )) || refuse 'The delivery path is too deep.'
  for part in "${parts[@]}"; do
    current="${current%/}/$part"
    [[ -d $current && ! -L $current ]] || refuse 'A required directory is missing or linked.'
    mode=$(/usr/bin/stat -c '%u:%g:%a' -- "$current")
    [[ $mode =~ ^0:0:([0-7]{3,4})$ ]] && (( (8#${BASH_REMATCH[1]} & 8#022) == 0 )) ||
      refuse 'Use root-owned directories without group or public write access.'
  done
  [[ $mode == 0:0:700 ]] || refuse 'Each input directory must have permissions 0700.'
}

identity() {
  /usr/bin/stat -c '%d:%i:%f:%u:%g:%a:%h:%s:%.Y:%.Z' "$@"
}

capture() {
  local file=$1 limit=$2 expected=$3 fd before dev ino type uid gid mode links bytes modified changed status actual
  [[ -f $file && ! -L $file ]] || refuse 'The required bootstrap file is missing or linked.'
  before=$(identity -- "$file")
  IFS=: read -r dev ino type uid gid mode links bytes modified changed <<< "$before"
  # GNU stat %f is the hexadecimal mode including the regular-file type.
  [[ $type =~ ^8[0-9a-f]{3}$ && "$uid:$gid:$mode:$links" == 0:0:400:1 ]] ||
    refuse 'The bootstrap must be a single root-owned regular file with permissions 0400.'
  [[ $bytes =~ ^[1-9][0-9]{0,4}$ && $bytes -le $limit ]] ||
    refuse 'The bootstrap file is empty or too large.'
  exec {fd}<"$file" || refuse 'The bootstrap file could not be opened.'
  [[ $(identity -L -- "/proc/self/fd/$fd") == "$before" ]] ||
    refuse 'The bootstrap file was replaced before reading.'
  # EOF at the exact byte count is required. A NUL or growth trips the limit.
  status=0
  IFS= read -r -d '' -n "$((bytes+1))" captured <&"$fd" || status=$?
  [[ $status == 1 && ${#captured} == "$bytes" && $captured == *$'\n' ]] ||
    refuse 'The bootstrap is truncated or contains invalid bytes.'
  [[ $(identity -L -- "/proc/self/fd/$fd") == "$before" && $(identity -- "$file") == "$before" ]] ||
    refuse 'The bootstrap file changed while reading.'
  exec {fd}<&- || refuse 'The bootstrap file could not be closed.'
  actual=$(printf '%s' "$captured" | /usr/bin/sha256sum)
  [[ ${actual%% *} == "$expected" ]] ||
    refuse 'The bootstrap differs from the independently approved digest. Do not execute it.'
}

main() {
  local action=${1:-} directory expected captured
  local -a options=()
  case $action in
    --help|-h) [[ $# == 1 ]] || refuse 'Unexpected arguments.'; usage; return ;;
    --runtime-status|--install-runtime) [[ $# == 3 ]] || refuse 'Check the runtime arguments with --help.' ;;
    --placement-status|--place) [[ $# == 5 ]] || refuse 'Check the placement arguments with --help.' ;;
    *) usage >&2; exit 64 ;;
  esac
  [[ $- == *p* ]] || refuse 'Use a trusted copy with /bin/bash -p as described in the bootstrap guide.'
  [[ $EUID == 0 && $UID == 0 ]] || refuse 'Run this command as root.'
  [[ $(/usr/bin/uname -sm) == 'Linux x86_64' ]] || refuse 'This bootstrap requires Linux x86-64.'
  directory=$2; expected=$3
  pin "$expected"
  protected_directory "$directory"
  case $action in
    --runtime-status|--install-runtime)
      capture "$directory/doxentriq-runtime-bootstrap.sh" 65536 "$expected"
      [[ $captured == *$'\n_rb_entry "$@"\n' ]] || refuse 'The approved entry is not a runtime bootstrap.'
      if [[ $action == --runtime-status ]]; then options=(--status); fi
      ;;
    --placement-status|--place)
      pin "$5"
      protected_directory "$4"
      capture "$directory/doxentriq-place-guided.sh" 40960 "$expected"
      [[ $captured == *$'\ncompany_place_guided_entry "$@"\n' ]] || refuse 'The approved entry is not a guided placer.'
      [[ $captured == *$'\n'"BP_RECEIPT='$5'"$'\n'* ]] ||
        refuse 'The supplied delivery receipt does not match the approved placement entry.'
      if [[ $action == --placement-status ]]; then action=--status; fi
      options=("$action" "$4" "$5")
      ;;
  esac

  # Execute only the authenticated in-memory copy. A Bash here-string restores
  # its single removed LF and uses a pipe or an unlinked file in the RAM disk.
  # Keep the script out of process arguments and leave stdin untouched.
  [[ -d /run && ! -L /run && $(/usr/bin/stat -f -c %T /run) == tmpfs ]] ||
    refuse 'A temporary memory filesystem at /run is required.'
  exec 3<<<"${captured%$'\n'}"
  if [[ ! -p /proc/self/fd/3 ]]; then
    [[ -f /proc/self/fd/3 && $(/usr/bin/stat -f -L -c %T /proc/self/fd/3) == tmpfs ]] ||
      refuse 'The bootstrap could not be staged in memory.'
    local staged
    staged=$(/usr/bin/sha256sum < /proc/self/fd/3)
    [[ ${staged%% *} == "$expected" ]] || refuse 'The staged bootstrap differs from the approved digest.'
  fi
  exec -c /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC \
    /bin/bash --noprofile --norc /proc/self/fd/3 "${options[@]}"
}

main "$@"
