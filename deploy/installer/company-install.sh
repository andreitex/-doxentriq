#!/usr/bin/env bash
# TEMPLATE: company build-package.py emits this entry plus a pinned worker.
set -Eeuo pipefail
set +x +v
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
LC_ALL=C LANG=C TZ=UTC; export LC_ALL LANG TZ
# @EMBED_INSTALL_LOCK@

company_prerequisite_limits() {
  local soft hard after_soft after_hard
  soft=$(builtin ulimit -S -n) || _il_fail prerequisite_nofile_read
  hard=$(builtin ulimit -H -n) || _il_fail prerequisite_nofile_read
  [[ "$soft" =~ ^[0-9]{1,15}$ && ( "$hard" = unlimited || "$hard" =~ ^[0-9]{1,15}$ ) ]] || _il_fail prerequisite_nofile_unsupported
  if [[ "$hard" != unlimited ]]; then
    ((10#$hard >= 4096 && 10#$soft <= 10#$hard)) || _il_fail prerequisite_nofile_hard_below_required
  fi
  # This builtin runs in the original Bash parent; never change the hard limit.
  if ((10#$soft < 4096)); then
    builtin ulimit -S -n 4096 || _il_fail prerequisite_nofile_raise
    soft=4096
  fi
  after_soft=$(builtin ulimit -S -n) || _il_fail prerequisite_nofile_readback
  after_hard=$(builtin ulimit -H -n) || _il_fail prerequisite_nofile_readback
  [[ "$after_soft" = "$soft" && "$after_hard" = "$hard" ]] || _il_fail prerequisite_nofile_changed
}

company_capture_digest() {
  local destination=$1 descriptor status restore_noclobber=false
  shift
  _il_path "$destination"; _il_ancestors "$destination"
  [[ ! -e "$destination" && ! -L "$destination" ]] || _il_fail existing_prerequisite_observation
  if [[ ! -o noclobber ]]; then set -o noclobber; restore_noclobber=true; fi
  exec {descriptor}>"$destination" || _il_fail prerequisite_observation_open
  if [[ "$restore_noclobber" = true ]]; then set +o noclobber; fi
  # Invoke the lock API in the original parent, never in command substitution.
  if "$@" >&"$descriptor"; then status=0; else status=$?; fi
  [[ $(_il_identity "$destination" file) = "$(_il_fd_identity "$descriptor" file)" ]] || _il_fail prerequisite_observation_replaced
  exec {descriptor}>&- || _il_fail prerequisite_observation_close
  _il_tool sync -f -- "$destination" || _il_fail prerequisite_observation_sync
  ((status==0)) || return "$status"
  _il_read "$destination"
  [[ "$IL_TEXT" =~ ^[a-f0-9]{64}$'\n'$ ]] || _il_fail malformed_prerequisite_observation
}

company_prerequisites_v2() {
  local worker=$1 expected=$2 request=$3 request_sha=$4 action observations first
  # No ambient package install can satisfy an authenticated no-op profile.
  _il_tool test -x /usr/bin/python3 && _il_tool test -x /usr/bin/openssl || _il_fail supported_prerequisite_bootstrap_required
  action=$(_il_tool /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC /usr/bin/python3 -I -B "$worker" --prerequisite-action --request "$request" --worker-sha "$expected")
  [[ "$action" =~ ^[a-f0-9]{64}$ ]] || _il_fail invalid_prerequisite_action
  observations="/opt/autosoft-company/bootstrap/prerequisites/observations-$IL_SESSION"
  _il_ancestors "$observations"; _il_identity "${observations%/*}" directory >/dev/null
  [[ ! -e "$observations" && ! -L "$observations" ]] || _il_fail existing_prerequisite_observations
  _il_tool mkdir -m 0700 -- "$observations" || _il_fail prerequisite_observations_create
  _il_tool sync -f -- "${observations%/*}" || _il_fail prerequisite_observations_sync
  local parent=("$BASHPID" "$IL_DIR_FD" "$IL_LOCK_FD" "$IL_SESSION" "$request_sha" prerequisites "$action")
  company_capture_digest "$observations/first" install_lock_stage "$IL_SESSION" prerequisites "$action" /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC /usr/bin/python3 -I -B "$worker" --prerequisite-readback --prerequisite-digest --request "$request" --worker-sha "$expected" --parent "${parent[@]}"
  first=$IL_TEXT
  company_capture_digest "$observations/second" install_lock_verify "$IL_SESSION" /usr/bin/python3 -I -B "$worker" --prerequisite-readback --prerequisite-digest --request "$request" --worker-sha "$expected" --parent "${parent[@]}"
  [[ "$first" = "$IL_TEXT" ]] || _il_fail prerequisite_readbacks_differ
  _il_read "$observations/first"; [[ "$first" = "$IL_TEXT" ]] || _il_fail prerequisite_first_changed
  _il_tool sync -f -- "$observations" || _il_fail prerequisite_observations_sync
  install_lock_confirm_stage "$IL_SESSION" prerequisites "$action" "${first%$'\n'}"
}

company_entry() {
  [[ $# = 2 && $1 = --foundation-only ]] || _il_fail 'full_install_pending_signed_source_and_native_pair'
  _il_root
  [[ @HOST_CATALOGS_AVAILABLE@ = true ]] || _il_fail authenticated_host_package_catalog_required
  local prerequisite_inputs='@PREREQUISITE_INPUTS_AVAILABLE@'
  # Company DEB remains data-only; reject before admission/prerequisite effects.
  if [[ '@HOST_CATALOG_FAMILY@' = company-v2 ]]; then
    . /etc/os-release
    [[ "$ID" = rocky && ( "$VERSION_ID" = 9* || "$VERSION_ID" = 10* ) ]] || _il_fail company_package_platform_unqualified
  fi
  # With a measured baseline the producer selects the exact interpreter.
  # Refuse a missing or incomplete standard library before opening a session.
  if [[ "$prerequisite_inputs" = true ]]; then
    _il_tool /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC \
      /usr/bin/timeout --kill-after=2 10 /usr/bin/python3 -I -B -S -c \
      'import sys,tomllib; sys.exit(0 if sys.version_info >= (3,11) and tomllib.loads("version=3")=={"version":3} else 1)' \
      || _il_fail 'The required Python interpreter or TOML decoder is unavailable. Verify the approved prerequisite package set.'
  fi
  local request=$2 package worker expected actual request_sha action operation outcome entry status
  # Protected pre-admission reads use this process's descriptor namespace.
  # install_lock_acquire later binds the same identity to the actual lock.
  IL_OWNER=$BASHPID
  package=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  worker="$package/company_install.py"
  expected='@WORKER_SHA256@'
  _il_path "$package"; _il_ancestors "$worker"
  [[ -f "$worker" && ! -L "$worker" && $(stat -c %u -- "$worker") = 0 && $(stat -c %g -- "$worker") = 0 && $(stat -c %h -- "$worker") = 1 ]] || _il_fail untrusted_worker
  [[ $(stat -c %a -- "$worker") = 400 ]] || _il_fail untrusted_worker_mode
  local worker_bytes; worker_bytes=$(stat -c %s -- "$worker")
  [[ "$worker_bytes" =~ ^[0-9]+$ && "$worker_bytes" -gt 0 && "$worker_bytes" -le 524288 ]] || _il_fail worker_size
  actual=$(sha256sum -- "$worker"); [[ ${actual%% *} = "$expected" ]] || _il_fail worker_hash
  _il_path "$request"; _il_ancestors "$request"; _il_identity "$request" file >/dev/null
  _il_read "$request"; request_sha=$(_il_hash "$IL_TEXT"); request_sha=${request_sha%% *}
  if [[ "$prerequisite_inputs" = true ]]; then company_prerequisite_limits; fi
  # The namespace itself is the only fresh pre-lock effect, exclusive and fsynced.
  if [[ ! -e /etc/autosoft-install-admission && ! -L /etc/autosoft-install-admission ]]; then
    install_lock_initialize /etc/autosoft-install-admission
  fi
  install_lock_acquire /etc/autosoft-install-admission "$request_sha" 30
  trap 'status=$?; trap - EXIT; if [[ ${IL_ACTIVE:-} = true ]]; then install_lock_release || status=74; fi; exit "$status"' EXIT
  if [[ "$prerequisite_inputs" = true ]]; then
    company_prerequisites_v2 "$worker" "$expected" "$request" "$request_sha"
  elif [[ ! -x /usr/bin/python3 || ! -x /usr/bin/openssl ]]; then
    action=$(_il_hash "prerequisites-v1:$request_sha"); action=${action%% *}
    # Trusted fixed baseline only. Candidate code has not been opened or sourced.
    install_lock_stage "$IL_SESSION" prerequisites "$action" /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC /usr/bin/timeout --kill-after=15 600 /bin/bash --noprofile --norc -c '
      set -Eeuo pipefail; umask 077
      test -r /etc/os-release; . /etc/os-release
      case "$ID:$VERSION_ID" in
        debian:12|debian:13) apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y python3 openssl ;;
        rocky:9*|rocky:10*) dnf install -y python3 openssl ;;
        *) exit 74 ;;
      esac'
    _il_tool test -x /usr/bin/python3; _il_tool test -x /usr/bin/openssl
    _il_tool /usr/bin/timeout --kill-after=2 10 /usr/bin/python3 -I -B -c 'import sys; assert sys.version_info >= (3,9)'
    _il_tool /usr/bin/timeout --kill-after=2 10 /usr/bin/openssl version >/dev/null
    outcome=$(_il_tool sha256sum -- /usr/bin/python3 /usr/bin/openssl); outcome=$(_il_hash "$outcome"); outcome=${outcome%% *}
    install_lock_confirm_stage "$IL_SESSION" prerequisites "$action" "$outcome"
  fi
  operation=$(_il_tool /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC /usr/bin/python3 -I -B "$worker" --describe --request "$request" --worker-sha "$expected")
  [[ "$operation" =~ ^[a-f0-9]{32}$ ]] || _il_fail invalid_request
  action=$(_il_hash "foundation-v1:$request_sha:$expected"); action=${action%% *}
  local parent=("$BASHPID" "$IL_DIR_FD" "$IL_LOCK_FD" "$IL_SESSION" "$request_sha" foundation "$action")
  install_lock_stage "$IL_SESSION" foundation "$action" /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC /usr/bin/python3 -I -B "$worker" --foundation-only --request "$request" --worker-sha "$expected" --parent "${parent[@]}"
  # A separate read-only invocation remeasures actual effects; worker exit0 is not confirmation.
  install_lock_verify "$IL_SESSION" /usr/bin/python3 -I -B "$worker" --verify --request "$request" --worker-sha "$expected" --parent "${parent[@]}"
  _il_read "/opt/autosoft-company/evidence/$operation/verified"
  outcome=${IL_TEXT#*$'\n'outcome=}; outcome=${outcome%%$'\n'*}
  [[ "$outcome" =~ ^[a-f0-9]{64}$ && "$IL_TEXT" = $'foundation-verified-v1\noperation='"$operation"$'\noutcome='"$outcome"$'\n' ]] || _il_fail independent_verification_record
  install_lock_confirm_stage "$IL_SESSION" foundation "$action" "$outcome"
  install_lock_complete "$IL_SESSION" "$outcome"
  printf 'Foundation effects independently confirmed. Full platform installation is pending.\n'
}
company_entry "$@"
