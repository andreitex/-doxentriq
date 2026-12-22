#!/usr/bin/env bash
# TEMPLATE: company-authenticated additive runtime phase, never a full installer.
set -Eeuo pipefail
set +x +v
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
LC_ALL=C LANG=C TZ=UTC; export LC_ALL LANG TZ
# @EMBED_INSTALL_LOCK@
# @RUNTIME_BOOTSTRAP_CONSTANTS@
# This phase precedes guided delivery, which creates /opt/autosoft-company exclusively.
RB_PACKET=/opt/doxentriq-runtime-bootstrap/$RB_PLAN
RB_BASE=/var/lib/doxentriq-runtime-bootstrap
RB_WORK=$RB_BASE/$RB_PLAN
RB_ADMISSION=/etc/autosoft-install-admission
RB_QUERY='%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
declare -A RB_PACKET_IDENTITIES=()
declare -a RB_RPMS=()

_rb_time() {
  local now; now=$(_il_tool date +%s)
  [[ "$now" =~ ^[0-9]{10}$ ]] && ((now>=RB_NOT_BEFORE && now<RB_EXPIRES && now-RB_METADATA_AT<=86400)) || _il_fail bootstrap_expired
}
_rb_hash() {
  local hash; hash=$(_il_tool head -c "$(($2+1))" -- "$1" | _il_tool sha256sum)
  [[ "$hash" =~ ^[a-f0-9]{64}[[:space:]] ]] || _il_fail bootstrap_digest_unavailable
  printf '%s' "${hash%% *}"
}
_rb_regular() {
  local path=$1 size=$2 before dev ino bits uid gid mode links bytes modified changed
  _il_path "$path"; _il_ancestors "$path"
  [[ -f "$path" && ! -L "$path" ]] || _il_fail bootstrap_regular_file_required
  before=$(_il_metadata "$path")
  IFS=: read -r dev ino bits uid gid mode links bytes modified changed <<< "$before"
  [[ "$uid:$gid:$links:$bytes" = "0:0:1:$size" ]] && (( (8#$mode & 8#022)==0 )) || _il_fail bootstrap_file_profile
  printf '%s' "$before"
}
_rb_tool() {
  local before; before=$(_rb_regular "$1" "$2")
  [[ -x "$1" && $(_rb_hash "$1" "$2") = "$3" && $(_rb_regular "$1" "$2") = "$before" ]] || _il_fail bootstrap_tool_changed
}
_rb_base_tools() {
# @RUNTIME_BOOTSTRAP_BASE_TOOLS@
}
_rb_release() {
  local path=$1 before size line id='' version=''
  size=$(_il_tool stat -c %s -- "$path")
  [[ "$size" =~ ^[0-9]{1,4}$ ]] && ((size>0 && size<=4096)) || _il_fail bootstrap_os_release_size
  before=$(_rb_regular "$path" "$size")
  [[ $(_rb_hash "$path" "$size") = "$RB_OS_SHA" ]] || _il_fail bootstrap_os_release_differs
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      ID=*) [[ -z "$id" ]] || _il_fail bootstrap_ambiguous_os; id=$line ;;
      VERSION_ID=*) [[ -z "$version" ]] || _il_fail bootstrap_ambiguous_os; version=$line ;;
    esac
  done < "$path" || _il_fail bootstrap_os_release_unavailable
  [[ "$id" = ID=rocky || "$id" = 'ID="rocky"' || "$id" = "ID='rocky'" ]] || _il_fail bootstrap_os_release_differs
  [[ "$version" = "VERSION_ID=$RB_VERSION" || "$version" = "VERSION_ID=\"$RB_VERSION\"" ||
     "$version" = "VERSION_ID='$RB_VERSION'" ]] || _il_fail bootstrap_os_release_differs
  [[ $(_rb_regular "$path" "$size") = "$before" ]] || _il_fail bootstrap_os_release_changed
}
_rb_absent() {
  _il_ancestors "$1"
  [[ ! -e "$1" && ! -L "$1" ]] || _il_fail bootstrap_existing_runtime_path
}
_rb_python_alias() {
  _il_ancestors /usr/bin/python3
  local before; before=$(_il_metadata /usr/bin/python3)
  [[ -L /usr/bin/python3 && $(_il_tool readlink -- /usr/bin/python3) = "$RB_ALIAS" ]] || _il_fail bootstrap_python_alias
  [[ $(_il_metadata /usr/bin/python3) = "$before" ]] || _il_fail bootstrap_alias_changed
}
_rb_prior_tools() {
# @RUNTIME_BOOTSTRAP_PRIOR_TOOLS@
}
_rb_final_tools() {
# @RUNTIME_BOOTSTRAP_FINAL_TOOLS@
  _rb_python_alias
}
_rb_packet_file() {
  local name=$1 size=$2 hash=$3 before path="$RB_PACKET/$1"
  before=$(_rb_regular "$path" "$size")
  [[ $(_il_tool stat -c %a -- "$path") = 400 && $(_rb_hash "$path" "$size") = "$hash" && $(_rb_regular "$path" "$size") = "$before" ]] || _il_fail bootstrap_packet_changed
  if [[ ${RB_PACKET_IDENTITIES[$name]+present} = present ]]; then
    [[ ${RB_PACKET_IDENTITIES[$name]} = "$before" ]] || _il_fail bootstrap_packet_replaced
  else RB_PACKET_IDENTITIES[$name]=$before; fi
}
_rb_packet() {
  _il_identity "$RB_PACKET" directory >/dev/null
# @RUNTIME_BOOTSTRAP_FILES@
  local path name count=0
  for path in "$RB_PACKET"/* "$RB_PACKET"/.[!.]* "$RB_PACKET"/..?*; do
    [[ -e "$path" || -L "$path" ]] || continue
    name=${path##*/}; ((count+=1)); ((count<=RB_COUNT)) || _il_fail bootstrap_extra_packet_member
    [[ "$name" =~ ^(vendor-key\.asc|[0-9]{2}\.rpm)$ && ${RB_PACKET_IDENTITIES[$name]+present} = present ]] || _il_fail bootstrap_unknown_packet_member
  done
  ((count==RB_COUNT)) || _il_fail bootstrap_missing_packet_member
}
_rb_db_manifest() {
  local path name size before total=0 count=0
  _il_ancestors "$RB_DATABASE/placeholder"
  for path in "$RB_DATABASE"/* "$RB_DATABASE"/.[!.]* "$RB_DATABASE"/..?*; do
    [[ -e "$path" || -L "$path" ]] || continue
    name=${path##*/}; ((count+=1)); ((count<=RB_DATABASE_COUNT)) || _il_fail bootstrap_extra_database_file
    case "$name" in
      .rpm.lock|rpmdb.sqlite|rpmdb.sqlite-shm|rpmdb.sqlite-wal) ;;
      .rpmdbdirsymlink_created) [[ "$RB_VERSION" = 10.3 ]] || _il_fail bootstrap_unknown_database_file ;;
      *) _il_fail bootstrap_unknown_database_file ;;
    esac
    size=$(_il_tool stat -c %s -- "$path"); [[ "$size" =~ ^[0-9]+$ ]] && ((size<=268435456)) || _il_fail bootstrap_database_size
    total=$((total+size)); ((total<=268435456)) || _il_fail bootstrap_database_total
    if [[ "$name" = rpmdb.sqlite-wal ]]; then ((size==0)) || _il_fail bootstrap_live_wal; fi
    before=$(_rb_regular "$path" "$size")
    printf '%s\t%s\t%s\t%s\n' "$name" "$size" "$(_rb_hash "$path" "$size")" "$before"
    [[ $(_rb_regular "$path" "$size") = "$before" ]] || _il_fail bootstrap_database_changed
  done
  ((count==RB_DATABASE_COUNT)) || _il_fail bootstrap_incomplete_database
}
_rb_expected_db() {
  local before; before=$(_rb_regular "$RB_DATABASE/$1" "$2")
  [[ $(_rb_hash "$RB_DATABASE/$1" "$2") = "$3" && $(_rb_regular "$RB_DATABASE/$1" "$2") = "$before" ]] || _il_fail bootstrap_baseline_database_differs
}
_rb_baseline_db() {
# @RUNTIME_BOOTSTRAP_DATABASE@
}
_rb_run() (
  # This is native vendor-tool execution. No Python or candidate payload executes.
  _il_close_copies
  exec -c /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC \
    /usr/bin/timeout --kill-after=15 600 "$@"
)
_rb_inventory() {
  local label=$1 expected=$2 before after path name size hash metadata destination="$RB_WORK/$1"
  [[ "$label" =~ ^[a-z][a-z0-9-]{0,40}$ && ! -e "$destination" && ! -L "$destination" ]] || _il_fail bootstrap_fresh_observation_required
  _rb_base_tools
  before=$(_rb_db_manifest)
  _il_tool mkdir -m 0700 -- "$destination"
  while IFS=$'\t' read -r name size hash metadata; do
    _il_tool cp --no-dereference -- "$RB_DATABASE/$name" "$destination/$name"
    [[ $(_rb_hash "$destination/$name" "$size") = "$hash" ]] || _il_fail bootstrap_snapshot_copy_changed
  done <<< "$before"
  after=$(_rb_db_manifest); [[ "$before" = "$after" ]] || _il_fail bootstrap_database_changed_during_copy
  _rb_run /usr/bin/rpm --dbpath "$destination" --define "_rpmlock_path $destination/.rpm.lock" -qa --queryformat "$RB_QUERY" > "$destination.query" 2> "$destination.stderr"
  [[ $(_il_tool stat -c %s -- "$destination.query") -le 1048576 ]] || _il_fail bootstrap_inventory_bound
  _il_tool sort -- "$destination.query" > "$destination.sorted"
  [[ $(_rb_hash "$destination.sorted" 1048576) = "$expected" ]] || _il_fail bootstrap_inventory_differs
  [[ $(_rb_db_manifest) = "$before" ]] || _il_fail bootstrap_database_changed_during_query
  RB_DB_OBSERVED=$before
  _il_tool sync -f -- "$destination.query"; _il_tool sync -f -- "$RB_WORK"
}
_rb_key_readback() {
  local db=$1 label=$2
  _rb_run /usr/bin/rpm --dbpath "$db" --define "_rpmlock_path $db/.rpm.lock" -q gpg-pubkey --queryformat "$RB_QUERY" > "$RB_WORK/$label.keys" 2> "$RB_WORK/$label.keys.stderr"
  [[ $(_rb_hash "$RB_WORK/$label.keys" 16384) = "$RB_KEY_INVENTORY" ]] || _il_fail bootstrap_key_inventory_differs
  _rb_run /usr/bin/rpm --dbpath "$db" --define "_rpmlock_path $db/.rpm.lock" -q gpg-pubkey --queryformat '%{DESCRIPTION}\n' > "$RB_WORK/$label.description" 2> "$RB_WORK/$label.description.stderr"
  [[ $(_rb_hash "$RB_WORK/$label.description" 32768) = "$RB_KEY_DESCRIPTION" ]] || _il_fail bootstrap_key_material_differs
}
_rb_package_identity() {
  _rb_run /usr/bin/rpm --dbpath "$RB_WORK/keys" --define "_rpmlock_path $RB_WORK/keys/.rpm.lock" -qp --queryformat "$RB_QUERY" "$RB_PACKET/$1" > "$RB_WORK/$1.identity" 2> "$RB_WORK/$1.identity.stderr"
  [[ $(_rb_hash "$RB_WORK/$1.identity" 16384) = "$2" ]] || _il_fail bootstrap_rpm_identity_differs
}
_rb_signature() {
  # Older rpmkeys can report digest success without a verified signature.
  # Require both its successful exit and positive signature evidence.
  local line found=false
  [[ $(_il_tool stat -c %s -- "$1") -le 16384 ]] || _il_fail bootstrap_signature_size
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      *'NOT OK'*|*NOKEY*|*NOTTRUSTED*|*BAD*) _il_fail bootstrap_signature_invalid ;;
      *Signature*': OK') found=true ;;
      *Signature*) _il_fail bootstrap_signature_invalid ;;
    esac
  done < "$1" || _il_fail bootstrap_signature_unavailable
  [[ "$found" = true ]] || _il_fail bootstrap_signature_absent
}
_rb_payloads() {
  local path name
  _il_tool mkdir -m 0700 -- "$RB_WORK/keys"
  _rb_run /usr/bin/rpmkeys --dbpath "$RB_WORK/keys" --define "_rpmlock_path $RB_WORK/keys/.rpm.lock" --define '_keyring rpmdb' --import "$RB_PACKET/vendor-key.asc" > "$RB_WORK/private-key.stdout" 2> "$RB_WORK/private-key.stderr"
  _rb_key_readback "$RB_WORK/keys" private-key
# @RUNTIME_BOOTSTRAP_IDENTITIES@
  for path in "${RB_RPMS[@]}"; do
    name=${path##*/}
    _rb_run /usr/bin/rpmkeys --dbpath "$RB_WORK/keys" --define "_rpmlock_path $RB_WORK/keys/.rpm.lock" --define '_keyring rpmdb' --define '_pkgverify_level signature' --define '_pkgverify_flags 0x0' --checksig --verbose "$path" > "$RB_WORK/$name.signature" 2> "$RB_WORK/$name.signature.stderr"
    _rb_signature "$RB_WORK/$name.signature"
  done
  _rb_key_readback "$RB_WORK/keys" private-key-after
  _rb_packet; _rb_base_tools
}
_rb_mutation() {
  local label=$1 action=$2; shift 2
  _rb_time; _rb_packet; _rb_base_tools
  # No automatic retry: original lock history retains every unconfirmed stage.
  install_lock_stage "$IL_SESSION" "$label" "$action" /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC \
    /usr/bin/timeout --kill-after=15 600 "$@" \
    > "$RB_WORK/$label.stdout" 2> "$RB_WORK/$label.stderr"
  _il_tool sync -f -- "$RB_WORK/$label.stdout"; _il_tool sync -f -- "$RB_WORK/$label.stderr"
}
_rb_status() {
  # Historical journal observation only: no lock acquisition, native package
  # query, expiry renewal, stage confirmation or automatic recovery.
  _il_root; _il_utilities; IL_OWNER=$BASHPID
  _il_ancestors "$RB_ADMISSION"
  if [[ ! -e "$RB_ADMISSION" && ! -L "$RB_ADMISSION" ]]; then
    if [[ -e "$RB_WORK" || -L "$RB_WORK" ]]; then
      printf 'Recorded status: unknown. Evidence exists without its admission journal. Ask IT to reconcile the saved attempt; do not rerun this packet.\n'
    else
      printf 'Recorded status: no attempt is recorded for this packet. This does not check installed packages or authorize installation.\n'
    fi
    return
  fi
  IL_BASE=$RB_ADMISSION; _il_context
  local sessions_before directory found='' id count=0 session_before name total=0 action outcome expected message
  sessions_before=$(_il_metadata "$IL_BASE/sessions")
  for directory in "$IL_BASE/sessions"/* "$IL_BASE/sessions"/.[!.]* "$IL_BASE/sessions"/..?*; do
    [[ -e "$directory" || -L "$directory" ]] || continue
    ((count+=1)); ((count<=1024)) || _il_fail bootstrap_status_inventory_limit
    id=${directory##*/}; _il_session_intent "$directory" "$id"
    if [[ "$IL_FOUND_REQUEST" = "$RB_PLAN" ]]; then
      [[ -z "$found" ]] || _il_fail bootstrap_status_ambiguous_attempt
      found=$directory
    fi
  done
  if [[ -z "$found" ]]; then
    [[ $(_il_metadata "$IL_BASE/sessions") = "$sessions_before" ]] || _il_fail bootstrap_status_changed
    if [[ -e "$RB_WORK" || -L "$RB_WORK" ]]; then
      printf 'Recorded status: unknown. Evidence has no matching admission record. Ask IT to reconcile the saved attempt; do not rerun this packet.\n'
    else
      printf 'Recorded status: no matching attempt. This does not check installed packages or authorize installation.\n'
    fi
    return
  fi
  id=${found##*/}; session_before=$(_il_metadata "$found")
  for directory in "$found"/* "$found"/.[!.]* "$found"/..?*; do
    [[ -e "$directory" || -L "$directory" ]] || continue
    ((total+=1)); ((total<=6)) || _il_fail bootstrap_status_record_limit
    name=${directory##*/}
    case "$name" in intent|bootstrap-key.intent|bootstrap-key.confirmed|bootstrap-packages.intent|bootstrap-packages.confirmed|complete) ;;
      *) _il_fail bootstrap_status_unknown_record ;; esac
    _il_identity "$directory" file >/dev/null
  done
  outcome=$(_il_hash "runtime-bootstrap-observed-v1:$RB_PLAN:$RB_FINAL"); outcome=${outcome%% *}
  local label digest verified
  for label in bootstrap-key bootstrap-packages; do
    if [[ "$label" = bootstrap-key ]]; then
      action=$(_il_hash "runtime-bootstrap-key-v1:$RB_PLAN"); verified=$RB_AFTER_KEY
    else action=$(_il_hash "runtime-bootstrap-packages-v1:$RB_PLAN"); verified=$outcome; fi
    action=${action%% *}
    if [[ -e "$found/$label.intent" ]]; then _il_stage_intent "$id" "$label" "$action"; fi
    if [[ -e "$found/$label.confirmed" ]]; then
      [[ -e "$found/$label.intent" ]] || _il_fail bootstrap_status_confirmation_without_intent
      _il_read "$found/$label.confirmed"
      printf -v expected 'install-stage-confirmed-v1\nsession=%s\nstage=%s\naction=%s\noutcome=%s\nindependently_confirmed=true\n' "$id" "$label" "$action" "$verified"
      [[ "$IL_TEXT" = "$expected" ]] || _il_fail bootstrap_status_confirmation_differs
    fi
  done
  if [[ "$RB_PRIOR_KEY" = true ]]; then
    [[ ! -e "$found/bootstrap-key.intent" ]] || _il_fail bootstrap_status_unexpected_key_stage
  elif [[ -e "$found/bootstrap-packages.intent" ]]; then
    [[ -e "$found/bootstrap-key.confirmed" ]] || _il_fail bootstrap_status_unconfirmed_key_predecessor
  fi
  if [[ -e "$found/complete" ]]; then
    [[ -e "$found/bootstrap-packages.confirmed" ]] || _il_fail bootstrap_status_incomplete_final_stage
    _il_stage_inventory "$found" "$id"; _il_read "$found/complete"
    printf -v expected 'install-complete-v1\nsession=%s\nrequest=%s\nmanifest=%s\nfinal=%s\nindependently_confirmed=true\n' "$id" "$RB_PLAN" "$IL_MANIFEST" "$outcome"
    [[ "$IL_TEXT" = "$expected" ]] || _il_fail bootstrap_status_completion_differs
    message='The runtime phase has a confirmed completion record. Obtain a fresh company prerequisite profile before foundation installation.'
  elif [[ -e "$found/bootstrap-packages.confirmed" ]]; then
    message='Package readback was confirmed, but the final session record is missing. Ask IT to reconcile the saved attempt; do not rerun this packet.'
  elif [[ -e "$found/bootstrap-packages.intent" ]]; then
    message='Package installation has an unconfirmed outcome. Ask IT to inspect the saved operation and current host; do not rerun this packet.'
  elif [[ -e "$found/bootstrap-key.confirmed" ]]; then
    message='Vendor-key import was confirmed; package installation has no confirmation. Ask IT to reconcile the saved attempt before continuing.'
  elif [[ -e "$found/bootstrap-key.intent" ]]; then
    message='Vendor-key import has an unconfirmed outcome. Ask IT to inspect the saved operation and current keyring; do not rerun this packet.'
  else
    message='An attempt was admitted; no package-install intent is recorded. Ask IT to inspect the saved attempt before continuing.'
  fi
  [[ $(_il_metadata "$found") = "$session_before" && $(_il_metadata "$IL_BASE/sessions") = "$sessions_before" ]] || _il_fail bootstrap_status_changed
  _il_context
  printf 'Recorded status: %s\nCurrent package state was not checked. Status does not authorize resume or replay.\n' "$message"
}
_rb_main() {
  [[ $# = 0 ]] || _il_fail bootstrap_accepts_no_runtime_authority
  _il_root; _il_utilities; IL_OWNER=$BASHPID
  local name status action outcome before capacity
  for name in cp head sort date readlink timeout env uname df; do [[ -x /usr/bin/$name ]] || _il_fail bootstrap_missing_base_utility; done
  [[ $(_il_tool uname -s) = Linux && $(_il_tool uname -m) = x86_64 ]] || _il_fail bootstrap_platform
  _rb_release /usr/lib/os-release
  _rb_time; _rb_base_tools; _rb_packet
  capacity=$(_il_tool df --output=avail --block-size=1 /var/lib); capacity=${capacity##*$'\n'}; capacity=${capacity// /}
  [[ "$capacity" =~ ^[0-9]+$ ]] && ((capacity>=3221225472)) || _il_fail bootstrap_storage_capacity
  # A repeated packet is a status/reconciliation task, not a new session.
  [[ ! -e "$RB_WORK" && ! -L "$RB_WORK" ]] || _il_fail bootstrap_spent_packet_requires_reconciliation
  _rb_prior_tools
# @RUNTIME_BOOTSTRAP_RPMS@
  if [[ ! -e "$RB_ADMISSION" && ! -L "$RB_ADMISSION" ]]; then install_lock_initialize "$RB_ADMISSION"; fi
  install_lock_acquire "$RB_ADMISSION" "$RB_PLAN" 30
  trap 'status=$?; trap - EXIT; if [[ ${IL_ACTIVE:-} = true ]]; then install_lock_release || status=74; fi; exit "$status"' EXIT
  _il_ancestors "$RB_BASE"
  if [[ ! -e "$RB_BASE" && ! -L "$RB_BASE" ]]; then _il_tool mkdir -m 0700 -- "$RB_BASE"; _il_tool sync -f /var/lib; fi
  _il_identity "$RB_BASE" directory >/dev/null
  [[ ! -e "$RB_WORK" && ! -L "$RB_WORK" ]] || _il_fail bootstrap_spent_packet_requires_reconciliation
  _il_tool mkdir -m 0700 -- "$RB_WORK"; _il_tool sync -f -- "$RB_BASE"
  _rb_baseline_db; _rb_inventory before "$RB_BEFORE"; before=$RB_DB_OBSERVED
  _rb_payloads
  [[ $(_rb_db_manifest) = "$before" ]] || _il_fail bootstrap_baseline_changed
  if [[ "$RB_PRIOR_KEY" = false ]]; then
    action=$(_il_hash "runtime-bootstrap-key-v1:$RB_PLAN"); action=${action%% *}
    _rb_release /usr/lib/os-release; _rb_prior_tools
    _rb_mutation bootstrap-key "$action" /usr/bin/rpmkeys --dbpath "$RB_DATABASE" --define "_rpmlock_path $RB_DATABASE/.rpm.lock" --define '_keyring rpmdb' --import "$RB_PACKET/vendor-key.asc"
    _rb_inventory after-key "$RB_AFTER_KEY"; _rb_key_readback "$RB_WORK/after-key" live-key-after
    [[ $(_rb_db_manifest) = "$RB_DB_OBSERVED" ]] || _il_fail bootstrap_key_transition_changed
    install_lock_confirm_stage "$IL_SESSION" bootstrap-key "$action" "$RB_AFTER_KEY"
  else
    _rb_key_readback "$RB_WORK/before" live-key-before
  fi
  before=$RB_DB_OBSERVED
  _rb_run /usr/bin/rpm --dbpath "$RB_DATABASE" --define "_rpmlock_path $RB_DATABASE/.rpm.lock" --define '_pkgverify_level all' --define '_pkgverify_flags 0x0' --install --test "${RB_RPMS[@]}" > "$RB_WORK/test.stdout" 2> "$RB_WORK/test.stderr"
  # rpm --test can open the live DB; require its full logical state and exact key
  # afterward. There is no claim of byte-identical SQLite state after native access.
  _rb_inventory before-install "$RB_AFTER_KEY"; _rb_key_readback "$RB_WORK/before-install" key-before-install
  [[ $(_rb_db_manifest) = "$RB_DB_OBSERVED" ]] || _il_fail bootstrap_precommit_changed
  action=$(_il_hash "runtime-bootstrap-packages-v1:$RB_PLAN"); action=${action%% *}
  _rb_release /usr/lib/os-release; _rb_prior_tools
  _rb_mutation bootstrap-packages "$action" /usr/bin/rpm --dbpath "$RB_DATABASE" --define "_rpmlock_path $RB_DATABASE/.rpm.lock" --define '_pkgverify_level all' --define '_pkgverify_flags 0x0' --install "${RB_RPMS[@]}"
  _rb_inventory final "$RB_FINAL"; _rb_key_readback "$RB_WORK/final" final-key
  _rb_release /usr/lib/os-release; _rb_final_tools; _rb_packet
  [[ $(_rb_db_manifest) = "$RB_DB_OBSERVED" ]] || _il_fail bootstrap_final_state_changed
  outcome=$(_il_hash "runtime-bootstrap-observed-v1:$RB_PLAN:$RB_FINAL"); outcome=${outcome%% *}
  install_lock_confirm_stage "$IL_SESSION" bootstrap-packages "$action" "$outcome"
  install_lock_complete "$IL_SESSION" "$outcome"
  printf 'Runtime bootstrap completed. A fresh authenticated prerequisite profile is required before foundation installation.\n'
}
_rb_entry() {
  if [[ $# = 1 && "$1" = --status ]]; then
    if (_rb_status); then return 0; fi
    printf 'Recorded status: unknown. The saved journal could not be verified. Ask IT to reconcile it; no package state was checked and no action was taken.\n'
    return 74
  fi
  _rb_main "$@"
}
_rb_entry "$@"
