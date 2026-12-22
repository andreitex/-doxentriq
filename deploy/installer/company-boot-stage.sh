# Explicit company boot-persistence continuation.
  local identity_outcome=$outcome
  printf 'Starting verified storage support.\n'
  _ci_step company-private-quota quota-action activate-private-quota verify-private-quota private-quota-verified-v1
  local quota_outcome=$outcome
  printf 'Starting local services; HTTPS starts last.\n'
  _ci_step company-public-services public-services-action activate-public-services verify-public-services public-services-verified-v1
  local public_outcome=$outcome
  printf 'Enabling guarded boot persistence; services stay running.\n'
  _ci_step company-boot-persistence boot-persistence-action enable-boot-persistence verify-boot-persistence boot-persistence-verified-v1
  final_outcome=$(_il_hash "boot-persistence-only-v1:$request_sha:$store_outcome:$source_outcome:$startup_outcome:$render_outcome:$infrastructure_outcome:$identity_outcome:$quota_outcome:$public_outcome:$outcome"); final_outcome=${final_outcome%% *}
  install_lock_complete "$session" "$final_outcome"
  printf 'Guarded boot persistence verified. Reboot acceptance, operational timers, browser MFA, backups and complete installation remain pending.\n'
