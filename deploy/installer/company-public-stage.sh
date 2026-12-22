# Embedded only by the explicit company public-services producer option.
  local identity_outcome=$outcome
  printf 'Initial identity confirmed. Starting private storage support.\n'
  _ci_step company-private-quota quota-action activate-private-quota verify-private-quota private-quota-verified-v1
  local quota_outcome=$outcome
  printf 'Storage support confirmed. Starting application and telemetry services; HTTPS starts last.\n'
  _ci_step company-public-services public-services-action activate-public-services verify-public-services public-services-verified-v1
  final_outcome=$(_il_hash "public-services-only-v1:$request_sha:$store_outcome:$source_outcome:$startup_outcome:$render_outcome:$infrastructure_outcome:$identity_outcome:$quota_outcome:$outcome"); final_outcome=${final_outcome%% *}
  install_lock_complete "$session" "$final_outcome"
  printf 'Local services and HTTPS verified. Client access, operational timers, browser MFA, backups and reboot acceptance remain pending.\n'
