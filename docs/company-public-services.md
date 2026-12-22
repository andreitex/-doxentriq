# Company service startup

The authenticated guided-package producer has an explicit `--public-services` option. It adds one same-parent stage after private infrastructure, initial identity and the quota helper. The default package still stops after private quota support. An administrator request cannot turn this option on or supply a Compose file, command, image or host path.

The public variant exposes `--install-services` and `--services-status` in its generated entry. It retains the existing delivered filenames and exact receipt membership. Its final stage creates only the ten declared service containers: dependency proxy, OpenTelemetry collector, Prometheus, Loki, Grafana, packager, broker, control API, worker and Caddy. It retains the five already verified private container IDs and network IDs. Caddy starts last, after every preceding service is still ready. Only Caddy publishes ports 80 and 443.

Each create/start action has a durable intent. An uncertain command poisons that execution; restarting or adopting a replacement container is not a recovery strategy. The independent readback uses the saved exact IDs, source, image references, original live parent, quota predecessor and closed effect records. Missing, stale or partial evidence remains available for IT reconciliation. A stage confirmation records local service readiness, not a complete installation.

Rendered inputs remain held through no-follow descriptors. The declared Compose SELinux label transition is checked separately from service writes. Existing private business data is not traversed. New service directories become writable in the admission model only after that service's recorded start intent. The quota process and socket inode stay bound through the shared-label transition; the original process is not restarted.

Readiness has deliberately narrow meanings. Worker readiness requires startup recovery, a live Rabbit consumer and a bounded database read through its private loopback endpoint. Control readiness checks its configured storage/auth mode. Broker and packager health checks establish initialized service mode and TLS, not successful external integrations. OpenTelemetry's probe checks only the configured TLS metrics listener. Local Caddy checks use the configured names and captured certificate against loopback; they do not prove client DNS, firewall or network reachability. Client access, browser MFA, telemetry delivery, backups, operational timers, reboot acceptance and the installation-complete marker remain separate work.

The installer checks that Caddy has Docker restart policy `no` in the Compose
model and in the actual container. The other fourteen services retain
`unless-stopped`. See [guarded boot persistence](company-boot-persistence.md)
for the startup order and recovery procedure after a Caddy crash.

The pinned Compose binary rendered the current source with synthetic inputs in
an isolated Linux process without network or Docker daemon access. The
[captured model](../tests/fixtures/company_public_compose_model.json) covers
15 services and 11 networks. Only Caddy's restart policy changed when the
guard was introduced. The rebuilt Compose 5.7.0+doxentriq.3 produced the
same 43,845 bytes on the guarded source as the earlier binary. The fixture
identifies that new binary. The portable tests validate the model directly and
reject a copy with the old policy. Actual container startup and reboot behavior
still need verification on a live host.

The earlier 69 component checks passed across retained runs, covering 16
portable cases, ten protected Linux input and socket cases, five eight-stage
parent cases and 38 related regression checks. The final six-case run preserved
the 408-package host baseline and staged sources. Earlier fixture failures
involved a restrictive umask, a shared suite deadline, a sparse test-file size
limit and a missing staged template. The test VM still needs qualified engine
and runtime artifacts, service images and verification of SELinux transitions
during actual service startup.

Run the portable contract tests with `python3 -I -B tests/test_company_public_services.py`. The Linux root fixtures are `tests/test_company_public_inputs_native.py` and `tests/test_company_public_entry_native.py`; run them through the existing protected `DOXENTRIQ_NATIVE_TEST_ROOT` test harness. They exercise descriptor/socket continuity and the real parent journal with explicit synthetic service effects, without Docker or host-service activation.
