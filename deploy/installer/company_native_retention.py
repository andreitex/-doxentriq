"""Packaged native Store/Source worker; not a complete installation command.

IT authenticates the emitted worker out of band and runs it in a clean isolated
root Python process. Only signed schema4 source is eligible. Execute/verify must
be a direct child of the trusted Bash admission parent. This worker never ACKs
that parent and never activates public services, overwrites a stage or retries effects.
The explicit infrastructure/identity successors initialize private services only.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import zlib
from types import ModuleType

PACKAGE = None  # @NATIVE_RETENTION_PACKAGE@
HOST_TOOL_CATALOG = None  # @COMPANY_HOST_TOOL_CATALOG@
HOST_PACKAGE_CATALOG = None  # @COMPANY_HOST_PACKAGE_CATALOG@
HOST_ENGINE_CATALOG = None  # @COMPANY_HOST_ENGINE_CATALOG@
PUBLIC_SERVICES_ENABLED = False  # @PUBLIC_SERVICES_ENABLED@
BOOT_PERSISTENCE_ENABLED = False  # @BOOT_PERSISTENCE_ENABLED@
ACME_TOOL_INPUTS = None  # @COMPANY_ACME_TOOL_INPUTS@
STAGES = ('company-platform-store', 'company-source-materialize')
MAX_DELIVERY = 1024 * 1024
MAX_PACKED_DELIVERY = MAX_DELIVERY + 1024
MAX_PROGRAM = 131072


def require(value, reason='native-retention-unavailable'):
    if value is not True:
        raise ValueError(reason)


def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value): return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode('ascii')


def decode_capture(value, pin, *, compressed, maximum):
    """Decode one bounded capture; the original content pin remains authoritative."""
    require(type(pin) is dict and set(pin) == {'bytes', 'sha256'})
    require(type(pin['bytes']) is int and 0 < pin['bytes'] <= maximum
            and type(pin['sha256']) is str and re.fullmatch('[a-f0-9]{64}', pin['sha256']) is not None)
    if compressed:
        require(type(value) is dict and set(value) == {'encoding', 'bytes', 'sha256', 'base64'}
                and value['encoding'] == 'zlib-base64')
        require(type(value['bytes']) is int and 0 < value['bytes'] <= maximum+1024
                and type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']) is not None)
        encoded, cap = value['base64'], value['bytes']
    else:
        encoded, cap = value, pin['bytes']
    require(type(encoded) is str and 0 < len(encoded) <= 4*((cap+2)//3))
    raw = base64.b64decode(encoded, validate=True)
    require(0 < len(raw) <= cap)
    if compressed:
        require(len(raw) == value['bytes'] and sha(raw) == value['sha256'])
        decoder = zlib.decompressobj()
        try:
            raw = decoder.decompress(raw, pin['bytes']+1)
        except zlib.error as error:
            raise ValueError('invalid-compressed-delivery') from error
        # Never flush an unbounded stream or accept a concatenated/trailing one.
        require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
    require(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'])
    return raw


def decode_delivery(value, pin, *, compressed):
    return decode_capture(value, pin, compressed=compressed, maximum=MAX_DELIVERY)


def decode_program(row, *, compressed_allowed):
    require(type(row) is dict)
    if set(row) == {'bytes', 'sha256', 'base64'}:
        return decode_capture(row['base64'], {k: row[k] for k in ('bytes', 'sha256')},
                              compressed=False, maximum=MAX_PROGRAM)
    require(compressed_allowed is True and set(row) == {'bytes', 'sha256', 'encoding', 'payload'}
            and row['encoding'] == 'zlib-base64' and type(row['payload']) is dict
            and set(row['payload']) == {'bytes', 'sha256', 'base64'})
    return decode_capture(dict(encoding='zlib-base64', **row['payload']),
                          {k: row[k] for k in ('bytes', 'sha256')}, compressed=True, maximum=MAX_PROGRAM)


def load_package(package=PACKAGE):
    require(type(package) is dict)
    legacy = set(package) == {'programs', 'delivery', 'authentication'}
    require(legacy or (set(package) == {'schemaVersion', 'programs', 'delivery', 'authentication'}
            and type(package['schemaVersion']) is int and package['schemaVersion'] in (2, 3)))
    expected_programs = {'cli', 'delivery', 'record', 'store', 'crypto', 'station', 'request', 'records',
                              'configuration', 'configuration_worker', 'repository_io', 'repository_worker',
                              'runtime_pair_parent', 'runtime_pair_worker', 'stored_startup', 'startup_worker', 'preparation_handoff',
                              'render_io', 'render_commands', 'render_verify', 'render_worker',
                              'host_tool_profiles', 'host_packages', 'host_package_runtime', 'foundation_worker',
                              'engine_packages', 'engine_native', 'engine_elf', 'infrastructure_host', 'infrastructure_policy', 'infrastructure_io', 'infrastructure_transport', 'infrastructure_probe', 'infrastructure_commands', 'infrastructure_evidence', 'infrastructure_verify', 'infrastructure_predecessor', 'infrastructure_worker', 'identity_io', 'identity_commands', 'identity_evidence', 'identity_split', 'identity_worker', 'identity_predecessor', 'quota_units', 'quota_service', 'quota_worker',
                              'public_policy','public_io','public_probe','public_commands','public_worker','boot_runtime','boot_worker'}
    acme_programs={'acme_authority','acme_certificates','acme_lifecycle','acme_storage','acme_profile','acme_tools','acme_commands','acme_io','acme_render'}
    require(type(package['programs']) is dict and set(package['programs']) in (expected_programs,expected_programs|acme_programs,
        expected_programs|acme_programs|{'acme_renewal'}))
    captured = {name: decode_program(row, compressed_allowed=not legacy and package['schemaVersion'] == 3)
                for name, row in package['programs'].items()}
    auth = dict(package['authentication'])
    delivery = decode_delivery(package['delivery'], auth['delivery_pin'], compressed=not legacy)
    auth['bootstrap_records'] = {path: base64.b64decode(raw, validate=True) for path, raw in auth['bootstrap_records'].items()}
    modules = {}
    # Validate every byte capture before executing any of them. The whole
    # package's company delivery authenticity is an external prerequisite.
    for name, raw in captured.items():
        module = ModuleType('company_native_' + name)
        require(module.__name__ not in sys.modules)
        module.__file__ = '<company packaged ' + name + '>'
        sys.modules[module.__name__] = module
        exec(compile(raw, module.__file__, 'exec'), module.__dict__)
        modules[name] = module
    auth.update(delivery_module=modules['delivery'], running_cli_raw=captured['cli'])
    return modules, delivery, auth


def host_tool_binding(modules,observed_platform):
    """The outer authenticated worker digest binds the complete catalog bytes.

    This function grants no parent authority and performs no host effects. A
    missing catalog keeps render-only packages usable while refusing any tool
    binding inferred from installed tools. This projection does not start services.
    """
    if HOST_ENGINE_CATALOG is not None:
        require(HOST_TOOL_CATALOG is None and HOST_PACKAGE_CATALOG is None,'mixed-vendor-and-company-catalogs-refused')
        C,E,H=(modules[name] for name in ('engine_packages','engine_native','host_package_runtime'))
        raw,digest=H.captured(HOST_ENGINE_CATALOG,C.MAX_BYTES)
        binding=E.bind(raw,expected_catalog_sha256=digest,observed_platform=observed_platform,catalog=C)
        return E.tool_binding(binding,C)
    item=HOST_TOOL_CATALOG
    require(type(item) is dict and set(item)=={'bytes','sha256','base64'})
    require(type(item['bytes']) is int and 0<item['bytes']<=16384 and type(item['sha256']) is str)
    require(type(item['base64']) is str and len(item['base64'])<=21848)
    raw=base64.b64decode(item['base64'],validate=True)
    require(len(raw)==item['bytes'] and sha(raw)==item['sha256'])
    return modules['host_tool_profiles'].bind(raw,expected_catalog_sha256=item['sha256'],observed_platform=observed_platform)


def host_catalogs():
    if HOST_ENGINE_CATALOG is not None:
        require(HOST_TOOL_CATALOG is None and HOST_PACKAGE_CATALOG is None,'mixed-vendor-and-company-catalogs-refused')
        return {'engine':HOST_ENGINE_CATALOG}
    return {'tools':HOST_TOOL_CATALOG,'packages':HOST_PACKAGE_CATALOG}


def invocation(request, request_raw, stage, command, *, parent=None, plan=None, outcome=None):
    return canonical(dict(schemaVersion=1, scope='FULL_RETENTION_CLI_INVOCATION_ONLY',
        command=command, stage=stage, requestSha256=sha(request_raw),
        releaseSha256=request['releaseSha256'], operationId=request['operationId'] if stage == STAGES[0]
            else sha(('source:'+request['operationId']).encode())[:32],
        storeOperationId=request['operationId'], planSha256=sha(plan) if plan else None,
        outcomeSha256=outcome, parent=parent))


def run_stage(modules, delivery, auth, command, request_raw, invocation_raw, *, plan=None, execution=None):
    C, S = modules['cli'], modules['station']
    reader = modules['record'].prepare_record_reader(C, expected_command=command)
    collaborators = None
    with C.authenticated_cli(delivery, **auth) as controller:
        collaborators = S.stage_inputs(controller, request_raw, modules['crypto'])
        supplied = dict(collaborators)
        if command == 'plan-stage':
            supplied.pop('parent_system_module')
            supplied.pop('parent_system')
        observation = controller.dispatch(command, request_raw=request_raw,
            request_sha256=sha(request_raw), invocation_raw=invocation_raw,
            invocation_sha256=sha(invocation_raw), plan_raw=plan,
            execution_evidence=execution, **supplied)
        S.require_released(collaborators)
    S.require_released(collaborators)
    return observation, reader(observation)['record']


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('command', choices=('plan-stage', 'execute-verify', 'inspect-completion',
        'configuration-action', 'configure-foundation', 'verify-configuration',
        'repository-action', 'seed-repository', 'verify-repository',
        'runtime-pair-action', 'initialize-runtime-pair', 'verify-runtime-pair',
        'preparation-handoff-action', 'verify-completed-preparation',
        'continuation-ready', 'startup-action', 'inspect-stored-startup', 'verify-stored-startup',
        'render-action', 'render-ready', 'render-configuration', 'verify-render',
        'infrastructure-action','infrastructure-ready','initialize-private-infrastructure','verify-private-infrastructure',
        'identity-action','provision-initial-identity','verify-initial-identity',
        'quota-action','activate-private-quota','verify-private-quota',
        'public-services-action','activate-public-services','verify-public-services',
        'boot-persistence-action','enable-boot-persistence','verify-boot-persistence'))
    p.add_argument('--request', required=True)
    p.add_argument('--stage', choices=STAGES)
    p.add_argument('--parent', nargs=7)
    p.add_argument('--predecessor')
    p.add_argument('--guided-package-sha')
    p.add_argument('--persist', action='store_true')
    a = p.parse_args(argv)
    require(type(PACKAGE) is dict, 'company-packaged-worker-required')
    modules, delivery, auth = load_package()
    S = modules['station']
    S.baseline()
    require(re.fullmatch(r'/opt/autosoft-company/requests/[a-f0-9]{32}\.json', a.request) is not None)
    request_raw = S.read_protected(a.request, 4096)
    request = modules['request'].validate_request(request_raw, request_sha256=sha(request_raw))
    require(Path(a.request).stem == request['operationId'] and request['operationId'] != '0'*32)
    if a.command in modules['preparation_handoff'].COMMANDS:
        require(a.stage is None and not a.persist and a.predecessor is not None and a.guided_package_sha is not None)
        worker_raw=S.read_protected(Path(__file__),2*1024**2)
        modules['preparation_handoff'].run(a.command,modules,delivery,auth,request,request_raw,sha(worker_raw),
            a.parent,a.predecessor,a.guided_package_sha,host_catalogs=host_catalogs())
        return
    require(a.predecessor is None and a.guided_package_sha is None)
    if a.command in modules['public_worker'].COMMANDS:
        require(PUBLIC_SERVICES_ENABLED is True,'this-company-package-is-private-only')
    if a.command in modules['boot_worker'].COMMANDS:
        require(PUBLIC_SERVICES_ENABLED is True and BOOT_PERSISTENCE_ENABLED is True,'this-company-package-does-not-enable-boot')
        require(a.stage is None and not a.persist)
        worker_raw=S.read_protected(Path(__file__),2*1024**2)
        modules['public_worker'].run(a.command,modules,delivery,auth,request,request_raw,sha(worker_raw),a.parent,
            host_tool_binding=host_tool_binding,acme_tool_inputs=ACME_TOOL_INPUTS)
        return
    for label in ('infrastructure_worker','identity_worker','quota_worker','public_worker'):
        if a.command in modules[label].COMMANDS:
            require(a.stage is None and not a.persist)
            worker_raw=S.read_protected(Path(__file__),2*1024**2)
            modules[label].run(a.command,modules,delivery,auth,request,request_raw,sha(worker_raw),a.parent,host_tool_binding=host_tool_binding)
            return
    if a.command in ('render-action','render-ready','render-configuration','verify-render'):
        require(a.stage is None and not a.persist)
        worker_raw = S.read_protected(Path(__file__), 2 * 1024 ** 2)
        render_options={'acme_tool_inputs':ACME_TOOL_INPUTS,'host_tool_binding':host_tool_binding}if 'acme_authority'in modules else{}
        modules['render_worker'].run(a.command, modules, delivery, auth, request,
            request_raw, sha(worker_raw), a.parent,**render_options)
        return
    if a.command in ('continuation-ready', 'startup-action', 'inspect-stored-startup', 'verify-stored-startup'):
        require(a.stage is None and not a.persist)
        worker_raw = S.read_protected(Path(__file__), 2 * 1024 ** 2)
        modules['startup_worker'].run(a.command, modules, delivery, auth, request,
            request_raw, sha(worker_raw), a.parent)
        return
    if a.command in ('runtime-pair-action', 'initialize-runtime-pair', 'verify-runtime-pair'):
        require(a.stage is None and not a.persist)
        worker_raw = S.read_protected(Path(__file__), 2 * 1024 ** 2)
        modules['runtime_pair_worker'].run(a.command, modules, delivery, auth, request,
            request_raw, sha(worker_raw), a.parent)
        return
    if a.command in ('repository-action', 'seed-repository', 'verify-repository'):
        require(a.stage is None and not a.persist)
        worker_raw = S.read_protected(Path(__file__), 2 * 1024 ** 2)
        modules['repository_worker'].run(a.command, modules, delivery, auth, request,
            request_raw, sha(worker_raw), a.parent)
        return
    if a.command in ('configuration-action', 'configure-foundation', 'verify-configuration'):
        require(a.stage is None and not a.persist)
        worker_raw = S.read_protected(Path(__file__), 2 * 1024 ** 2)
        modules['configuration_worker'].run(a.command, modules, delivery, auth, request,
            request_raw, sha(worker_raw), a.parent,
            host_catalogs=host_catalogs())
        return
    require(a.stage in STAGES)
    directory = Path('/opt/autosoft-company/evidence') / request['operationId'] / a.stage
    R = modules['records']
    identity = R.delivery_identity(auth)
    if a.command == 'plan-stage':
        require(a.parent is None)
        _, raw = run_stage(modules, delivery, auth, 'plan-stage', request_raw,
            invocation(request, request_raw, a.stage, 'plan-stage'))
        # The original closed planning record is DATA, not execution evidence.
        if a.persist:
            plan, action = R.planning_record(raw, request, request_raw, a.stage, identity)
            R.prepare_stage(request['operationId'], a.stage)
            R.write_record(str(directory), 'planned.json', raw)
            R.write_record(str(directory), 'plan.json', plan)
            print(action)
        else:
            sys.stdout.buffer.write(raw)
        return
    require(a.parent is not None)
    plan = S.read_protected(directory / 'plan.json', 16384)
    require(canonical(json.loads(plan)) == plan)
    if a.command == 'inspect-completion':
        require(not a.persist)
        # Origin and child-exit qualification remain the trusted Bash parent's
        # responsibility. Independently hold its live pidfd/lock evidence here.
        with modules['cli'].authenticated_cli(delivery, **auth) as controller:
            P = controller.original_modules['parent']
            parent_input = P.ParentInput.from_argv(a.parent)
            require(parent_input.request == sha(request_raw) and parent_input.stage == a.stage)
            with P.hold_parent(parent_input) as parent:
                parent.check()
                planned = S.read_protected(directory / 'planned.json', 32768)
                require(R.planning_record(planned, request, request_raw, a.stage, identity)[0] == plan)
                marker = R.completion(S.read_protected(directory / 'executed.json',32768),
                    S.read_protected(directory / 'verified.json',32768), plan,
                    request, request_raw, a.stage, a.parent, identity)
                parent.check()
        R.write_record(str(directory), 'confirmation', marker, mode=0o600)
        return
    require(not os.path.lexists(directory / 'executed.json'), 'stage-already-executed-reconciliation-required')
    call = invocation(request, request_raw, a.stage, 'execute-stage', parent=a.parent, plan=plan)
    observation, executed = run_stage(modules, delivery, auth, 'execute-stage', request_raw, call, plan=plan)
    result = json.loads(executed)
    # Existing protected exclusive-file protocol, not a new completion format.
    before = S.metadata(os.stat(directory, follow_symlinks=False))
    modules['store'].store_executed_record(str(directory), expected_directory_metadata=before,
        completed_record_raw=executed, os_module=os, sys_module=sys,
        fcntl_module=S.fcntl, clock=time.monotonic)
    require(S.read_protected(directory / 'executed.json', 32768) == executed)
    verification_call = invocation(request, request_raw, a.stage, 'verify-stage', parent=a.parent,
        plan=plan, outcome=result['outcomeSha256'])
    _, verified = run_stage(modules, delivery, auth, 'verify-stage', request_raw, verification_call,
        plan=plan, execution=observation)
    check = json.loads(verified)
    require(check['outcomeSha256'] == result['outcomeSha256']
            and check['result']['operationResult'] == result['result']['operationResult'])
    # The original closed verification record goes to the trusted Bash parent.
    # Only that parent may confirm after observing this process exit successfully.
    if a.persist:
        R.completion(executed, verified, plan, request, request_raw, a.stage, a.parent, identity)
        R.write_record(str(directory), 'verified.json', verified)
    else:
        sys.stdout.buffer.write(verified)


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        print('native-retention-unavailable; preserve partial effects and parent admission evidence', file=sys.stderr)
        sys.exit(74)
