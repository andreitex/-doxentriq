"""Company-owned external no-op prerequisite inputs and readback action.

Expected digests, platform, modules and backend arrive in the authenticated
worker, never in the installation request. This module reads data only and
cannot confirm a journal stage, install packages, or grant qualification.
"""
from contextlib import ExitStack
import hashlib
import stat
import time
from types import MappingProxyType

DIRECTORY = '/opt/autosoft-company/bootstrap/prerequisites'
METADATA_SCOPE = 'COMPANY_EXTERNAL_NOOP_PREREQUISITE_INPUTS'
OBSERVATION_SCOPE = 'PARENT_AUTHORIZED_PREREQUISITE_READBACK_V2'
MAX_SNAPSHOT_BYTES = 16384


def require(value, reason='Authenticated external prerequisites are unavailable'):
    if not value:
        raise ValueError(reason)


def filename(kind, digest):
    require(kind in ('profile', 'snapshot'))
    return digest + ('.profile.json' if kind == 'profile' else '.rpmdb.json')


def validate_metadata(value, *, expected_backend_sha256, prerequisites):
    require(type(value) is dict, 'Company prerequisite metadata is absent')
    prerequisites.fields(value, ('schemaVersion', 'scope', 'platform', 'backendSha256', 'profile', 'snapshot'))
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1
            and value['scope'] == METADATA_SCOPE)
    prerequisites.platform(value['platform'])
    require(value['backendSha256'] == prerequisites.pin(expected_backend_sha256),
            'Embedded no-op backend identity differs')
    for kind, cap in (('profile', prerequisites.MAX_BYTES), ('snapshot', MAX_SNAPSHOT_BYTES)):
        row = value[kind]
        prerequisites.fields(row, ('bytes', 'sha256'))
        require(type(row['bytes']) is int and 0 < row['bytes'] <= cap)
        prerequisites.pin(row['sha256'])
    require(value['profile']['sha256'] != value['snapshot']['sha256'], 'Distinct external inputs required')
    return value


def bind_bytes(metadata, profile_raw, snapshot_raw, *, expected_backend_sha256,
               prerequisites, runtime, now):
    validate_metadata(metadata, expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    for kind, raw in (('profile', profile_raw), ('snapshot', snapshot_raw)):
        require(type(raw) is bytes and len(raw) == metadata[kind]['bytes']
                and prerequisites.sha(raw) == metadata[kind]['sha256'], 'External prerequisite bytes differ')
    def no_transaction_comparison(*_):
        raise ValueError('This package supports no-op prerequisites only')
    profile = prerequisites.bind(profile_raw, expected_profile_sha256=metadata['profile']['sha256'],
        expected_platform=metadata['platform'], now=now, compare_evr=no_transaction_comparison)
    return runtime.bind_noop(profile, snapshot_raw, expected_snapshot_sha256=metadata['snapshot']['sha256'],
        expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)


def prepare(profile_raw, snapshot_raw, *, expected_profile_sha256, expected_snapshot_sha256,
            expected_platform, expected_backend_sha256, prerequisites, runtime, now):
    """Company producer validation; no signature, evidence approval or host action."""
    metadata = dict(schemaVersion=1, scope=METADATA_SCOPE, platform=dict(expected_platform),
        backendSha256=expected_backend_sha256,
        profile=dict(bytes=len(profile_raw), sha256=prerequisites.pin(expected_profile_sha256)),
        snapshot=dict(bytes=len(snapshot_raw), sha256=prerequisites.pin(expected_snapshot_sha256)))
    bind_bytes(metadata, profile_raw, snapshot_raw, expected_backend_sha256=expected_backend_sha256,
               prerequisites=prerequisites, runtime=runtime, now=now)
    return metadata


def action(metadata, *, request_sha256, worker_sha256, expected_backend_sha256, prerequisites):
    validate_metadata(metadata, expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    request = prerequisites.pin(request_sha256)
    worker = prerequisites.pin(worker_sha256)
    # The metadata digest also binds the exact platform and byte bounds.
    material = ':'.join(('prerequisites-readback-v2', request, worker,
        metadata['profile']['sha256'], metadata['snapshot']['sha256'],
        metadata['backendSha256'], prerequisites.sha(prerequisites.canonical(metadata))))
    return hashlib.sha256(material.encode('ascii')).hexdigest()


def measure_inputs(metadata, *, expected_backend_sha256, prerequisites, runtime,
                   station, platform_observer, check_authority, clock=time.time):
    """Shared protected-data measurement under an already held trusted parent."""
    validate_metadata(metadata, expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    station.baseline()
    with ExitStack() as stack:
        held, raw = [], {}
        def check():
            check_authority()
            for recheck in held:
                recheck()
        check()
        for kind in ('profile', 'snapshot'):
            row = metadata[kind]
            path = DIRECTORY + '/' + filename(kind, row['sha256'])
            fd, info, recheck = stack.enter_context(station.held_file(path, row['bytes']))
            require(info['st_size'] == row['bytes'] and stat.S_IMODE(info['st_mode']) == 0o400,
                    'Protected read-only company input required')
            held.append(recheck)
            parts, offset = [], 0
            while offset < row['bytes']:
                check()
                part = station_read(fd, min(65536, row['bytes'] - offset), offset)
                require(bool(part), 'External prerequisite input truncated')
                parts.append(part); offset += len(part)
            require(not station_read(fd, 1, offset), 'External prerequisite input grew')
            raw[kind] = b''.join(parts)
            require(prerequisites.sha(raw[kind]) == row['sha256'], 'External prerequisite digest differs')
            check()
        binding = bind_bytes(metadata, raw['profile'], raw['snapshot'],
            expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites,
            runtime=runtime, now=int(clock()))
        measurement = runtime.readback(binding, prerequisites=prerequisites, station=station,
            platform_observer=platform_observer, check_authority=check, clock=clock)
        check()
    check_authority()
    return measurement


def observation(metadata, measurement, *, request_sha256, worker_sha256,
                expected_backend_sha256, prerequisites):
    expected_action = action(metadata, request_sha256=request_sha256, worker_sha256=worker_sha256,
        expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    return dict(schemaVersion=2, scope=OBSERVATION_SCOPE, requestSha256=request_sha256,
        workerSha256=worker_sha256, action=expected_action,
        metadataSha256=prerequisites.sha(prerequisites.canonical(metadata)),
        profileSha256=metadata['profile']['sha256'], snapshotSha256=metadata['snapshot']['sha256'],
        backendSha256=metadata['backendSha256'], measurement=measurement,
        qualificationEvidenceVerified=False, applyAuthorized=False,
        independentConfirmationRecorded=False, completionRecorded=False)


def readback(metadata, *, request_sha256, worker_sha256, expected_backend_sha256,
             parent_input, parent_module, prerequisites, runtime, station,
             platform_observer, clock=time.time):
    """Read protected data under the exact live action; never confirm a stage."""
    arguments = dict(request_sha256=request_sha256, worker_sha256=worker_sha256,
                     expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    expected_action = action(metadata, **arguments)
    parent_input.validate()
    require(parent_input.stage == 'prerequisites' and parent_input.request == request_sha256
            and parent_input.action == expected_action, 'Exact prerequisite parent action required')
    with parent_module.hold_parent(parent_input) as parent:
        measurement = measure_inputs(metadata, expected_backend_sha256=expected_backend_sha256,
            prerequisites=prerequisites, runtime=runtime, station=station,
            platform_observer=platform_observer, check_authority=parent.check, clock=clock)
    return observation(metadata, measurement, **arguments)


def confirmed_record(metadata, *, request_sha256, worker_sha256, expected_backend_sha256,
                     parent_input, parent, parent_module, prerequisites):
    """Read the prior v2 confirmation already held by the live foundation parent.

    This does not accept a request-supplied success flag or synthesize a current
    host measurement. HeldParent continues rechecking these exact record bytes.
    """
    arguments = dict(request_sha256=request_sha256, worker_sha256=worker_sha256,
                     expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    expected_action = action(metadata, **arguments)
    parent_input.validate()
    require(type(parent) is parent_module.HeldParent and parent.arguments == parent_input,
            'Original held foundation parent required')
    require(parent_input.stage == 'foundation' and parent_input.request == request_sha256
        and parent_input.action == prerequisites.sha(('foundation-v1:'+request_sha256+':'+worker_sha256).encode()),
        'Exact live foundation action required')
    parent.check()
    root = parent_module.BASE+'/sessions/'+parent_input.session
    def record(name, header, fields):
        path = root+'/'+name
        require(path in parent.files, 'Confirmed prerequisite record was not held by the parent')
        parent.check()
        return parent_module.record(parent.files[path][2], header, fields)
    intent = record('prerequisites.intent', 'install-stage-v1', ('session','stage','action','closed'))
    require(intent == dict(session=parent_input.session, stage='prerequisites', action=expected_action, closed='true'),
            'Exact prior v2 prerequisite intent required')
    proof = record('prerequisites.confirmed', 'install-stage-confirmed-v1',
                   ('session','stage','action','outcome','independently_confirmed'))
    require(proof['session'] == parent_input.session and proof['stage'] == 'prerequisites'
            and proof['action'] == expected_action and proof['independently_confirmed'] == 'true',
            'Exact prior v2 prerequisite confirmation required')
    outcome = prerequisites.pin(proof['outcome'])
    parent.check()
    return prerequisites.freeze(dict(scope='HELD_V2_PREREQUISITE_CONFIRMATION_ONLY',
        actionSha256=expected_action, observationSha256=outcome,
        profileSha256=metadata['profile']['sha256'], snapshotSha256=metadata['snapshot']['sha256'],
        backendSha256=metadata['backendSha256'], requestSha256=request_sha256,
        workerSha256=worker_sha256, freshReadbackMatched=False, applyAuthorized=False))


def confirmed_current(metadata, *, request_sha256, worker_sha256, expected_backend_sha256,
                      parent_input, parent, parent_module, prerequisites, runtime,
                      station, platform_observer, clock=time.time):
    """Remeasure immediately before company package effects under the same parent."""
    arguments = dict(request_sha256=request_sha256, worker_sha256=worker_sha256,
        expected_backend_sha256=expected_backend_sha256, prerequisites=prerequisites)
    prior = confirmed_record(metadata, **arguments, parent_input=parent_input,
                             parent=parent, parent_module=parent_module)
    measurement = measure_inputs(metadata, expected_backend_sha256=expected_backend_sha256,
        prerequisites=prerequisites, runtime=runtime, station=station,
        platform_observer=platform_observer, check_authority=parent.check, clock=clock)
    current = observation(metadata, measurement, **arguments)
    require(prerequisites.sha(prerequisites.canonical(current)) == prior['observationSha256'],
            'Current prerequisites differ from the separately confirmed no-op observation')
    parent.check()
    return prerequisites.freeze(dict(prior, scope='CURRENT_CONFIRMED_NOOP_PREREQUISITES', freshReadbackMatched=True))


def bind_phase(command, proof, *, prerequisites):
    """Only this current trusted proof can add constants to the fixed v2 phase."""
    require(type(proof) is MappingProxyType and proof.get('scope') == 'CURRENT_CONFIRMED_NOOP_PREREQUISITES'
            and proof.get('freshReadbackMatched') is True and proof.get('applyAuthorized') is False,
            'Fresh independently confirmed prerequisite measurement required')
    require(type(command) is list and len(command) == 13
            and command[:4] == ['/bin/bash','--noprofile','--norc','-c']
            and command[5] == 'company-foundation'
            and command[4].endswith('\ncompany_packages_v2_phase "$@"\n'), 'Fixed company package phase required')
    action_sha = prerequisites.pin(proof['actionSha256'])
    observation_sha = prerequisites.pin(proof['observationSha256'])
    result = list(command)
    result[4] = ("DOXENTRIQ_NOOP_PREREQUISITE_ACTION='"+action_sha+"'\n"
        "DOXENTRIQ_NOOP_PREREQUISITE_OBSERVATION='"+observation_sha+"'\n"+result[4])
    require(len(result[4].encode()) <= 65536, 'Bounded signed package phase required')
    return result


def station_read(fd, amount, offset):
    # A separate function makes descriptor reads replaceable in pure tests;
    # production uses only the descriptor opened by the authenticated station.
    import os
    return os.pread(fd, amount, offset)


def verify_previous(previous, **observation_arguments):
    """Remeasure instead of accepting a caller's claimed successful readback."""
    current = readback(**observation_arguments)
    require(type(previous) is dict and previous == current, 'Earlier prerequisite observation differs')
    return dict(scope='FRESH_PREREQUISITE_OBSERVATIONS_MATCH', action=current['action'],
        observation=current, independentConfirmationRecorded=False, completionRecorded=False)
