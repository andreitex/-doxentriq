"""Optional company-authenticated local gVisor archive transport.

The descriptor's expected digest and this module arrive in the authenticated
worker. The original foundation parent binds that whole worker. An administrator
request cannot select a path, descriptor, verifier or qualification report.
Decoding is not qualification, signing, extraction or installation.
"""
from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import time
from types import MappingProxyType

MAX_DESCRIPTOR = 8192
MAX_ARCHIVE = 128 * 1024**2
PREFIX = '/opt/autosoft-company/runtime-artifacts/'
SCOPE = 'COMPANY_LOCAL_GVISOR_ARCHIVE'
UNRELEASED = []


def require(value, reason='Company runtime artifact unavailable'):
    if not value:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def pin(value, length=64):
    require(type(value) is str and re.fullmatch('[a-f0-9]{'+str(length)+'}', value) is not None
            and value != '0' * length, 'Independent runtime artifact digest required')
    return value


def unique(rows):
    value = {}
    for key, item in rows:
        require(key not in value, 'Duplicate runtime descriptor key')
        value[key] = item
    return value


def freeze(value):
    if type(value) is dict:
        return MappingProxyType({key: freeze(item) for key, item in value.items()})
    return value


def decode(raw, *, expected_sha256, now):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_DESCRIPTOR)
    require(hashlib.sha256(raw).hexdigest() == pin(expected_sha256), 'Independent runtime descriptor digest differs')
    try:
        value = json.loads(raw, object_pairs_hook=unique,
            parse_constant=lambda _: require(False, 'Nonfinite runtime descriptor'))
        require(canonical(value) == raw, 'Canonical runtime descriptor required')
    except (UnicodeError, RecursionError, TypeError) as error:
        raise ValueError('Malformed runtime descriptor') from error
    require(type(value) is dict and set(value) == {'schemaVersion','scope','platform','runscVersion','buildVersion','versionOutputSha256',
        'archive','qualificationReportSha256','issuedAt','expiresAt'})
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and value['scope'] == SCOPE)
    platform = value['platform']
    require(type(platform) is dict and set(platform) == {'osId','versionId','architecture'})
    require(platform['architecture'] == 'x86_64' and platform['osId'] in ('debian','rocky'))
    require(type(platform['versionId']) is str and re.fullmatch(r'[0-9]{1,2}(?:\.[0-9]{1,2})?', platform['versionId']))
    require(platform['versionId'].split('.')[0] in (('12','13') if platform['osId'] == 'debian' else ('9','10')))
    require(type(value['runscVersion']) is str and re.fullmatch(r'[0-9]{8}\.[0-9]{1,8}', value['runscVersion']))
    # The request keeps the upstream point release. Company build stamps are a
    # separate identity, never substituted into the upstream download URL.
    require(type(value['buildVersion']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}', value['buildVersion']))
    pin(value['versionOutputSha256'])
    archive = value['archive']
    require(type(archive) is dict and set(archive) == {'bytes','sha256','sha512'})
    require(type(archive['bytes']) is int and 0 < archive['bytes'] <= MAX_ARCHIVE)
    pin(archive['sha256']); pin(archive['sha512'], 128); pin(value['qualificationReportSha256'])
    require(all(type(item) is int for item in (now,value['issuedAt'],value['expiresAt']))
        and 0 < value['issuedAt'] <= now < value['expiresAt'] <= value['issuedAt'] + 86400,
        'Runtime descriptor is not current')
    return value


def prepare(raw, *, expected_sha256, now):
    """Company producer projection, not evidence approval or artifact issuance."""
    descriptor = decode(raw, expected_sha256=expected_sha256, now=now)
    return dict(descriptorSha256=expected_sha256, descriptor=descriptor)


def bind(metadata, request, *, observed_platform, now):
    require(type(metadata) is dict and set(metadata) == {'descriptorSha256','descriptor'})
    descriptor = decode(canonical(metadata['descriptor']), expected_sha256=metadata['descriptorSha256'], now=now)
    require(descriptor['platform'] == dict(observed_platform), 'Runtime artifact platform differs')
    require(descriptor['runscVersion'] == request['runscVersion']
        and descriptor['archive']['sha512'] == request['runscSha512'], 'Runtime artifact differs from company request')
    return freeze(dict(scope=SCOPE, descriptorSha256=metadata['descriptorSha256'],
        path=PREFIX + descriptor['archive']['sha256'] + '/gvisor.tar.zstd',
        archive=descriptor['archive'], runscVersion=descriptor['runscVersion'],
        buildVersion=descriptor['buildVersion'], versionOutputSha256=descriptor['versionOutputSha256'],
        platform=descriptor['platform'], qualificationReportSha256=descriptor['qualificationReportSha256'],
        issuedAt=descriptor['issuedAt'], expiresAt=descriptor['expiresAt'],
        qualificationEvidenceVerified=False, installationPerformed=False))


def read_at(fd, amount, offset):
    return os.pread(fd, amount, offset)


@contextmanager
def sealed_capture(archive, reader, recheck):
    """Capture authenticated bytes into a sealed Linux memfd, never executable."""
    import fcntl
    require(not UNRELEASED and hasattr(os, 'memfd_create'), 'Sealed runtime input requires Linux')
    fd = os.memfd_create('doxentriq-runtime-archive', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        digests = (hashlib.sha256(), hashlib.sha512()); offset = 0
        while offset < archive['bytes']:
            recheck(); amount = min(65536, archive['bytes'] - offset); raw = reader(amount, offset)
            require(type(raw) is bytes and 0 < len(raw) <= amount, 'Runtime artifact truncated')
            for item in digests: item.update(raw)
            view = memoryview(raw)
            while view:
                count = os.write(fd, view); require(count > 0); view = view[count:]
            offset += len(raw)
        require(not reader(1, offset) and digests[0].hexdigest() == archive['sha256']
                and digests[1].hexdigest() == archive['sha512'], 'Runtime artifact bytes differ')
        recheck(); os.fchmod(fd, 0o400)
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        def verify():
            recheck(); info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_size == archive['bytes']
                and stat.S_IMODE(info.st_mode) == 0o400 and fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals,
                'Sealed runtime input changed')
        verify()
        # NativeRunner explicitly inherits this one FD into prepare. Its lifetime
        # then belongs to that child as well, even if the worker is interrupted.
        yield fd, verify
        verify()
    finally:
        try: os.close(fd)
        except BaseException: UNRELEASED.append(fd); raise


@contextmanager
def held_archive(metadata, request, *, observed_platform, station, check_authority, clock=time.time):
    """Hold protected acquisition input and sealed bytes through the effect.

    The station checks root ownership, ancestors, no links and descriptor/path
    identity. Root ownership is a host trust boundary, not immutability. Only the
    sealed capture reaches prepare; external bytes are rehashed afterward.
    """
    binding = bind(metadata, request, observed_platform=observed_platform, now=int(clock()))
    check_authority(); station.baseline()
    with station.held_file(binding['path'], binding['archive']['bytes']) as (fd, info, identity_check):
        require(stat.S_IMODE(info['st_mode']) == 0o400 and info['st_size'] == binding['archive']['bytes'],
                'Runtime artifact must be the exact root-only file')

        def recheck():
            require(not UNRELEASED); check_authority(); identity_check()
            require(binding['issuedAt'] <= int(clock()) < binding['expiresAt'], 'Runtime descriptor expired')

        def digest():
            recheck(); digests = (hashlib.sha256(), hashlib.sha512()); offset = 0
            while offset < binding['archive']['bytes']:
                recheck(); raw = read_at(fd, min(65536, binding['archive']['bytes'] - offset), offset)
                require(type(raw) is bytes and 0 < len(raw) <= min(65536, binding['archive']['bytes'] - offset),
                        'Runtime artifact truncated')
                for item in digests: item.update(raw)
                offset += len(raw)
            require(not read_at(fd, 1, offset) and digests[0].hexdigest() == binding['archive']['sha256']
                    and digests[1].hexdigest() == binding['archive']['sha512'], 'Runtime artifact bytes differ')
            recheck()

        with sealed_capture(binding['archive'], lambda size, offset: read_at(fd, size, offset), recheck) as (captured, verify):
            supplied = freeze(dict(binding, sealedFd=captured,sealedPath='/proc/self/fd/'+str(captured)))
            yield supplied, verify
        digest()
    check_authority()


def bind_phase(command, binding):
    """Add only company constants to the exact original prepare phase."""
    require(type(binding) is MappingProxyType and binding.get('scope') == SCOPE)
    require(type(command) is list and len(command) == 13
        and command[:4] == ['/bin/bash','--noprofile','--norc','-c'] and command[5] == 'company-foundation'
        and command[4].endswith('\ncompany_prepare_phase "$@"\n'), 'Exact foundation prepare phase required')
    archive = binding['archive']
    require(binding['path'] == PREFIX + pin(archive['sha256']) + '/gvisor.tar.zstd')
    require(command[-2] == binding['runscVersion'] and command[-1] == pin(archive['sha512'], 128))
    require(type(archive['bytes']) is int and 0 < archive['bytes'] <= MAX_ARCHIVE)
    require(type(binding.get('sealedFd'))is int and 3<=binding['sealedFd']<=2147483647
        and binding.get('sealedPath')=='/proc/self/fd/'+str(binding['sealedFd']))
    prefix = ("DOXENTRIQ_RUNTIME_ARTIFACT_PATH='" + binding['sealedPath'] + "'\n"
        "DOXENTRIQ_RUNTIME_ARTIFACT_SHA256='" + archive['sha256'] + "'\n"
        "DOXENTRIQ_RUNTIME_ARTIFACT_BYTES='" + str(archive['bytes']) + "'\n")
    result = list(command); result[4] = prefix + result[4]
    require(len(result[4].encode()) <= 65536, 'Bounded signed runtime phase required')
    return result


def verify_version(metadata, request, *, observed_platform, output, now):
    # Inspection of an already-installed, source-bound release is historical
    # identity readback. It does not renew expired installation authority.
    issued=metadata['descriptor']['issuedAt']
    require(type(now)is int and type(issued)is int and now>=issued)
    binding = bind(metadata, request, observed_platform=observed_platform, now=issued)
    require(type(output) is bytes and 0 < len(output) <= 4096
        and hashlib.sha256(output).hexdigest() == binding['versionOutputSha256'], 'Runtime build output differs')
    require(output.splitlines()[0] == ('runsc version '+binding['buildVersion']).encode('ascii'),
            'Runtime build version differs')
    return binding['versionOutputSha256']
