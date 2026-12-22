#!/usr/bin/env python3
"""Exercise two preloaded owner tool candidates against pinned offline inputs."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tarfile
import uuid

# Only load trusted code alongside this script. No imports from the test inputs.
SPEC = importlib.util.spec_from_file_location('maintenance_scanner', Path(__file__).with_name('maintenance_scanner.py'))
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)
require = S.require
MIB = 1024**2
USER = '65534:65534'
ENV = ['PATH=/usr/local/bin', 'HOME=/tmp', 'TMPDIR=/tmp', 'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt']
LABEL = 'io.doxentriq.owner-tool-check'
PLATFORM = {'os': 'linux', 'architecture': 'amd64'}
OCI = 'application/vnd.oci.image.'
PROVIDERS = ('route53', 'gcloud', 'cpanel')
FLAGS = ('env-file', 'renew-days', 'no-random-sleep', 'reuse-key', 'path', 'domains', 'dns',
         'email', 'server', 'accept-tos')
ADVISORY = 'CVE-2023-38545'
VERSIONS = {'vulnerable': '7.88.1-10', 'fixed': '7.88.1-10+deb12u4'}


def inventory(case):
    """Public synthetic records only. No package is downloaded or installed."""
    version = VERSIONS[case]
    return {'etc/os-release': b'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n',
            'etc/debian_version': b'12.0\n',
            'var/lib/dpkg/status': ('Package: libcurl4\nStatus: install ok installed\nArchitecture: amd64\n'
                f'Source: curl ({version})\nVersion: {version}\nDescription: Synthetic inventory only\n\n').encode()}


def digest(value):
    return (isinstance(value, str) and S.DIGEST.fullmatch(value) and value != 'sha256:' + '0'*64)


def inputs(args):
    require(digest(args.lego_manifest) and digest(args.trivy_manifest) and args.lego_manifest != args.trivy_manifest,
            'distinct-oci-manifest-digests-required')
    hashes = (args.archive_sha256, args.db_sha256, args.metadata_sha256)
    require(len(set(hashes)) == 3 and all(digest('sha256:'+v) for v in hashes), 'invalid-input-pins')
    for version in (args.lego_version, args.trivy_version):
        require(re.fullmatch(r'[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:-[a-zA-Z0-9][a-zA-Z0-9.-]{0,40})?', version),
                'invalid-reviewed-version')
    for name in (args.db_dir, args.lego_archive, args.work):
        require(re.fullmatch(r'/srv/[A-Za-z0-9][A-Za-z0-9._-]{0,62}(?:/[A-Za-z0-9._-]{1,128}){1,20}', name)
                and str(Path(name)) == name and '..' not in Path(name).parts, 'unsafe-input-path')
    data = Path(*Path(args.work).parts[:3])
    require(all(Path(p).is_relative_to(data) for p in (args.db_dir, args.lego_archive)), 'one-data-volume-required')
    work = Path(args.work)
    require(not work.is_relative_to(args.db_dir) and work.parts[3] not in (
        'docker', 'containerd', 'security-cache', 'security', 'acme', 'runtime', 'engine-bundle',
        'config', 'owner', 'journal'), 'choose-a-separate-review-workspace')
    return data


def local_host(data):
    S.protected(data, directory=True)
    S.protected(data/'.autosoft-encrypted')
    mount = S.bounded_process(['/usr/bin/findmnt', '-n', '-o', 'TARGET,SOURCE,FSTYPE,OPTIONS',
                               '--target', str(data)], timeout=5).stdout.decode('ascii').split()
    require(len(mount) == 4 and mount[:3] == [str(data), '/dev/mapper/autosoft-data', 'xfs']
            and {'rw', 'nodev', 'nosuid'} <= set(mount[3].split(','))
            and {'prjquota', 'pquota'} & set(mount[3].split(',')), 'verify-encrypted-storage-first')
    S.protected(Path('/usr/bin/docker'))
    pid = S.bounded_process(['/usr/bin/systemctl', 'show', '-p', 'MainPID', '--value', 'docker.service'],
                            timeout=5).stdout.decode('ascii').strip()
    require(pid.isdecimal() and int(pid) > 1 and os.readlink('/proc/'+pid+'/exe') == '/usr/bin/dockerd',
            'local-engine-not-running')
    return S.input_identity(data), pid, S.local_socket_proof()


def snapshot(path, expected, limit, destination=None):
    before = S.protected(path, maximum=limit).lstat()
    require(0 < before.st_size <= limit, 'empty-or-oversize-input')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
        require(os.path.samestat(before, os.fstat(src.fileno())), 'file-replaced')
        h = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            piece = src.read(min(MIB, remaining))
            require(piece, 'input-truncated')
            h.update(piece)
            if destination:
                require(destination.write(piece) == len(piece), 'short-copy')
            remaining -= len(piece)
        require(not src.read(1) and h.hexdigest() == expected, 'reviewed-sha256-mismatch')
        for info in (os.fstat(src.fileno()), path.lstat()):
            require(os.path.samestat(before, info) and before.st_ctime_ns == info.st_ctime_ns, 'input-changed')
    return before.st_size


def stage(args, data, work):
    source = Path(args.db_dir)
    device = data.stat().st_dev
    require(S.protected(work.parent, directory=True).stat().st_dev == device, 'wrong-work-device')
    require(S.protected(source, directory=True).stat().st_dev == device, 'wrong-feed-device')
    files = [(source/'metadata.json', 'cache/trivy/db/metadata.json', args.metadata_sha256, 65536),
             (source/'trivy.db', 'cache/trivy/db/trivy.db', args.db_sha256, 2048*MIB),
             (Path(args.lego_archive), 'input/image.tar', args.archive_sha256, 1100*MIB)]
    work.mkdir(mode=0o700)
    (work/'security').mkdir(mode=0o700)
    expected = {}
    for original, relative, pin, maximum in files:
        out = work/relative
        out.parent.mkdir(parents=True, exist_ok=True)
        require(S.protected(original, maximum=maximum).stat().st_dev == device, 'wrong-file-device')
        with out.open('xb') as stream:
            size = snapshot(original, pin, maximum, stream)
            stream.flush()
            os.fchmod(stream.fileno(), 0o444)
            os.fsync(stream.fileno())
        group, _, name = relative.partition('/')
        expected.setdefault(group, {})[name] = dict(bytes=size, sha256=pin)
    for case in VERSIONS:
        expected[case] = {}
        for name, raw in inventory(case).items():
            path = work/case/name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(raw)
                os.fchmod(stream.fileno(), 0o444)
            expected[case][name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    # Only the staged copies are visible through read-only binds. The work
    # parent stays 0700, including on hosts with a local nobody account.
    for group in expected:
        for item in (work/group, *(work/group).rglob('*')):
            if item.is_dir():
                item.chmod(0o555)
    return expected


def preserved(work, expected, *groups):
    for group in groups:
        require(S.tree_hashes(work/group) == expected[group], 'protected-inputs-differ')
    return S.feed_metadata((work/'cache/trivy/db/metadata.json').read_bytes())


def single(*command):
    rows = S.typed_json(S.docker(*command).stdout)
    require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict, 'expected-one-local-object')
    return rows[0]


def image(data, tool, manifest):
    row = single('image', 'inspect', '--platform', 'linux/amd64', manifest)
    desc = row['Descriptor']
    require(row['Id'] == desc['digest'] == manifest and desc['mediaType'] == OCI+'manifest.v1+json'
            and row['Os'] == 'linux' and row['Architecture'] == 'amd64'
            and desc.get('platform', PLATFORM) == PLATFORM, 'wrong-local-image')
    root = data/'containerd/io.containerd.content.v1.content/blobs/sha256'

    def checked(d, limit):
        require(digest(d['digest']) and type(d['size']) is int, 'invalid-content-descriptor')
        p = root/d['digest'][7:]
        require(snapshot(p, d['digest'][7:], limit) == d['size'], 'content-length-differs')
        return p

    doc = S.typed_json(checked(desc, MIB).read_bytes())
    require(doc['schemaVersion'] == 2 and doc['mediaType'] == desc['mediaType'] and len(doc['layers']) == 1
            and doc['config']['mediaType'] == OCI+'config.v1+json'
            and doc['layers'][0]['mediaType'] == OCI+'layer.v1.tar', 'wrong-oci-profile')
    layer = doc['layers'][0]
    checked(layer, 1100*MIB)
    config = S.typed_json(checked(doc['config'], MIB).read_bytes())
    entry = '/usr/local/bin/'+tool
    profile = dict(User=USER, WorkingDir='/', Entrypoint=[entry], Env=ENV)
    require(config == dict(**PLATFORM, config=profile, rootfs=dict(type='layers', diff_ids=[layer['digest']]))
            and row['RootFS']['Layers'] == [layer['digest']]
            and all(row['Config'].get(k) == v for k, v in profile.items())
            and not any(row['Config'].get(k) for k in ('Volumes', 'Cmd', 'Healthcheck', 'ExposedPorts', 'Labels')),
            'wrong-image-profile')
    return dict(tool=tool, manifest=manifest, descriptor=dict(desc, platform=PLATFORM),
                config=doc['config']['digest'], layer=layer['digest'], entry=entry)


def archive(path, lego):
    """Only plain USTAR records. Do not follow links or parse extended headers."""
    blob = lambda key: 'blobs/sha256/'+lego[key][7:]
    needed = {'index.json', 'oci-layout', blob('manifest'), blob('config'), blob('layer')}
    seen = set()
    with path.open('rb') as stream:
        while True:
            header = stream.read(512)
            if header == bytes(512):
                tail = stream.read(tarfile.RECORDSIZE+1)
                require(512 <= len(tail) <= tarfile.RECORDSIZE and len(tail) % 512 == 0 and not any(tail),
                        'invalid-archive-trailer')
                break
            require(header[257:265] == b'ustar\x0000', 'expected-plain-ustar')
            item = tarfile.TarInfo.frombuf(header, 'ascii', 'strict')
            require(item.name in needed | {'manifest.json'} and item.name not in seen
                    and item.type == tarfile.REGTYPE and not item.linkname and 0 < item.size <= 1100*MIB,
                    'invalid-archive-member')
            seen.add(item.name)
            if item.name.startswith('blobs/'):
                remaining = item.size
                h = hashlib.sha256()
                while remaining:
                    piece = stream.read(min(remaining, MIB))
                    require(piece, 'archive-truncated')
                    h.update(piece)
                    remaining -= len(piece)
                require(h.hexdigest() == item.name.split('/')[-1], 'wrong-archive-blob')
            else:
                require(item.size <= MIB, 'oversized-archive-metadata')
                value = S.typed_json(stream.read(item.size))
                if item.name == 'manifest.json':
                    require(type(value) is list and len(value) == 1 and value[0]['Config'] == blob('config')
                            and value[0]['Layers'] == [blob('layer')]
                            and set(value[0]) <= {'Config', 'Layers', 'RepoTags'}, 'wrong-docker-save-subject')
                elif item.name == 'index.json':
                    require(value == dict(schemaVersion=2, mediaType=OCI+'index.v1+json',
                                          manifests=[lego['descriptor']]), 'wrong-archive-index')
                else:
                    require(value == {'imageLayoutVersion': '1.0.0'}, 'wrong-archive-layout')
            padding = (-item.size) % 512
            require(stream.read(padding) == bytes(padding), 'invalid-archive-padding')
    require(needed <= seen, 'missing-archive-members')


def profile(candidate, work, case):
    """Closed command set. Neither the CLI nor a report can supply container arguments."""
    tmp = 'rw,noexec,nosuid,nodev,size={}m,uid=65534,gid=65534,mode=0700'
    tmpfs = {'/tmp': tmp.format(128)}
    binds = {}
    if candidate['tool'] == 'trivy':
        require(case in ('trivy-version', 'image', 'inventory', *VERSIONS), 'invalid-scanner-operation')
        command = ('--version',)
        if case != 'trivy-version':
            subject, target = (case, '/inventory') if case in VERSIONS else ('input', '/input')
            binds = {'/cache': str(work/'cache'), target: str(work/subject)}
            command = S.ROOTFS if case in VERSIONS else S.IMAGE
            if case == 'inventory':
                command += ('--list-all-pkgs',)
        memory, cpus, pids = 1024*MIB, 2, 128
    else:
        require(candidate['tool'] == 'lego' and case in ('lego-version', 'flags', 'accounts', *PROVIDERS),
                'invalid-acme-operation')
        command = {'lego-version': ('--version',), 'flags': ('run', '--help'),
                   'accounts': ('accounts', 'list', '--path', '/acme')}.get(case, ('dnshelp', '-c', case))
        if case == 'accounts':
            tmpfs['/acme'] = tmp.format(1)
        memory, cpus, pids = 256*MIB, 1, 64
    return dict(command=list(command), memory=memory, cpus=cpus, pids=pids, tmpfs=tmpfs, binds=binds)


def create(candidate, policy, token):
    argv = ['create', '--platform=linux/amd64', '--pull=never', '--name=doxentriq-check-'+token,
            '--label='+LABEL+'='+token, '--user='+USER, '--runtime=runsc', '--network=none',
            '--read-only', '--ipc=private', '--restart=no', '--cap-drop=ALL', '--log-driver=none',
            '--security-opt=no-new-privileges', '--memory='+str(policy['memory']),
            '--cpus='+str(policy['cpus']), '--pids-limit='+str(policy['pids'])]
    for path, opts in policy['tmpfs'].items():
        argv.extend(('--tmpfs', path+':'+opts))
    for target, source in policy['binds'].items():
        argv.extend(('--volume', source+':'+target+':ro,z'))
    return argv + [candidate['manifest'], *policy['command']]


def inspect(row, candidate, policy, token, cid):
    host, conf, state = row['HostConfig'], row['Config'], row['State']
    require(row['Id'] == cid and row['Name'] == '/doxentriq-check-'+token and row['Platform'] == 'linux'
            and row['Image'] == conf['Image'] == candidate['manifest']
            and row['ImageManifestDescriptor'] == candidate['descriptor']
            and conf['Labels'] == {LABEL: token} and conf['Entrypoint'] == [candidate['entry']]
            and conf['Cmd'] == policy['command'] and conf['WorkingDir'] == '/' and conf['Env'] == ENV
            and conf['User'] == USER and not any(conf.get(k) for k in
                ('Healthcheck', 'Volumes', 'ExposedPorts', 'OpenStdin', 'StdinOnce', 'Tty')),
            'container-identity-differs')
    require(host['Runtime'] == 'runsc' and host['NetworkMode'] == 'none' and host['IpcMode'] == 'private'
            and host['ReadonlyRootfs'] is True and host['Privileged'] is False
            and host['CapDrop'] == ['ALL'] and host['LogConfig']['Type'] == 'none'
            and host['SecurityOpt'] in (['no-new-privileges'], ['no-new-privileges:true'])
            and host['RestartPolicy'] == {'Name':'no', 'MaximumRetryCount':0}
            and host['Memory'] == policy['memory'] and host['NanoCpus'] == policy['cpus']*10**9
            and host['PidsLimit'] == policy['pids'] and host['Tmpfs'] == policy['tmpfs']
            and not any(host.get(k) for k in ('CapAdd', 'PidMode', 'UTSMode', 'Devices', 'VolumesFrom',
                'DeviceRequests', 'DeviceCgroupRules', 'PortBindings', 'PublishAllPorts', 'ExtraHosts',
                'Links', 'Sysctls', 'GroupAdd', 'Privileged', 'AutoRemove', 'OomKillDisable')),
            'unsafe-sandbox-configuration')
    targets = set()
    for mount in row['Mounts']:
        target = mount['Destination']
        require(target not in targets and (
            mount['Type'] == 'tmpfs' and target in policy['tmpfs'] or
            mount['Type'] == 'bind' and mount['RW'] is False and policy['binds'].get(target) == mount['Source']),
            'unapproved-mount')
        targets.add(target)
    require(set(policy['binds']) <= targets and sorted(host.get('Binds') or []) ==
            sorted(source+':'+target+':ro,z' for target, source in policy['binds'].items()), 'mount-drift')
    require(type(state['Running']) is bool and type(state['ExitCode']) is int
            and all(state[key] is False for key in ('Paused', 'Restarting', 'Dead')), 'unknown-runtime-state')
    return S.profile(row), state


def sandbox(work, candidate, case):
    policy = profile(candidate, work, case)
    token = uuid.uuid4().hex
    command = create(candidate, policy, token)
    S.write_exclusive(work/(case+'-intent.json'), dict(operation=token, manifest=candidate['manifest'],
                      commandSha256=hashlib.sha256(S.canonical(command)).hexdigest()))
    cid = S.docker(*command).stdout.decode('ascii').strip()
    require(S.ID.fullmatch(cid), 'unknown-container-id')
    S.write_exclusive(work/(case+'-created.json'), dict(id=cid))
    initial, state = inspect(single('inspect', cid), candidate, policy, token, cid)

    def verified():
        current, status = inspect(single('inspect', cid), candidate, policy, token, cid)
        require(current == initial, 'changed-container-profile')
        return status

    require(state['Status'] == 'created' and not state['Running'] and state['Pid'] == 0
            and state['StartedAt'] == state['FinishedAt'] == '0001-01-01T00:00:00Z', 'unexpected-start')
    try:
        result = S.docker('start', '--attach', cid, timeout=300 if candidate['tool'] == 'trivy' else 60,
                          maximum=16*MIB)
        state = verified()
        require(state['Status'] == 'exited' and not state['Running'] and state['ExitCode'] == 0
                and state['OOMKilled'] is False and not state['Error'], 'tool-failed')
        return result.stdout
    finally:
        # An interrupted client is not proof of container exit. Never stop or
        # remove a resource unless its full ID, label and configuration match.
        if verified()['Running']:
            S.docker('stop', '--time=10', cid, timeout=30)
        require(not verified()['Running'], 'tool-still-running')
        require(S.docker('rm', cid).stdout.decode('ascii').strip() == cid, 'container-removal-unconfirmed')
        require(not S.docker('ps', '--all', '--no-trunc', '--filter=id='+cid, '--format={{.ID}}').stdout.strip(),
                'container-still-present')
        S.write_exclusive(work/(case+'-removed.json'), dict(id=cid))


def cli_result(case, raw, expected):
    text = raw.decode('utf-8', 'strict')
    if case.endswith('-version'):
        require(len(raw) <= 8192 and re.search(r'(?im)^(?:lego\s+|trivy\s+)?version:?\s+v?'
                + re.escape(expected) + r'(?=\s|$)', text), 'unexpected-tool-version')
    elif case == 'flags':
        require(all(re.search(r'(?<!\S)--'+flag+r'(?=[\s,=]|$)', text) for flag in FLAGS),
                'missing-renewal-flag')
    elif case in PROVIDERS:
        require(re.search(r'(?i)\b'+case+r'\b', text), 'missing-dns-provider')
    else:
        require(case == 'accounts' and text.strip() == 'No accounts were found.', 'unexpected-acme-account-state')


def package_version(pkg, source=''):
    release = pkg.get(source+'Release', '')
    require(pkg.get(source+'Epoch', 0) == 0 and isinstance(release, str), 'unexpected-package-epoch')
    return pkg[source+'Version'] + ('-'+release if release else '')


def scan_result(case, raw, version, lego):
    value = S.typed_json(raw)
    require(value['SchemaVersion'] == 2 and value['Trivy']['Version'] == version
            and not value.get('SuppressedFindings'), 'unrecognized-or-suppressed-report')
    rows = value.get('Results', [])
    require(type(rows) is list and all(not row.get('SuppressedFindings') and
            type(row.get('Vulnerabilities', [])) is list for row in rows), 'incomplete-scanner-results')
    findings = [item for row in rows for item in row.get('Vulnerabilities', [])]
    if case in VERSIONS:
        require(value['ArtifactType'] == 'filesystem' and value['Metadata']['OS']['Family'] == 'debian'
                and len(rows) == 1 and rows[0]['Type'] == 'debian' and len(rows[0]['Packages']) == 1,
                'missing-synthetic-inventory')
        pkg = rows[0]['Packages'][0]
        require(pkg['Name'] == 'libcurl4' and pkg['SrcName'] == 'curl'
                and package_version(pkg) == package_version(pkg, 'Src') == VERSIONS[case],
                'wrong-fixture-package')
        matches = [item for item in findings if item['VulnerabilityID'] == ADVISORY]
        require(len(matches) == int(case == 'vulnerable') and all(
            item['PkgName'] == 'libcurl4' and item['InstalledVersion'] == VERSIONS[case]
            and item['FixedVersion'] == VERSIONS['fixed'] and item['Severity'] in ('MEDIUM', 'HIGH', 'CRITICAL')
            for item in matches), 'advisory-boundary-failed')
        return dict(version=VERSIONS[case], advisory=ADVISORY, detected=bool(matches))
    require(case in ('image', 'inventory') and value['ArtifactType'] == 'container_image'
            and value['Metadata']['ImageID'] == lego['config'], 'wrong-scan-subject')
    require(all(v['Severity'] == 'LOW' for v in findings), 'review-image-findings-before-continuing')
    if case == 'inventory':
        require(len(rows) == 1 and rows[0]['Type'] == 'gobinary' and
                rows[0]['Target'].lstrip('/') == lego['entry'][1:] and type(rows[0]['Packages']) is list
                and rows[0]['Packages'] and all(p['Name'] and p['Version'] for p in rows[0]['Packages']),
                'missing-lego-go-inventory')
        return dict(packages=len(rows[0]['Packages']), lowFindings=len(findings))
    return dict(lowFindings=len(findings))


def check(args):
    data, work = inputs(args), Path(args.work)
    host = local_host(data)
    expected = stage(args, data, work)
    preserved(work, expected, *expected)
    results = {}
    with S.local_docker_configuration(work):
        images = {name: image(data, name, getattr(args, name+'_manifest')) for name in ('trivy', 'lego')}
        archive(work/'input/image.tar', images['lego'])
        for case in ('trivy-version', 'lego-version', *VERSIONS, 'image', 'inventory', *PROVIDERS, 'flags', 'accounts'):
            print('Checking '+case, file=sys.stderr, flush=True)
            tool = 'trivy' if case in ('trivy-version', *VERSIONS, 'image', 'inventory') else 'lego'
            version = getattr(args, tool+'_version')
            preserved(work, expected)
            raw = sandbox(work, images[tool], case)
            if case in (*VERSIONS, 'image', 'inventory'):
                preserved(work, expected, 'cache', case if case in VERSIONS else 'input')
                details = scan_result(case, raw, version, images['lego'])
            else:
                cli_result(case, raw, version)
                details = {}
            results[case] = dict(stdoutSha256=hashlib.sha256(raw).hexdigest(), **details)
        for name, candidate in images.items():
            require(image(data, name, candidate['manifest']) == candidate, 'image-drift')
    require(local_host(data) == host, 'engine-or-storage-changed')
    feed = preserved(work, expected, *expected)
    report = dict(scope='OWNER_OFFLINE_TOOL_COMPATIBILITY', functionalChecksPassed=True,
                  productionAuthorized=False, securityQualified=False, dnsTested=False, certificateIssued=False,
                  feed=feed, dbSha256=args.db_sha256, metadataSha256=args.metadata_sha256,
                  legoArchiveSha256=args.archive_sha256, images=images, results=results,
                  trivyVersion=args.trivy_version, legoVersion=args.lego_version, checkedAt=S.STAMP())
    S.write_exclusive(work/'compatibility.json', report)
    return report


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error('Supply each option only once.')
        setattr(namespace, self.dest, values)


def parse():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('trivy-manifest', 'lego-manifest', 'lego-archive', 'archive-sha256',
                 'db-dir', 'db-sha256', 'metadata-sha256', 'work'):
        parser.add_argument('--'+name, action=Once, required=True)
    parser.add_argument('--lego-version', action=Once)
    parser.add_argument('--trivy-version', action=Once)
    parser.add_argument('--run-offline', action='store_true', required=True,
                        help='Create isolated test containers and private copies for this check.')
    args = parser.parse_args()
    if args.lego_version is None:
        args.lego_version = '5.10.3'
    if args.trivy_version is None:
        args.trivy_version = '0.76.2-doxentriq.3'
    return args


def main():
    args = parse()
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3, 11) and os.geteuid() == 0
                and sys.flags.isolated and sys.dont_write_bytecode, 'use-root-linux-python-3.11-or-later-with-I-B')
        os.environ.clear()
        os.environ.update(PATH='/usr/bin:/bin', LC_ALL='C', HOME='/')
        os.umask(0o077)
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, S.abort_signal)
        sys.stdout.buffer.write(S.canonical(check(args))+b'\n')
        return 0
    except (OSError, ValueError, TypeError, LookupError, AttributeError, OverflowError, RecursionError,
            MemoryError, subprocess.SubprocessError, tarfile.TarError) as error:
        reason = str(error) if isinstance(error, S.ScannerUnavailable) else 'check-protected-inputs-engine-and-profile'
        print('Compatibility check stopped ('+reason+'). Preserve the work directory for review.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
