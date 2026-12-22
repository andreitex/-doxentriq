"""Generate service identities in a private encrypted workspace, then seal them with the IT settings."""
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import tempfile


INTERNAL = ('mysql', 'redis', 'rabbitmq', 'keycloak', 'registry', 'control', 'broker',
            'packager', 'prometheus', 'loki', 'otel')
CA = 'tls/ca'
ISSUER = 'secrets/runtime/app-issuer'
FRONT = 'public-tls/server'


def require(ok):
    if not ok:
        raise ValueError('Certificate verification failed. Preserve the existing installation and host key.')


def policy(settings, profile):
    require(profile in ('core', 'full'))
    internal = sorted((*INTERNAL, 'grafana') if profile == 'full' else INTERNAL)
    hosts = []
    if settings['certificate_mode'] == 'selfsigned':
        hosts = [settings[k].removeprefix('https://') for k in ('admin_origin', 'apps_base_url', 'auth_origin')]
        require(all(re.fullmatch(r'[a-z0-9.-]{1,253}', h) for h in hosts))
        hosts.append('*.' + hosts[1])
    else:
        require(settings['certificate_mode'] in ('route53', 'gcloud', 'cpanel'))
    return dict(internalServices=internal, privateEdgeNames=hosts, createPrivateCA=True,
                createApplicationIssuer=True, publicCertificateRequested=False)


def paths(plan):
    identities = {CA: [], ISSUER: []}
    identities.update({'tls/' + service + '/' + service: [service] for service in plan['internalServices']})
    if plan['privateEdgeNames']:
        identities[FRONT] = plan['privateEdgeNames']
    return identities


def issue(data, settings, source, images):
    # The caller holds the installation lock, has rechecked the encrypted mount,
    # and obtained an unexpired decision. Never render into pre-existing paths.
    profile = images.O.check_images(source.release)
    plan = policy(settings, profile)
    info = data.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
            stat.S_IMODE(info.st_mode) == 0o700 and os.geteuid() == 0)
    with tempfile.TemporaryDirectory(prefix='.enrollment-', dir=data) as temp:
        workspace = Path(temp)
        require(workspace.stat().st_dev == info.st_dev and stat.S_IMODE(workspace.stat().st_mode) == 0o700)
        for directory in ('config', 'tls', 'public-tls', 'secrets'):
            (workspace / directory).mkdir(mode=0o700)
        for name in ('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json'):
            (workspace / 'config' / name).write_bytes(source.release[name])
        boot = images.O.BOOT
        boot.certificates(workspace, settings, community_core=profile == 'core')
        return {name + ext: images.O.read_configuration(workspace / (name + ext), 16384).decode('ascii')
                for name in paths(plan) for ext in ('.key', '.crt')}


def openssl(*args, raw, fds=()):
    result = subprocess.run(['/usr/bin/openssl', *args], input=raw, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':'/'},
                            cwd='/', timeout=20, pass_fds=fds, check=True)
    return result.stdout


def pem(text, label):
    require(type(text) is str and 0 < len(text) <= 16384 and re.fullmatch(
        r'-----BEGIN ' + label + r'-----\n[A-Za-z0-9+/=\n]+\n-----END ' + label + r'-----\n', text))
    return text.encode('ascii')


def public_ca(bundle, report):
    """Export only the canonical root from a verified private HTTPS installation."""
    require(report['privateEdgePrepared'] is True and FRONT + '.crt' in bundle)
    root = pem(bundle[CA + '.crt'], 'CERTIFICATE')
    der = openssl('x509', '-outform', 'DER', raw=root)
    require(der and hashlib.sha256(der).hexdigest() == report['caSha256'])
    canonical = ssl.DER_cert_to_PEM_cert(der).encode('ascii')
    require(canonical == root)
    return canonical


def verify(bundle, settings, profile):
    """Check all private/public pairs, names, lifetime and chains without writing a key on status."""
    plan = policy(settings, profile)
    expected = paths(plan)
    require(type(bundle) is dict and set(bundle) == {n + e for n in expected for e in ('.key', '.crt')})
    root = pem(bundle[CA + '.crt'], 'CERTIFICATE')
    fingerprint = hashlib.sha256(openssl('x509', '-outform', 'DER', raw=root)).hexdigest()
    keys = set()
    with os.fdopen(os.memfd_create('doxentriq-ca'), 'w+b') as ca:
        ca.write(root)
        ca.flush()
        trust = ('verify', '-x509_strict', '-check_ss_sig', '-no-CApath', '-no-CAstore',
                 '-CAfile', '/proc/self/fd/' + str(ca.fileno()))
        for name, hosts in expected.items():
            key = pem(bundle[name + '.key'], 'PRIVATE KEY')
            cert = pem(bundle[name + '.crt'], 'CERTIFICATE')
            public = openssl('pkey', '-pubout', '-passin', 'pass:', raw=key)
            require(public and public not in keys and public == openssl('x509', '-noout', '-pubkey', raw=cert))
            keys.add(public)
            minimum = '604800' if hosts else '2592000'
            openssl('x509', '-noout', '-checkend', minimum, raw=cert)
            if hosts:
                san = openssl('x509', '-noout', '-ext', 'subjectAltName', raw=cert).decode('ascii').splitlines()
                require(len(san) == 2 and san[1].strip().split(', ') == ['DNS:' + h for h in hosts])
                for host in hosts:
                    openssl(*trust, '-purpose', 'sslserver', '-verify_hostname', host.replace('*.', 'preview.'),
                            raw=cert, fds=(ca.fileno(),))
            else:
                extensions = openssl('x509', '-noout', '-ext', 'basicConstraints,keyUsage', raw=cert)
                require(b'CA:TRUE' in extensions and b'Certificate Sign' in extensions and
                        (name == CA or b'pathlen:0' in extensions))
                openssl(*trust, raw=cert, fds=(ca.fileno(),))
    return dict(caSha256=fingerprint, verifiedPairs=len(keys), publicCertificateRequested=False,
                privateEdgePrepared=FRONT in expected, minimumValidityDays=7)
