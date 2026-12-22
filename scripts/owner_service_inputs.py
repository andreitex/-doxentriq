"""Generate the private inputs used by bootstrap.render, entirely in memory.

Seal the result once with the approved installation, owner subject and TLS
bundle. Revalidate it on reuse. Provider credentials remain in their original
sealed fields. Only the trusted renderer may derive consumer files such as
URLs, ACLs, the Keycloak realm and registry password hashes. Never log this map.
"""
import base64
import binascii
import secrets
import os
import re
import subprocess
from types import MappingProxyType


_OWNER = 'secrets/owner-password'
_GRAFANA = 'secrets/grafana/grafana-password'
_KEYS = frozenset(('secrets/platform/secret-key', 'secrets/platform/publication-proof-key',
                   'secrets/runtime/vault-key'))
_CORE = _KEYS | frozenset((
    _OWNER, 'secrets/backup-key',
    'secrets/mysql/mysql-root', 'secrets/mysql/mysql-backup',
    'secrets/keycloak/mysql-password', 'secrets/keycloak/bootstrap-password',
    'secrets/platform/mysql-platform', 'secrets/platform/oidc-client',
    'secrets/platform/broker-token', 'secrets/platform/redis-password',
    'secrets/platform/rabbitmq-password',
    'secrets/runtime/mysql-provisioner', 'secrets/runtime/redis-admin',
    'secrets/runtime/rabbitmq-admin', 'secrets/runtime/registry-password',
    'secrets/runtime/quota-token', 'secrets/runtime/keycloak-client',
    'secrets/runtime/keycloak-platform-client', 'secrets/runtime/keycloak-directory-reader',
    'secrets/control/report-token', 'secrets/control/metrics-token',
))
# These consumers need the same bytes. An input may never override a copy.
COPIES = MappingProxyType({
    'secrets/runtime/broker-token': 'secrets/platform/broker-token',
    'secrets/packager/broker-token': 'secrets/platform/broker-token',
    'secrets/runtime/publication-proof-key': 'secrets/platform/publication-proof-key',
    'secrets/metrics/metrics-token': 'secrets/control/metrics-token',
})


def _require(ok):
    if not ok:
        raise ValueError('Service credentials do not match the reviewed installation profile.')


def _names(profile):
    _require(type(profile) is str and profile in ('core', 'full'))
    return _CORE if profile == 'core' else _CORE | {_GRAFANA}


def _encode(name, raw):
    if name in _KEYS:
        return base64.b64encode(raw).decode('ascii')
    # The permanent owner account requires a one-time password change.
    prefix = 'Aa1!' if name == _OWNER else ''
    return prefix + base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')


def plan(profile):
    """Describe the approved action without generating or disclosing values."""
    return dict(primarySecrets=len(_names(profile)), includesInitialOwnerPassword=True,
                includesGrafanaPassword=profile == 'full', createsAccounts=False,
                writesPlaintextFiles=False)


def make(profile):
    """Return one JSON-compatible map of primary secret paths to fresh strings."""
    data = {name: _encode(name, secrets.token_bytes(32)) for name in sorted(_names(profile))}
    validate(data, profile)
    return data


def validate(data, profile):
    """Return None or raise a redacted ValueError. The caller verifies the sealed binding."""
    names = _names(profile)
    _require(type(data) is dict and len(data) == len(names)
             and all(type(k) is str for k in data) and data.keys() == names)
    seen = set()
    for name in names:
        text = data[name]
        _require(type(text) is str and len(text) <= 47 and text.isascii())
        payload = text[4:] if name == _OWNER else text
        try:
            raw = base64.b64decode(payload if name in _KEYS else payload + '=', altchars=b'-_', validate=True)
        except binascii.Error:
            raw = b''
        _require(len(raw) == 32 and _encode(name, raw) == text
                 and raw != raw[:1] * 32 and raw not in seen)
        seen.add(raw)


def registry_line(line):
    """The verifier is secret and must have exactly one platform entry."""
    _require(type(line) is str and
             re.fullmatch(r'platform:\$2[aby]\$12\$[./A-Za-z0-9]{53}\n', line))
    return line.encode('ascii')


def _registry_tool(primary, args, fds=()):
    password = primary['secrets/runtime/registry-password']
    _require(type(password) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}', password))
    result = subprocess.run(['/usr/bin/htpasswd', *args], input=password.encode('ascii') + b'\n',
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=15, cwd='/', env={'LANG': 'C', 'LC_ALL': 'C', 'PATH': '/usr/bin'},
                            pass_fds=fds, close_fds=True, check=False)
    _require(result.returncode == 0)
    return result.stdout


def registry_check(primary, line):
    """Verify the exact entry without a temporary password file or regeneration."""
    try:
        entry = registry_line(line)
        fd = os.memfd_create('registry-check', os.MFD_CLOEXEC)
        try:
            _require(os.write(fd, entry) == len(entry))
            os.lseek(fd, 0, os.SEEK_SET)
            _registry_tool(primary, ['-vi', '/proc/self/fd/' + str(fd), 'platform'], (fd,))
        finally:
            os.close(fd)
        return
    except (ValueError, OSError, subprocess.SubprocessError):
        pass
    raise ValueError('Registry password verification failed.')


def registry_verifier(primary):
    """Generate once after approval. Keep the salted record with the sealed settings."""
    try:
        # Some builds print an extra blank line with -n. Store one newline.
        raw = _registry_tool(primary, ['-iBn', '-C', '12', 'platform'])
        line = (raw[:-1] if raw.endswith(b'\n\n') else raw).decode('ascii')
        registry_check(primary, line)
        return line
    except (ValueError, OSError, subprocess.SubprocessError):
        pass
    raise ValueError('Registry password verification failed.')
