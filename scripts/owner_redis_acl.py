"""Verify the exact Redis ACL SAVE format of the supported service image.

The caller supplies the pinned initial projection and an independently
authenticated, complete inventory of committed Redis grants. Never infer
grants from the live file, or from provision requests that may have failed.
No policy changes or recovery decisions are made by this module.
"""
import hashlib
import json
import os
import re


_MAX = 2 * 1024**2
_RESOURCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,87}')
_PASSWORD = re.compile(r'[0-9a-f]{64}')
_OPERATIONS = b' +client|setinfo +client|setname +get +set +del +publish +subscribe +unsubscribe'
_COMMON = b' +ping +hello +quit'
_CONTROL = b' +ping +acl|setuser +acl|save'
_PLANE = b' ~platform:* resetchannels &platform:events'
_ON = b' on sanitize-payload #'
_DENY = b' -@all'


def _check(ok):
    if not ok:
        raise ValueError('Redis permissions could not be verified. Preserve the existing grants and storage.')


def _expected(seed, approved):
    # Check all the bytes of the seed, including both service accounts.
    match = re.fullmatch(
        rb'user default reset off\nuser platform reset on #([0-9a-f]{64})'
        + re.escape(_PLANE + _COMMON + b' +info' + _OPERATIONS)
        + rb'\nuser provisioner reset on #([0-9a-f]{64})' + re.escape(_CONTROL) + rb'\n', seed)
    _check(match is not None)
    platform, provisioner = match.groups()
    passwords = {platform, provisioner}
    _check(len(passwords) == 2 and b'0' * 64 not in passwords)
    rows = {
        b'user default off sanitize-payload resetchannels' + _DENY,
        b'user platform' + _ON + platform + _PLANE + _DENY + _COMMON + b' +info' + _OPERATIONS,
        b'user provisioner' + _ON + provisioner + b' resetchannels' + _DENY + _CONTROL,
    }
    names = set()
    for resource, digest in approved.items():
        _check(type(resource) is str and _RESOURCE.fullmatch(resource))
        _check(type(digest) is str and _PASSWORD.fullmatch(digest))
        key, password = resource.encode('ascii'), digest.encode('ascii')
        user = b'app_' + hashlib.sha256(key).hexdigest()[:24].encode('ascii')
        _check(user not in names and password != b'0' * 64 and password not in passwords)
        names.add(user)
        passwords.add(password)
        scope = b'app:' + key + b':*'
        rows.add(b'user ' + user + _ON + password + b' ~' + scope + b' resetchannels &' + scope
                 + _DENY + _COMMON + _OPERATIONS)
    return rows


def validate(seed, saved, approved):
    """Return the digest of these exact bytes only if all expected grants match."""
    _check(type(seed) is bytes and 0 < len(seed) <= 1024)
    _check(type(saved) is bytes and 0 < len(saved) <= _MAX and saved.endswith(b'\n'))
    _check(type(approved) is dict and 0 < len(approved) <= _MAX // 200)
    _check(saved.count(b'\n') == len(approved) + 3)
    # Redis may emit principals in any order. Never sort fields inside a
    # row. Later rules can undo earlier restrictions.
    expected = _expected(seed, approved.copy())
    _check(set(saved[:-1].split(b'\n')) == expected)
    return hashlib.sha256(saved).hexdigest()


# The installer owns these append-only receipts outside the container
# mounts. Each line commits to one account and the exact ACL file at
# that revision. Full account identifiers and password hashes stay private.
PREFIX = 'owner-services.redis-acl-'
MAX_GRANTS = 512
_DIR = os.O_DIRECTORY | os.O_RDONLY


def _digest(raw):
    return hashlib.sha256(raw).hexdigest().encode('ascii')


class Ledger:
    """Trusted installer adapter. Hold the installation lock throughout.

    read_committed must obtain the complete, authenticated broker inventory
    independently of Redis and fail if any operation is unconfirmed. Never
    substitute file contents, chat input or caller-supplied JSON for it.
    """
    def __init__(self, read_committed):
        _check(callable(read_committed))
        self._read = read_committed

    def _prepare(self, fd, vault, projection, seed_hash, ready, append):
        intent = projection._read(fd, 'owner-services.intent.json', 0, 0o600, vault._mount)
        _check(ready == projection._read(fd, 'owner-services.ready', 0, 0o600, vault._mount))
        document = json.loads(ready)
        _check(type(document) is dict and type(document.get('anchors')) is dict
               and document.get('approval') == _digest(intent).decode('ascii')
               and document['anchors'].get('acl') == seed_hash)
        grants = self._read()
        _check(type(grants) is dict and 0 < len(grants) <= MAX_GRANTS)
        grants = grants.copy()
        with projection._open(fd, 'config', _DIR, vault._mount) as config:
            projection._identity(os.fstat(config), True, 0, 0o700)
            with projection._open(config, 'redis', _DIR, vault._mount) as directory:
                projection._identity(os.fstat(directory), True, 999, 0o700)
                seed = projection._read(directory, 'users.acl', 999, 0o600, vault._mount)
        _check(_digest(seed).decode('ascii') == seed_hash)
        with projection._open(fd, 'redis', _DIR, vault._mount) as directory:
            projection._identity(os.fstat(directory), True, 999, 0o700)
            saved = projection._read(directory, 'users.acl', 999, 0o600, vault._mount)
        live = validate(seed, saved, grants)
        binding = _digest(b'redis-acl-v1\n' + ready)
        pending = {_digest(binding + b':' + name.encode('ascii') + b':' + value.encode('ascii'))
                   for name, value in grants.items()}
        _check(len(pending) == len(grants))
        count = len(grants) - int(append)
        names = {PREFIX + str(i) for i in range(1, count + 1)}
        found = set()
        with os.scandir(fd) as entries:
            for entry in entries:
                if entry.name.startswith(PREFIX):
                    _check(entry.name in names)
                    found.add(entry.name)
        _check(found == names)
        receipts = []
        previous = binding
        for index in range(1, count + 1):
            raw = projection._read(fd, PREFIX + str(index), 0, 0o600, vault._mount)
            _check(len(raw) == 195 and raw.endswith(b'\n'))
            prior, grant, observed = raw[:64], raw[65:129], raw[130:194]
            _check(raw[64:65] == raw[129:130] == b' ' and previous == prior
                   and grant in pending and re.fullmatch(b'[0-9a-f]{64}', observed))
            pending.remove(grant)
            previous = _digest(raw)
            receipts.append(previous)
        if append:
            _check(len(pending) == 1)
            raw = b' '.join([previous, pending.pop(), live.encode('ascii')]) + b'\n'
            return PREFIX + str(count + 1), raw
        _check(not pending and observed == live.encode('ascii'))
        return live, tuple(receipts)

    def verify(self, fd, vault, projection, seed_hash, ready):
        return self._prepare(fd, vault, projection, seed_hash, ready, False)

    def record(self, fd, vault, projection, seed_hash, ready):
        """One confirmed addition. Refuse retries, changes or removals."""
        args = (fd, vault, projection, seed_hash, ready)
        name, raw = self._prepare(*args, True)
        _check((name, raw) == self._prepare(*args, True))
        projection._write(fd, name, raw, 0, 0o600, vault._mount)
        live, receipts = self.verify(*args)
        _check(receipts[-1] == _digest(raw))
        return live
