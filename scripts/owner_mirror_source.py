"""Verify a private, uncompressed Docker OCI export before any mirror upload.

The caller holds the installation lock and verifies the encrypted parent
volume and approved source digest. No archive member becomes a host path.
Compressed layers stay opaque. Their stored hashes are verified here and the
config's uncompressed DiffIDs must match the independent engine inspection.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile


_ARCHIVE = 7 << 30
_TOTAL = 6 << 30
_LAYER = 2 << 30
_META = 2 << 20
_CHUNK = 1 << 20
_DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
_OCI = 'application/vnd.oci.image.'
_DOCKER = 'application/vnd.docker.'
_INDEXES = {_OCI+'index.v1+json', _DOCKER+'distribution.manifest.list.v2+json'}
_MANIFESTS = {_OCI+'manifest.v1+json', _DOCKER+'distribution.manifest.v2+json'}
_CONFIGS = {_OCI+'config.v1+json', _DOCKER+'container.image.v1+json'}
_RAW = {_OCI+'layer.v1.tar', _DOCKER+'image.rootfs.diff.tar'}
_LAYERS = _RAW | {_OCI+'layer.v1.tar+gzip', _OCI+'layer.v1.tar+zstd', _DOCKER+'image.rootfs.diff.tar.gzip'}


def _require(ok):
    if not ok:
        raise ValueError('The private image export is invalid or changed. Preserve it for IT review.')


def _ordinary(value):
    _require(type(value) is dict and not {'urls', 'data', 'artifactType', 'subject'} & value.keys())
    return value


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result)
            result[key] = value
        return result
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=lambda _: _require(False))


def _members(read, length):
    """Scan ordinary USTAR headers only. Never let a tar extension allocate or rewrite a name."""
    _require(0 < length <= _ARCHIVE and length % 512 == 0)
    entries, seen, offset = {}, set(), 0
    while True:
        _require(offset <= length-1024)
        header = read(offset, 512)
        if not any(header):
            _require(1024 <= length-offset <= 11264 and not any(read(offset, length-offset)))
            return entries
        _require(len(seen) < 160 and header[257:265] == b'ustar\x0000'
                 and header[156:157] in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE)
                 and not any(header[157:257]) and not any(header[345:])
                 and re.fullmatch(rb' *[0-7]+[\0 ]*', header[124:136]))
        member = tarfile.TarInfo.frombuf(header, 'ascii', 'strict')
        name, size = member.name, member.size
        encoded = name.encode('ascii')
        if member.isdir() and header[:100].rstrip(b'\0').endswith(b'/'):
            encoded += b'/'
        _require(name not in seen and header[:100] == encoded.ljust(100, b'\0'))
        seen.add(name)
        offset += 512
        if member.isdir():
            _require(header[156:157] == tarfile.DIRTYPE and name in ('blobs', 'blobs/sha256') and size == 0)
            continue
        _require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and 0 < size <= _LAYER)
        if name in ('oci-layout', 'index.json', 'manifest.json'):
            _require(size <= _META)
        else:
            _require(re.fullmatch(r'blobs/sha256/[0-9a-f]{64}', name))
        entries[name] = offset, size
        offset += size
        padding = -size % 512
        _require(offset + padding <= length-1024 and (not padding or not any(read(offset, padding))))
        offset += padding


def _descriptor(item, types, maximum):
    _ordinary(item)
    _require(item['mediaType'] in types and _DIGEST.fullmatch(item['digest'])
             and type(item['size']) is int and 0 < item['size'] <= maximum)
    if 'platform' in item:
        platform = item['platform']
        _require(platform['os'] == 'linux' and platform['architecture'] == 'amd64')
    return 'blobs/sha256/' + item['digest'][7:]


class _Blob:
    def __init__(self, read, offset, size):
        self._read, self._offset, self._left = read, offset, size

    def read(self, n):
        _require(self._read is not None and type(n) is int and n >= 0)
        count = min(n, _CHUNK, self._left)
        if not count:
            return b''
        data = self._read(self._offset, count)
        _require(len(data) == count)
        self._left -= count
        self._offset += count
        return data


class _Content:
    def __init__(self, read, manifest, media_type, items, entries):
        self.manifest, self.media_type = manifest, media_type
        self.blobs = tuple((item['digest'], item['size']) for item in items)
        self._read = read
        self._regions = {digest:entries['blobs/sha256/' + digest[7:]] for digest, _ in self.blobs}

    @contextmanager
    def open_blob(self, digest):
        _require(self._read is not None and type(digest) is str and digest in self._regions)
        stream = _Blob(self._read, *self._regions[digest])
        try:
            yield stream
        finally:
            stream._read = None


def _validate(read, length, image):
    source = image['Descriptor']
    _descriptor(source, _MANIFESTS, _META)
    _require(image['Os'] == 'linux' and image['Architecture'] == 'amd64' and source['digest'] == image['Id'])
    rootfs = image['RootFS']
    ids = rootfs['Layers']
    _require(rootfs['Type'] == 'layers' and type(ids) is list and 1 <= len(ids) <= 128
             and all(_DIGEST.fullmatch(value) for value in ids))
    entries = _members(read, length)
    expected = {'index.json', 'oci-layout'}

    def metadata(desc):
        name = 'blobs/sha256/' + desc['digest'][7:]
        _require(name not in expected and entries[name][1] == desc['size'] <= _META)
        expected.add(name)
        raw = read(*entries[name])
        _require('sha256:' + hashlib.sha256(raw).hexdigest() == desc['digest'])
        return raw, _ordinary(_json(raw))

    _require(_json(read(*entries['oci-layout'])) == {'imageLayoutVersion':'1.0.0'})
    index = _ordinary(_json(read(*entries['index.json'])))
    for _ in range(8):
        _require(type(index['schemaVersion']) is int and index['schemaVersion'] == 2
                 and ('mediaType' not in index or index['mediaType'] in _INDEXES)
                 and type(index['manifests']) is list and len(index['manifests']) == 1)
        selected = index['manifests'][0]
        _descriptor(selected, _INDEXES | _MANIFESTS, _META)
        raw, value = metadata(selected)
        if selected['mediaType'] in _MANIFESTS:
            break
        _require(value.get('mediaType', selected['mediaType']) == selected['mediaType'])
        index = value
    else:
        _require(False)
    _require(all(source[key] == selected[key] for key in ('digest', 'size', 'mediaType'))
             and type(value['schemaVersion']) is int and value['schemaVersion'] == 2
             and value['mediaType'] == source['mediaType'])
    config, layers = value['config'], value['layers']
    config_path = _descriptor(config, _CONFIGS, _META)
    for desc in (source, selected):
        annotations = desc.get('annotations', {})
        _require(type(annotations) is dict and annotations.get('config.digest', config['digest']) == config['digest'])
    _, settings = metadata(config)
    _require(settings['os'] == 'linux' and settings['architecture'] == 'amd64'
             and settings['rootfs']['type'] == 'layers' and settings['rootfs']['diff_ids'] == ids
             and type(layers) is list and len(layers) == len(ids))
    if 'Config' in image:
        _require(type(image['Config']) is dict and type(settings.get('config', {})) is dict
                 and all(image['Config'].get(k) == v for k,v in settings.get('config', {}).items()))
    unique, paths, total = {}, [], 0
    for desc, diff_id in zip(layers, ids):
        name = _descriptor(desc, _LAYERS, _LAYER)
        total += desc['size']
        _require(total <= _TOTAL and entries[name][1] == desc['size']
                 and (desc['mediaType'] not in _RAW or desc['digest'] == diff_id))
        if name in unique:
            _require(unique[name] == (desc, diff_id))
        else:
            _require(name not in expected)
            expected.add(name)
            unique[name] = desc, diff_id
        paths.append(name)
    if 'manifest.json' in entries:
        # Docker's compatibility listing is not an alternate source of blobs.
        legacy = _json(read(*entries['manifest.json']))
        _require(type(legacy) is list and len(legacy) == 1)
        row = _ordinary(legacy[0])
        _require(row['Config'] == config_path and row['Layers'] == paths)
        sources = row.get('LayerSources')
        if sources is not None:
            _require(type(sources) is dict)
            for item in sources.values():
                name = _descriptor(item, _LAYERS, _LAYER)
                _require(name in unique and entries[name][1] == item['size'])
        expected.add('manifest.json')
    _require(expected == entries.keys())
    for name, (desc, _) in unique.items():
        stream = _Blob(read, *entries[name])
        check = hashlib.sha256()
        while chunk := stream.read(_CHUNK):
            check.update(chunk)
        _require('sha256:' + check.hexdigest() == desc['digest'])
    return _Content(read, raw, value['mediaType'], [config, *layers], entries)


def _identity(info):
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= _ARCHIVE)
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def open_image(path, image):
    """Hold the original private inode. Each open_blob() has an independent bounded cursor."""
    fd = content = None
    try:
        try:
            _require(isinstance(path, Path) and path.is_absolute() and path.resolve(strict=True) == path)
            parent = path.parent.lstat()
            _require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == parent.st_gid == 0
                     and stat.S_IMODE(parent.st_mode) == 0o700)
            before = _identity(path.lstat())
            _require(parent.st_dev == before[0])
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
            _require(_identity(os.fstat(fd)) == before)

            def stable():
                try:
                    current = path.parent.lstat()
                    _require(path.resolve(strict=True) == path and os.path.samestat(parent, current)
                             and current.st_mode == parent.st_mode and current.st_uid == current.st_gid == 0
                             and _identity(path.lstat()) == before == _identity(os.fstat(fd)))
                except (OSError, RuntimeError):
                    raise ValueError('The private image export is no longer available.') from None

            def read(offset, size):
                _require(fd is not None and 0 < size <= _META and 0 <= offset <= before[2]-size)
                data = os.pread(fd, size, offset)
                _require(len(data) == size and _identity(os.fstat(fd)) == before)
                return data

            content = _validate(read, before[2], image)
            stable()
        except (ValueError, KeyError, AttributeError, IndexError, TypeError, RecursionError,
                OverflowError, RuntimeError, OSError, tarfile.TarError):
            raise ValueError('Could not verify the private OCI image export.') from None
        yield content
        stable()
    finally:
        if content is not None:
            content._read = None
        if fd is not None:
            closing, fd = fd, None
            os.close(closing)
