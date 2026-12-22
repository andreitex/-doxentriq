#!/usr/bin/env python3
"""Build a local, deterministic OCI candidate for a reviewed static Lego or Trivy executable."""
import argparse
import base64
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import struct
import sys
import tarfile

MIB = 1024**2
OCI = 'application/vnd.oci.image.'
LAYER = OCI + 'layer.v1.tar'
CONFIG = OCI + 'config.v1+json'
MANIFEST = OCI + 'manifest.v1+json'
PLATFORM = dict(os='linux', architecture='amd64')
CA = '/etc/ssl/certs/ca-certificates.crt'
USER = '65534:65534'


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def check_elf(raw):
    require(len(raw) >= 64 and raw[:7] == b'\x7fELF\x02\x01\x01' and raw[7] in (0, 3) and not any(raw[8:16]),
            'Expected a little-endian 64-bit Linux ELF.')
    kind, machine, version, entry, offset, _, flags, header, width, count = struct.unpack_from('<HHIQQQIHHH', raw, 16)
    require(kind in (2, 3) and machine == 62 and version == 1 and flags == 0 and header == 64
            and width == 56 and 1 <= count <= 128 and 64 <= offset <= len(raw)-count*width
            and offset % 8 == 0 and entry > 0, 'Invalid amd64 executable header.')
    executable = False
    for i in range(count):
        tag, perms, start, address, _, length, memory, align = struct.unpack_from('<IIQQQQQQ', raw, offset+i*width)
        require(tag not in (2, 3, 5), 'A static executable without a dynamic loader or interpreter is required.')
        require(start + length <= len(raw) and perms & ~7 == 0, 'Invalid ELF segment.')
        require(not (tag == 0x6474e551 and perms & 1), 'An executable stack is not allowed.')
        if tag == 1:
            require(memory >= length and address + memory <= 2**64 and perms & 3 != 3 and
                    (align in (0, 1) or (align & (align-1) == 0 and start % align == address % align)),
                    'Invalid or writable executable load segment.')
            executable |= bool(perms & 1 and address <= entry < address + length)
    require(executable, 'The entry point must be backed by an executable file segment.')


def check_ca(raw):
    # Keep only plain certificate blocks. The SSL parser must recognize every
    # exact decoded input as a CA. It never uses the host trust store here.
    block = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END CERTIFICATE-----')
    offset, certs = 0, set()
    for match in block.finditer(raw):
        require(not raw[offset:match.start()].strip(b' \t\n\r') and len(certs) < 2048,
                'Only public PEM certificates and whitespace are allowed.')
        body = match[1].replace(b'\r', b'').replace(b'\n', b'')
        der = base64.b64decode(body, validate=True)
        require(0 < len(der) <= 65536 and base64.b64encode(der) == body and der not in certs,
                'Invalid or duplicate CA certificate.')
        certs.add(der)
        offset = match.end()
    require(certs and not raw[offset:].strip(b' \t\n\r'), 'Supply a plain PEM CA bundle without keys or comments.')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=raw.decode('ascii'))
    require(set(context.get_ca_certs(binary_form=True)) == certs, 'Every PEM block must be a complete CA certificate.')
    return len(certs)


def path(value):
    p = Path(value)
    require(p.is_absolute() and p.anchor == '/' and str(p) == value and '..' not in p.parts
            and 1 < len(p.parts) <= 64 and len(value) <= 4096, 'Provide canonical absolute paths.')
    return p


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def directory(p, *, private=False):
    with ExitStack() as stack:
        parent = None
        edges = []
        for component in p.parts:
            fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            stack.callback(os.close, fd)
            edges.append((parent, component, os.fstat(fd)))
            parent = fd
        if private:
            info = os.fstat(parent)
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                    'Use an output parent you own without group or public write access.')
        yield parent
        for parent, component, original in edges:
            current = os.stat(component, dir_fd=parent, follow_symlinks=False)
            require(identity(original)[:5] == identity(current)[:5], 'Directory changed during assembly.')


def capture(p, pin, maximum):
    require(re.fullmatch('[a-f0-9]{64}', pin) and pin != '0'*64, 'Expected a reviewed lowercase SHA-256 digest.')
    with directory(p.parent) as folder:
        before = os.stat(p.name, dir_fd=folder, follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
                'Expected a bounded, single-link regular file.')
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
        with os.fdopen(fd, 'rb', buffering=0) as stream:
            require(identity(os.fstat(fd)) == identity(before), 'Input changed during open.')
            data = stream.read(before.st_size)
            require(len(data) == before.st_size and not stream.read(1) and hashlib.sha256(data).hexdigest() == pin,
                    'Input does not match the reviewed SHA-256.')
            require(identity(os.fstat(fd)) == identity(before) ==
                    identity(os.stat(p.name, dir_fd=folder, follow_symlinks=False)), 'Input changed during capture.')
            return data


def layer(entrypoint, binary, certificates):
    # USTAR without metadata extensions. All names, owners and modes are fixed.
    pieces = []
    for name in ('etc', 'etc/ssl', 'etc/ssl/certs', 'tmp', 'usr', 'usr/local', 'usr/local/bin'):
        info = tarfile.TarInfo(name)
        info.type = tarfile.DIRTYPE
        info.mode = 0o555
        if name == 'tmp':
            info.uid = info.gid = 65534
            info.mode = 0o700
        pieces.append(info.tobuf(format=tarfile.USTAR_FORMAT))
    for name, mode, raw in [(CA, 0o444, certificates), (entrypoint, 0o555, binary)]:
        info = tarfile.TarInfo(name[1:])
        info.mode, info.size = mode, len(raw)
        pieces.extend([info.tobuf(format=tarfile.USTAR_FORMAT), raw, bytes((-len(raw)) % 512)])
    pieces.append(bytes(1024))
    pieces.append(bytes((-sum(map(len, pieces))) % tarfile.RECORDSIZE))
    return pieces

def new_directory(stack, parent, name):
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    stack.callback(os.close, fd)
    original = os.fstat(fd)
    require(original.st_uid == os.geteuid() and stat.S_IMODE(original.st_mode) == 0o700, 'Unexpected output directory.')

    def confirm():
        require(identity(original)[:5] == identity(os.stat(name, dir_fd=parent, follow_symlinks=False))[:5],
                'An output directory was replaced.')

    stack.callback(confirm)
    os.fsync(parent)
    return fd


def write(folder, name, pieces):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    with os.fdopen(fd, 'w+b') as stream:
        for piece in pieces:
            require(stream.write(piece) == len(piece), 'Incomplete OCI write.')
        stream.flush()
        os.fsync(fd)
        stream.seek(0)
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == sum(map(len, pieces))
                and identity(info) == identity(os.stat(name, dir_fd=folder, follow_symlinks=False)),
                'OCI output identity differs.')
    os.fsync(folder)
    return digest


def blob(folder, media, pieces):
    expected = hashlib.sha256()
    for part in pieces:
        expected.update(part)
    name = expected.hexdigest()
    require(write(folder, name, pieces) == name, 'Blob readback failed.')
    return dict(mediaType=media, size=sum(map(len, pieces)), digest='sha256:' + name)


def assemble(*, tool, binary, binary_sha256, ca_bundle, ca_sha256, output):
    require(tool in ('trivy', 'lego'), 'Unsupported maintenance tool.')
    executable, ca_path, destination = map(path, (binary, ca_bundle, output))
    raw = capture(executable, binary_sha256, 1024*MIB)
    check_elf(raw)
    certificates = capture(ca_path, ca_sha256, 8*MIB)
    count = check_ca(certificates)
    entry = '/usr/local/bin/' + tool
    with directory(destination.parent, private=True) as parent, ExitStack() as stack:
        root = new_directory(stack, parent, destination.name)
        blobs = new_directory(stack, new_directory(stack, root, 'blobs'), 'sha256')
        data = blob(blobs, LAYER, layer(entry, raw, certificates))
        settings = dict(User=USER, Entrypoint=[entry], WorkingDir='/',
                        Env=['PATH=/usr/local/bin', 'HOME=/tmp', 'TMPDIR=/tmp', 'SSL_CERT_FILE=' + CA])
        config = blob(blobs, CONFIG, [encode(dict(**PLATFORM, config=settings,
                      rootfs=dict(type='layers', diff_ids=[data['digest']])))])
        manifest = blob(blobs, MANIFEST, [encode(dict(schemaVersion=2, mediaType=MANIFEST, config=config, layers=[data]))])
        index = dict(schemaVersion=2, mediaType=OCI+'index.v1+json', manifests=[dict(manifest, platform=PLATFORM)])
        for name, value in [('oci-layout', {'imageLayoutVersion': '1.0.0'}), ('index.json', index)]:
            payload = encode(value)
            require(write(root, name, [payload]) == hashlib.sha256(payload).hexdigest(), 'OCI metadata readback failed.')
        require(set(os.listdir(blobs)) == {d['digest'][7:] for d in (data, config, manifest)},
                'Unexpected OCI blob set.')
    return dict(scope='OWNER_TOOL_IMAGE_CANDIDATE', platform='linux/amd64', tool=tool,
                binarySha256=binary_sha256, caSha256=ca_sha256, caCertificates=count, user=USER,
                manifestDigest=manifest['digest'], configDigest=config['digest'], layerDigest=data['digest'],
                productionAuthorized=False, securityQualified=False, payloadExecuted=False, pushed=False)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error('Supply each option only once.')
        setattr(namespace, self.dest, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--tool', required=True, action=Once, choices=('trivy', 'lego'))
    for flag in ('binary', 'binary-sha256', 'ca-bundle', 'ca-sha256', 'output'):
        parser.add_argument('--' + flag, required=True, action=Once)
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3, 11) and sys.flags.isolated and sys.dont_write_bytecode,
                'Use trusted Linux Python 3.11 or newer with -I -B.')
        os.umask(0o077)
        result = assemble(**vars(args))
        sys.stdout.buffer.write(encode(result))
        return 0
    except (OSError, ValueError, tarfile.TarError, OverflowError, MemoryError) as error:
        reason = str(error) if isinstance(error, Refused) else 'Check protected inputs, certificate format and fresh output.'
        print('Assembly stopped. ' + reason + ' Preserve any partial output.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
