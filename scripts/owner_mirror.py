"""Copy a reviewed, concrete image into the isolated installation registry.

Internal use only, under the exclusive installation lock. The caller must
verify the complete approved mirror list, local engine identity, scan policy,
encrypted staging area and sole ownership of the receiver before this step.
No Docker login, daemon trust changes, host aliases, source fetches or retries.
"""
import hashlib
import http.client
import io
import re
import socket
import tarfile


_AUTHORITY = 'https://registry:5000'
# The pinned Distribution receiver returns one UUID and one opaque URL-safe
# state parameter. Never use an arbitrary Location as a request target.
_SESSION = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
                      r'\?_state=[A-Za-z0-9_-]{1,4096}(?:%3D|=){0,2}')


def _require(ok):
    if not ok:
        raise ValueError('Unexpected registry or image evidence.')


def _one(headers, key):
    values = headers.get_all(key, [])
    _require(len(values) == 1)
    return values[0]


def _location(headers):
    path = _one(headers, 'Location')
    return path.removeprefix(_AUTHORITY)


class _Writer:
    """Bounded single-request connections using the same CA and deadline as readback."""

    def __init__(self, reader, client, tag, digest, manifest_size):
        self.input = reader._TimedInput
        self.client = client
        self.prefix = client.prefix
        self.tag = self.prefix + 'manifests/' + tag
        self.digest = digest
        self.manifest_size = manifest_size

    def _exchange(self, method, path, *, media='application/octet-stream', size=0, stream=None, digest=None):
        headers = (method + ' ' + path + ' HTTP/1.1\r\nHost: registry:5000\r\n'
                   'Accept: application/vnd.oci.image.manifest.v1+json, '
                   'application/vnd.docker.distribution.manifest.v2+json, application/octet-stream\r\n'
                   'Content-Length: ' + str(size) + '\r\nContent-Type: ' + media + '\r\n'
                   'Authorization: ' + self.client.auth + '\r\nConnection: close\r\n\r\n')
        timeout = self.client._timeout
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout())
            raw.connect(('127.0.0.1', 5000))
            with self.client.context.wrap_socket(raw, server_hostname='registry') as tls:
                tls.settimeout(timeout())
                tls.sendall(headers.encode('ascii'))
                if stream is not None:
                    left = size
                    actual = hashlib.sha256()
                    while left:
                        block = stream.read(min(left, 1 << 17))
                        _require(0 < len(block) <= min(left, 1 << 17))
                        actual.update(block)
                        left -= len(block)
                        if not left:
                            _require(not stream.read(1) and 'sha256:' + actual.hexdigest() == digest)
                        tls.settimeout(timeout())
                        tls.sendall(block)
                with http.client.HTTPResponse(self.input(tls, timeout), method=method) as response:
                    response.begin()
                    timeout()
                    meta = response.headers
                    _require(not meta.defects and 'Transfer-Encoding' not in meta and
                             'Content-Encoding' not in meta and 'WWW-Authenticate' not in meta)
                    if method != 'HEAD':
                        _require(_one(meta, 'Content-Length') == '0')
                    return response.status, meta

    def _present(self):
        status, meta = self._exchange('HEAD', self.tag)
        _require('Location' not in meta and len(meta.get_all('Content-Length', [])) <= 1)
        if status == 404:
            _require('Docker-Content-Digest' not in meta)
            return False
        _require(status == 200 and _one(meta, 'Docker-Content-Digest') == self.digest and
                 _one(meta, 'Content-Length') == str(self.manifest_size))
        return True

    def _blob(self, digest, size, stream):
        # OCI Distribution POST then PUT. Preserve the receiver's query
        # verbatim and append only the previously authenticated blob digest.
        start = self.prefix + 'blobs/uploads/'
        status, meta = self._exchange('POST', start)
        _require(status == 202)
        location = _location(meta)
        _require(location.startswith(start) and _SESSION.fullmatch(location[len(start):]))
        status, meta = self._exchange('PUT', location + '&digest=' + digest,
                                      stream=stream, digest=digest, size=size)
        _require(status == 201 and _one(meta, 'Docker-Content-Digest') == digest
                 and _location(meta) == self.prefix + 'blobs/' + digest)

    def transfer(self, content):
        # Never repair or replace an existing tag. The caller keeps all
        # concurrent writers out until independent readback is complete.
        if self._present():
            return False
        for digest, size in dict.fromkeys(content.blobs):
            with content.open_blob(digest) as stream:
                self._blob(digest, size, stream)
        if self._present():
            return False
        status, meta = self._exchange('PUT', self.tag, media=content.media_type, size=self.manifest_size,
                                      stream=io.BytesIO(content.manifest), digest=self.digest)
        _require(status == 201 and _one(meta, 'Docker-Content-Digest') == self.digest and
                 _location(meta) == self.prefix + 'manifests/' + self.digest)
        return True


def copy(pair, image, archive, ca, password, verifier, reader, source):
    """Use one approved source/target pair. Return success only after full readback."""
    try:
        _require(type(pair) is dict and set(pair) == {'sourceImage', 'targetImage'})
        origin, target = pair['sourceImage'], pair['targetImage']
        match = reader._TARGET.fullmatch(target)
        _require(match and type(ca) is bytes and 0 < len(ca) <= 65536 and
                 type(password) is bytes and re.fullmatch(rb'[A-Za-z0-9_-]{43}', password))
        repository, digest = match.groups()
        _require(digest != 'sha256:' + '0'*64 and type(origin) is str and
                 re.fullmatch(r'[A-Za-z0-9._:/-]{1,255}@' + digest, origin) and
                 not origin.startswith('registry:5000/') and type(image['RepoDigests']) is list and
                 origin in image['RepoDigests'] and image['Id'] == image['Descriptor']['digest'] == digest)
        tag = 'approved-' + digest[7:]
        with source.open_image(archive, image) as content:
            _require(content.media_type in verifier.MEDIA and content.media_type == image['Descriptor']['mediaType']
                     and len(content.manifest) == image['Descriptor']['size']
                     and 'sha256:' + hashlib.sha256(content.manifest).hexdigest() == digest)
            client = reader._Client(repository, tag, digest, ca, password)
            copied = _Writer(reader, client, tag, digest, len(content.manifest)).transfer(content)
        proof = reader.verify(target, tag, image, ca, password, verifier)
        return dict(proof, copied=copied)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException,
            RecursionError, OverflowError, tarfile.TarError, EOFError):
        pass
    # An error after sending a request is an uncertain outcome. Preserve the
    # registry, archive and prior receipts and never print TLS or HTTP details.
    raise ValueError('Mirror not verified. Preserve the registry and archive for inspection before retrying.')
