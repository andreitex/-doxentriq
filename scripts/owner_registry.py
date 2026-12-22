"""Read back an approved image from the installation's loopback registry.

Call from the trusted owner runner with already verified installation material.
No registry writes, login command, credential helpers or host trust changes.
"""
import base64
import hashlib
import http.client
import io
import re
import socket
import ssl
import time


_TARGET = re.compile(r'registry:5000/(base/(?:node|python)|connectors/(?:samba|filesystem))@(sha256:[0-9a-f]{64})')
_TAG = re.compile(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}')
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
_METADATA = 2 << 20
_MAX_BYTES = 6 << 30


def _check(ok):
    if not ok:
        raise ValueError('Private registry readback failed. Preserve the staged images and inspect the registry.')


class _TimedInput(io.RawIOBase):
    """Apply the shared deadline even inside HTTP status and header parsing."""

    def __init__(self, tls, timeout):
        self.tls = tls
        self.timeout = timeout

    def makefile(self, mode):
        _check(mode == 'rb')
        return io.BufferedReader(self)

    def readable(self):
        return True

    def readinto(self, buffer):
        self.tls.settimeout(self.timeout())
        count = self.tls.recv_into(buffer)
        self.timeout()
        return count


class _Client:
    """One exact TLS destination. Never follow a redirect or an authentication challenge."""

    def __init__(self, repository, tag, digest, ca, password):
        self.prefix = '/v2/' + repository + '/'
        self.manifests = {self.prefix + 'manifests/' + suffix for suffix in (tag, digest)}
        self.auth = 'Basic ' + base64.b64encode(b'platform:' + password).decode('ascii')
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_verify_locations(cadata=ca.decode('ascii'))
        self.deadline = time.monotonic() + 300

    def _timeout(self):
        left = self.deadline - time.monotonic()
        _check(left > 0)
        return min(12, left)

    def _read(self, path, method, size=None, digest=None):
        # Resolve no hostnames. Verify the approved registry certificate and
        # send the canonical registry authority even on the loopback socket.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(self._timeout())
            raw.connect(('127.0.0.1', 5000))
            with self.context.wrap_socket(raw, server_hostname='registry') as tls:
                tls.settimeout(self._timeout())
                headers = (method + ' ' + path + ' HTTP/1.1\r\nHost: registry:5000\r\n'
                           'Accept: application/vnd.oci.image.manifest.v1+json, '
                           'application/vnd.docker.distribution.manifest.v2+json, application/octet-stream\r\n'
                           'Authorization: ' + self.auth + '\r\nConnection: close\r\n\r\n')
                tls.sendall(headers.encode('ascii'))
                # HTTPResponse.begin() may issue many reads for a single
                # header, including interim HTTP 100 responses.
                with http.client.HTTPResponse(_TimedInput(tls, self._timeout), method=method) as response:
                    response.begin()
                    meta = response.headers
                    _check(response.status == 200 and not meta.defects and 'Transfer-Encoding' not in meta
                           and 'Content-Encoding' not in meta and 'Location' not in meta
                           and all(len(meta.get_all(k, [])) == 1 for k in ('Content-Length', 'Docker-Content-Digest'))
                           and len(meta.get_all('Content-Type', [])) <= 1)
                    text = meta['Content-Length']
                    _check(re.fullmatch(r'[1-9][0-9]{0,9}', text))
                    count = int(text)
                    _check(count <= 2 << 30 and _DIGEST.fullmatch(meta['Docker-Content-Digest']))
                    if method == 'HEAD':
                        return b'', meta
                    if size is None:
                        _check(count <= _METADATA)
                    else:
                        _check(size == count and meta['Docker-Content-Digest'] == digest)
                    remaining = count
                    data = bytearray()
                    actual = hashlib.sha256()
                    while remaining:
                        tls.settimeout(self._timeout())
                        chunk = response.read1(min(remaining, 1 << 17))
                        _check(chunk)
                        remaining -= len(chunk)
                        actual.update(chunk)
                        if size is None:
                            data.extend(chunk)
                    _check('sha256:' + actual.hexdigest() == meta['Docker-Content-Digest'])
                    self._timeout()
                    return bytes(data), meta

    def request(self, path, method='GET'):
        _check((path in self.manifests and method == 'GET') or
               (path.startswith(self.prefix + 'blobs/') and _DIGEST.fullmatch(path[len(self.prefix + 'blobs/'):])
                and method in ('GET', 'HEAD')))
        return self._read(path, method)

    def check_layer(self, digest, size):
        _check(_DIGEST.fullmatch(digest) and type(size) is int and 0 < size <= 2 << 30)
        self._read(self.prefix + 'blobs/' + digest, 'GET', size, digest)


def verify(target, tag, image, ca, password, verifier):
    """Match the target, concrete engine descriptor and contents before and after the read."""
    try:
        match = _TARGET.fullmatch(target)
        _check(match and _TAG.fullmatch(tag) and type(ca) is bytes and 0 < len(ca) <= 65536
               and type(password) is bytes and re.fullmatch(rb'[A-Za-z0-9_-]{43}', password))
        repository, digest = match.groups()
        _check(digest != 'sha256:' + '0'*64 and type(image) is dict and image['Id'] == digest
               and image['Descriptor']['digest'] == digest and image['Descriptor']['mediaType'] in verifier.MEDIA)
        layers = image['RootFS']['Layers']
        _check(type(layers) is list and 1 <= len(layers) <= 128 and all(_DIGEST.fullmatch(i) for i in layers))
        client = _Client(repository, tag, digest, ca, password)
        ref = 'registry:5000/' + repository + ':' + tag
        proof = verifier.qualify(ref, local=image, client=client)
        _check(proof['reference'] == target and proof['sourceManifestDigest'] == digest
               and proof['sourceIdentityMode'] == 'platform-manifest' and proof['verifiedTLS'] is True)
        total = sum(layer['size'] for layer in proof['layerDescriptors'])
        _check(0 < total <= _MAX_BYTES)
        for layer in proof['layerDescriptors']:
            client.check_layer(layer['digest'], layer['size'])
        for suffix in (digest, tag):
            body, headers = client.request('/v2/' + repository + '/manifests/' + suffix)
            _check(headers.get('Docker-Content-Digest') == digest
                   and headers.get('Content-Type', '').split(';')[0] == image['Descriptor']['mediaType']
                   and len(body) == image['Descriptor']['size'] and 'sha256:' + hashlib.sha256(body).hexdigest() == digest)
        return dict(reference=target, verifiedBytes=total, layersVerified=len(layers),
                    sourceConfigId=proof['sourceConfigId'], productionAuthorized=False)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException,
            RecursionError, OverflowError):
        pass
    # Deliberately omit the caught exception and its possibly sensitive context.
    raise ValueError('Could not verify the private registry copy. Keep the current images and check the installation.')
