"""Verify an owner mirror against real manifest qualification, with no transport."""
import base64
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R, V = load('owner_registry'), load('registry_manifest')
OCI = 'application/vnd.oci.image.'
TAG = 'owner-test.1'
# Only the transport parses the certificate. No real credentials or signing keys.
CA = b'-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n'
PASSWORD = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=')
AUTH = base64.b64encode(b'platform:' + PASSWORD)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def descriptor(media, raw):
    return dict(mediaType=OCI+media, digest=digest(raw), size=len(raw))


def response(meta, body):
    return body, {'Content-Type':meta['mediaType'], 'Content-Length':str(meta['size']),
                  'Docker-Content-Digest':meta['digest']}


class Fixture:
    """Finite registry replies. A HEAD proves availability, never a successful byte check."""
    def __init__(self, repository='base/node', *, oversized=False):
        self.tag = '/v2/' + repository + '/manifests/' + TAG
        root = '/v2/' + repository + '/blobs/'
        raw = (b'first synthetic layer', b'second synthetic layer with different size')
        if oversized:
            raw += (b'third synthetic layer', b'fourth synthetic layer')
        diff_ids = [digest(body) for body in raw]
        self.layers = [descriptor('layer.v1.tar+gzip', gzip.compress(body, mtime=0)) for body in raw]
        if oversized:
            # Individually bounded descriptors but the total exceeds 6 GiB by one byte.
            for layer, size in zip(self.layers, [2 << 30, 2 << 30, 2 << 30, 1]):
                layer['size'] = size
        config = encode(dict(architecture='amd64', os='linux', rootfs=dict(type='layers', diff_ids=diff_ids),
                             config=dict(Labels=dict(fixture='one'))))
        meta = descriptor('config.v1+json', config)
        manifest = encode(dict(schemaVersion=2, mediaType=OCI+'manifest.v1+json',
                               config=meta, layers=self.layers, annotations=dict(fixture='one')))
        source = descriptor('manifest.v1+json', manifest)
        self.target = 'registry:5000/' + repository + '@' + source['digest']
        self.pinned = '/v2/' + repository + '/manifests/' + source['digest']
        self.config = root + meta['digest']
        self.image = dict(Id=source['digest'], Architecture='amd64', Os='linux', RepoDigests=[self.target],
                          Descriptor=dict(source, platform=dict(os='linux', architecture='amd64'),
                                          annotations={'config.digest':meta['digest']}),
                          RootFS=dict(Type='layers', Layers=diff_ids))
        self.replies = {path:response(source, manifest) for path in (self.tag, self.pinned, 'final')}
        self.replies[self.config] = response(meta, config)
        self.heads = [root + layer['digest'] for layer in self.layers]
        for path, layer in zip(self.heads, self.layers):
            self.replies[path] = response(layer, b'')
        self.calls = []
        self.fail_layer = None

    def request(self, path, method='GET'):
        if method == 'GET' and path in (self.tag, self.pinned, self.config):
            key = 'final' if path == self.tag and ('GET', path) in self.calls else path
        elif method == 'HEAD' and path in self.heads:
            key = path
        else:
            raise AssertionError('Unexpected registry request')
        self.calls.append((method, path))
        if key not in self.replies:
            raise ValueError('Unavailable registry object')
        body, headers = self.replies[key]
        return body, headers.copy()

    def check_layer(self, digest, size):
        self.calls.append(('check', digest, size))
        if self.fail_layer == digest:
            raise ValueError('Private transport detail ' + PASSWORD.decode() + ' ' + AUTH.decode())


class Verification(unittest.TestCase):
    def private(self, value):
        text = repr(value)
        if any(secret.decode() in text for secret in (PASSWORD, AUTH, b'Zml4dHVyZQ==')):
            self.fail('Registry credentials or CA escaped into public evidence or diagnostics')

    def verify(self, client, target=None, tag=TAG):
        output = io.StringIO()
        try:
            with patch.object(R, '_Client', return_value=client), redirect_stdout(output), redirect_stderr(output):
                result = R.verify(client.target if target is None else target, tag, client.image, CA, PASSWORD, V)
        except ValueError as error:
            self.private(error.args)
            raise
        finally:
            self.private(output.getvalue())
        self.private(result)
        return result

    def test_exact_repository_digest_and_every_layer_are_checked_before_final_tag(self):
        for repository in ('base/node', 'base/python', 'connectors/samba', 'connectors/filesystem'):
            with self.subTest(repository=repository):
                c = Fixture(repository)
                result = self.verify(c)
                self.assertEqual(result['reference'], c.target)
                self.assertIs(result['productionAuthorized'], False)
                self.assertEqual(result['verifiedBytes'], sum(layer['size'] for layer in c.layers))
                self.assertEqual(result['layersVerified'], len(c.layers))
                self.assertIn(('GET', c.pinned), c.calls)
                self.assertIn(('GET', c.config), c.calls)
                self.assertGreaterEqual(c.calls.count(('GET', c.tag)), 2)
                self.assertEqual(c.calls[-1], ('GET', c.tag))
                for path in c.heads:
                    self.assertIn(('HEAD', path), c.calls)
                self.assertCountEqual([call for call in c.calls if call[0] == 'check'],
                                      [('check', item['digest'], item['size']) for item in c.layers])

    def test_wrong_authority_repository_or_tag_cannot_trigger_requests(self):
        c = Fixture()
        for name in ('example.invalid/base/node', 'registry:5000/base/other', 'registry:5000/connectors/other',
                     'registry:5000/base/../node', 'registry:5000/base/node:tag', 'registry:5000/base/node/'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify(c, target=name+'@'+c.image['Id'])
        for tag in ('', 'bad/tag', 'name:tag', '.leading', 'x'*129, 'tag\n', 'name@'+c.image['Id']):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                self.verify(c, tag=tag)
        self.assertFalse(c.calls)

    def test_healthy_tag_cannot_replace_the_approved_digest(self):
        c = Fixture()
        wrong = 'registry:5000/base/node@'+digest(b'another image')
        c.image['RepoDigests'] = [wrong]
        with self.assertRaises(ValueError):
            self.verify(c, target=wrong)

    def test_only_the_inspected_platform_manifest_is_authority(self):
        for change in ('legacy', 'index', 'identifier', 'size', 'platform', 'config', 'diffids'):
            c = Fixture()
            local = c.image['Descriptor']
            if change == 'legacy':
                c.image['Id'] = c.image.pop('Descriptor')['annotations']['config.digest']
            elif change == 'index':
                local['mediaType'] = OCI+'index.v1+json'
            elif change == 'identifier':
                local['digest'] = digest(b'other')
            elif change == 'size':
                local['size'] += 1
            elif change == 'platform':
                local['platform']['architecture'] = 'arm64'
            elif change == 'config':
                local['annotations']['config.digest'] = digest(b'wrong config')
            else:
                c.image['RootFS']['Layers'].reverse()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(c)

    def test_manifest_config_and_final_tag_require_matching_bytes_and_digest_headers(self):
        for endpoint in ('tag', 'pinned', 'config', 'final'):
            for change in ('bytes', 'header', 'both'):
                c = Fixture()
                path = getattr(c, endpoint, endpoint)
                body, headers = c.replies[path]
                changed = body.replace(b'"one"', b'"two"')
                self.assertNotEqual(digest(body), digest(changed))
                if change != 'bytes':
                    headers['Docker-Content-Digest'] = digest(changed)
                if change != 'header':
                    c.replies[path] = changed, headers
                with self.subTest(endpoint=endpoint, change=change), self.assertRaises(ValueError):
                    self.verify(c)

    def test_missing_or_changed_second_layer_blocks_even_after_a_good_first_layer(self):
        for change in ('missing', 'size', 'digest', 'content'):
            c = Fixture()
            path = c.heads[-1]
            if change == 'missing':
                del c.replies[path]
            elif change == 'size':
                c.replies[path][1]['Content-Length'] = str(c.layers[-1]['size'] + 1)
            elif change == 'digest':
                c.replies[path][1]['Docker-Content-Digest'] = c.layers[0]['digest']
            else:
                c.fail_layer = c.layers[-1]['digest']
            with self.subTest(change=change), self.assertRaises(ValueError) as caught:
                self.verify(c)
            self.assertIn(('HEAD', path), c.calls)
            if change == 'content':
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)

    def test_aggregate_layer_limit_is_checked_before_reading_any_layer_content(self):
        c = Fixture(oversized=True)
        with self.assertRaises(ValueError):
            self.verify(c)
        self.assertIn(('HEAD', c.heads[-1]), c.calls)
        self.assertFalse(any(call[0] == 'check' for call in c.calls))


class Transport(unittest.TestCase):
    def setUp(self):
        self.body = b'layer contents' * 17000
        self.pin = digest(self.body)
        self.length = str(len(self.body)).encode()
        self.headers = (b'HTTP/1.1 200 OK\r\nDocker-Content-Digest: ' + self.pin.encode()
                        + b'\r\nContent-Length: ' + self.length + b'\r\n')
        self.patches = []
        for obj, name in ((R.ssl, 'SSLContext'), (R.socket, 'socket')):
            patcher = patch.object(obj, name)
            self.patches.append(patcher.start())
            self.addCleanup(patcher.stop)
        self.context, self.factory = (p.return_value for p in self.patches)
        self.raw = self.factory.__enter__.return_value
        self.tls = self.context.wrap_socket.return_value.__enter__.return_value
        self.client = R._Client('base/node', TAG, self.pin, CA, PASSWORD)

    def serve(self, data):
        self.tls.recv_into.side_effect = io.BytesIO(data).readinto

    def test_deadline_holds_with_continuous_slow_headers_and_interim_responses(self):
        for segment in (b'X-Slow: partial', b'X-Chunk: one\r\n', b'HTTP/1.1 100 Continue\r\n\r\n'):
            with self.subTest(segment=segment):
                initial = b'' if segment.startswith(b'HTTP') else b'HTTP/1.1 200 OK\r\n'
                pending = iter([initial + segment] + [segment] * 8)
                now = [0]
                self.client.deadline = 3

                def slow(buffer):
                    now[0] += 1
                    part = next(pending)
                    buffer[:len(part)] = part
                    return len(part)

                self.tls.recv_into.side_effect = slow
                with patch.object(R.time, 'monotonic', side_effect=lambda: now[0]), self.assertRaises(ValueError):
                    self.client.request('/v2/base/node/manifests/' + TAG)
                self.assertEqual(now[0], 3)

    def test_authentication_only_after_verified_loopback_tls(self):
        self.serve(self.headers+b'\r\n'+self.body)
        self.client.check_layer(self.pin, len(self.body))
        self.raw.connect.assert_called_once_with(('127.0.0.1', 5000))
        self.patches[0].assert_called_once_with(R.ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_verify_locations.assert_called_once_with(cadata=CA.decode('ascii'))
        self.context.wrap_socket.assert_called_once_with(self.raw, server_hostname='registry')
        self.raw.sendall.assert_not_called()
        sent, = self.tls.sendall.call_args.args
        self.assertTrue(sent.startswith(b'GET /v2/base/node/blobs/'+self.pin.encode()+b' HTTP/1.1\r\n'))
        self.assertIn(b'\r\nHost: registry:5000\r\n', sent)
        self.assertEqual(sent.count(b'\r\nAuthorization: Basic '+AUTH+b'\r\n'), 1)
        self.assertNotIn(PASSWORD, sent)

    def test_no_follow_redirect_or_authentication_challenge(self):
        for status in (301, 302, 307, 401, 403, 404, 503):
            with self.subTest(status=status):
                self.serve(b'HTTP/1.1 '+str(status).encode()+b' Other\r\nLocation: https://example.invalid\r\n'
                           b'WWW-Authenticate: Bearer realm="https://example.invalid"\r\n\r\n')
                self.tls.sendall.reset_mock()
                with self.assertRaises(ValueError):
                    self.client.check_layer(self.pin, len(self.body))
                self.assertEqual(self.tls.sendall.call_count, 1)

    def test_conflicting_headers_truncated_wrong_and_modified_layers(self):
        for bad in (self.headers+b'Content-Length: '+self.length+b'\r\n\r\n'+self.body,
                    self.headers+b'Transfer-Encoding: chunked\r\n\r\n'+self.body,
                    self.headers+b'Docker-Content-Digest: '+self.pin.encode()+b'\r\n\r\n'+self.body,
                    self.headers+b'Location: https://example.invalid\r\n\r\n'+self.body,
                    self.headers+b'Content-Encoding: gzip\r\n\r\n'+self.body,
                    self.headers+b'\r\n'+self.body[:-1],
                    self.headers+b'\r\n'+self.body[:-1]+b'!',
                    self.headers.replace(self.length, b'2')+b'\r\n'+self.body):
            self.serve(bad)
            with self.assertRaises(ValueError):
                self.client.check_layer(self.pin, len(self.body))

    def test_expired_budget_and_out_of_scope_paths_do_not_connect(self):
        for path, verb in (('/v2/base/node/manifests/other','GET'),('/v2/base/node/manifests/'+TAG,'PUT'),
                           ('/v2/base/python/blobs/'+self.pin,'GET'),('/v2/base/node/blobs/../other','GET'),
                           ('/v2/base/node/blobs/'+self.pin+'\r\nX: 1','GET')):
            with self.assertRaises(ValueError):
                self.client.request(path, verb)
        self.client.deadline = 0
        with self.assertRaises(ValueError):
            self.client.check_layer(self.pin, len(self.body))
        self.raw.connect.assert_not_called()

    def test_head_and_manifest_are_separately_bounded(self):
        self.serve(self.headers+b'\r\n')
        self.assertEqual(self.client.request('/v2/base/node/blobs/'+self.pin,'HEAD')[0], b'')
        self.serve(self.headers+b'\r\n'+self.body)
        self.assertEqual(self.client.request('/v2/base/node/manifests/'+TAG)[0], self.body)
        self.serve(self.headers.replace(self.length,b'2097153')+b'\r\n')
        with self.assertRaises(ValueError):
            self.client.request('/v2/base/node/manifests/'+TAG)


if __name__ == '__main__':
    unittest.main()
