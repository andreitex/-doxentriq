"""The isolated owner upload is deterministic, private and never replays a broken write."""
import base64
import hashlib
import importlib.util
import io
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1]/'scripts'/(name+'.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M, R, V = [load(n) for n in ('owner_mirror', 'owner_registry', 'registry_manifest')]
CA = b'synthetic installation CA'
PASSWORD = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=')
MEDIA = 'application/vnd.oci.image.manifest.v1+json'
PREFIX = '/v2/base/node/'
SESSION = PREFIX + 'blobs/uploads/88888888-0000-1111-2222-aaaaaaaaaaaa?_state=example_-2%3D'


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def reply(status, headers=()):
    return ('HTTP/1.1 ' + status + '\r\n' + ''.join(k + ': ' + v + '\r\n' for k, v in headers)
            + '\r\n').encode()


def created(pin, path):
    return reply('201 Created', [('Content-Length', '0'), ('Docker-Content-Digest', pin),
                                 ('Location', path + pin)])


MISSING = reply('404 Not Found')
OPEN = reply('202 Accepted', [('Content-Length', '0'), ('Location', 'https://registry:5000' + SESSION)])


class Transfer(unittest.TestCase):
    def setUp(self):
        self.manifest = b'fixture manifest'
        self.digest = digest(self.manifest)
        self.tag = 'approved-' + self.digest[7:]
        self.origin = 'sources.invalid/images/node@' + self.digest
        self.target = 'registry:5000/base/node@' + self.digest
        self.pair = dict(sourceImage=self.origin, targetImage=self.target)
        self.descriptor = dict(digest=self.digest, mediaType=MEDIA, size=len(self.manifest))
        self.image = dict(Id=self.digest, Descriptor=self.descriptor, RepoDigests=[self.origin])
        self.config, self.layer = b'config', b'layer' * 100000
        self.parts = {digest(b):b for b in (self.config, self.layer)}
        self.content = SimpleNamespace(manifest=self.manifest, media_type=MEDIA,
                                      blobs=tuple((d, len(b)) for d, b in self.parts.items()),
                                      open_blob=lambda d: io.BytesIO(self.parts[d]))
        self.source = SimpleNamespace(open_image=lambda path, image: nullcontext(self.content))
        self.replies = []
        self.requests = []
        self.blocks = []
        self.present = reply('200 OK', [('Content-Length', str(len(self.manifest))),
                                        ('Docker-Content-Digest', self.digest)])
        for obj, name in ((R.ssl, 'SSLContext'), (R.socket, 'socket'), (R, 'verify')):
            control = patch.object(obj, name)
            setattr(self, name, control.start())
            self.addCleanup(control.stop)
        self.verify.return_value = dict(reference=self.target, productionAuthorized=False)
        self.context = self.SSLContext.return_value
        self.raw = self.socket.return_value.__enter__.return_value
        self.tls = self.context.wrap_socket.return_value.__enter__.return_value
        self.tls.sendall.side_effect = self.send

    def send(self, raw):
        if raw.startswith((b'HEAD ', b'POST ', b'PUT ')):
            self.requests.append(raw)
            self.blocks.append([])
            self.tls.recv_into.side_effect = io.BytesIO(self.replies.pop(0)).readinto
        else:
            self.blocks[-1].append(raw)

    def transfer(self, **kw):
        return M.copy(self.pair, self.image, Path('fixture.tar'), kw.get('ca', CA), kw.get('password', PASSWORD),
                      V, R, self.source)

    def rejected(self):
        with self.assertRaises(ValueError) as caught:
            self.transfer()
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(PASSWORD.decode(), str(caught.exception))

    def ready(self):
        self.replies = [MISSING]
        for pin in self.parts:
            self.replies.extend([OPEN, created(pin, PREFIX + 'blobs/')])
        self.replies += [MISSING, created(self.digest, 'https://registry:5000' + PREFIX + 'manifests/')]

    def test_exact_endpoint_tls_session_bytes_and_readback(self):
        self.ready()
        self.content.blobs += self.content.blobs[-1:]
        self.assertEqual(self.transfer(), dict(reference=self.target, copied=True, productionAuthorized=False))
        self.verify.assert_called_once_with(self.target, self.tag, self.image, CA, PASSWORD, V)
        self.assertFalse(self.replies)
        self.assertEqual(len(self.requests), 7)
        self.assertEqual(self.raw.connect.call_count, 7)
        for args, kw in self.raw.connect.call_args_list:
            self.assertEqual(args, (('127.0.0.1', 5000),))
        for args, kw in self.context.wrap_socket.call_args_list:
            self.assertEqual(kw['server_hostname'], 'registry')
        for raw in self.requests:
            self.assertIn(b'\r\nHost: registry:5000\r\n', raw)
            self.assertIn(b'Authorization: Basic ' + base64.b64encode(b'platform:' + PASSWORD) + b'\r\n', raw)
        for i, (pin, data) in zip((2, 4), self.parts.items()):
            self.assertTrue(self.requests[i].startswith(('PUT ' + SESSION + '&digest=' + pin + ' HTTP/1.1\r\n').encode()))
            self.assertEqual(b''.join(self.blocks[i]), data)
            self.assertLessEqual(max(map(len, self.blocks[i])), 1 << 17)
        self.assertEqual(self.blocks[-1], [self.manifest])
        self.assertTrue(self.requests[-1].startswith(('PUT ' + PREFIX + 'manifests/' + self.tag + ' ').encode()))

    def test_matching_copy_is_independently_rechecked_without_writing(self):
        self.replies = [self.present]
        self.assertFalse(self.transfer()['copied'])
        self.assertEqual(len(self.requests), 1)
        self.verify.assert_called_once()
        self.assertTrue(self.requests[0].startswith(b'HEAD '))

    def test_conflict_after_blobs_never_overwrites_a_tag(self):
        self.ready()
        self.replies[-2] = self.present.replace(self.digest.encode(), digest(b'other').encode())
        self.rejected()
        self.assertEqual(len(self.requests), 6)
        self.verify.assert_not_called()

    def test_ambiguous_or_challenged_replies_block_copy(self):
        for res in (b'', reply('401 Unauthorized'), reply('500 Error'), reply('302 Found'), reply('403 Forbidden'),
                    self.present.replace(b'Docker-', b'Not-Docker-'), self.present.replace(b'200 OK', b'404 Not Found'),
                    reply('404 Not Found', [('Location', '/elsewhere')]),
                    reply('404 Not Found', [('WWW-Authenticate', 'Basic')]),
                    reply('404 Not Found', [('Transfer-Encoding', 'chunked')]),
                    reply('404 Not Found', [('Content-Length', '0')]*2)):
            with self.subTest(res=res):
                self.replies = [res]
                self.rejected()
                self.assertTrue(self.requests[-1].startswith(b'HEAD '))
        self.verify.assert_not_called()

    def test_never_follow_or_forward_state_to_another_destination(self):
        for location in ('https://registry:5000.invalid' + SESSION, 'http://registry:5000' + SESSION,
                         'https://registry:5000@other.invalid' + SESSION, '/' + SESSION, SESSION + '&digest=x',
                         SESSION.replace('node', 'python'), SESSION.replace('node', '../node'),
                         SESSION.replace('node', '%2fnode'), SESSION + '%0A', SESSION + '#x',
                         SESSION.replace('_state', 'state'), SESSION + 'c'*5000):
            with self.subTest(location=location[:70]):
                self.replies = [MISSING, OPEN.replace(('https://registry:5000' + SESSION).encode(), location.encode())]
                self.rejected()
                self.assertTrue(self.requests[-1].startswith(b'POST '))
                self.assertFalse(self.blocks[-1])

    def test_missing_duplicate_or_malformed_acknowledgement_stops_without_retry(self):
        for ack in (b'', OPEN.replace(b'202', b'307'), OPEN.replace(b'Length: 0', b'Length: 1'),
                    OPEN.replace(b'Location: ', b'Location: foo\r\nLocation: '),
                    reply('202 Accepted', [('Content-Length', '0')])):
            self.replies = [MISSING, ack]
            self.rejected()
            self.assertTrue(self.requests[-1].startswith(b'POST '))
        for i in [2, 4, 6]:
            self.ready()
            self.replies[i] = self.replies[i].replace(b'Docker-Content-Digest: ', b'Docker-Content-Digest: 0')
            self.rejected()
            self.assertEqual(len(self.replies), 6 - i)
        self.verify.assert_not_called()

    def test_unexpected_content_change_does_not_send_final_block_or_manifest(self):
        for raw in (self.layer[:-1], self.layer + b'.', b'-' * len(self.layer)):
            self.ready()
            self.parts[digest(self.layer)] = raw
            self.rejected()
            self.assertLess(len(b''.join(self.blocks[-1])), len(self.layer))
            self.assertEqual(len(self.replies), 2)
        self.verify.assert_not_called()

    def test_source_or_target_drift_stops_before_transport(self):
        for key, value in (('sourceImage', self.target), ('sourceImage', 'wrong@' + self.digest),
                           ('targetImage', self.target.replace('node', 'other')),
                           ('targetImage', self.target.replace('registry:', 'other:')),
                           ('targetImage', self.target.replace(self.digest, digest(b'changed')))):
            with patch.dict(self.pair, {key:value}):
                self.rejected()
        with patch.dict(self.image, RepoDigests=[]):
            self.rejected()
        self.content.manifest += b'.'
        self.rejected()
        self.socket.assert_not_called()

    def test_credentials_and_deadline_checked_before_writes(self):
        for kw in (dict(ca=b''), dict(password=b'invalid')):
            with self.assertRaises(ValueError):
                self.transfer(**kw)
        self.socket.assert_not_called()
        self.ready()
        with patch.object(R.time, 'monotonic', side_effect=[0, 0, 0, 301]):
            self.rejected()
        self.assertEqual(len(self.requests), 1)

    def test_independent_readback_failure_is_not_an_upload_retry(self):
        self.ready()
        self.verify.side_effect = OSError(PASSWORD.decode())
        self.rejected()
        self.assertEqual(len(self.requests), 7)
        self.verify.assert_called_once()


if __name__ == '__main__':
    unittest.main()
