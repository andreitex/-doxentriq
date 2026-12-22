"""Synthetic Distribution v2 trees in disposable storage. No daemon, mounts or network."""
from contextlib import contextmanager
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
OCI = 'application/vnd.oci.image.'


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S, P, V = (load('owner_' + name) for name in ('registry_storage', 'projection', 'vault'))


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def layer(content):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode='w:', format=tarfile.USTAR_FORMAT) as tar:
        item = tarfile.TarInfo('fixture.txt')
        item.mode, item.size = 0o444, len(content)
        tar.addfile(item, io.BytesIO(content))
    return result.getvalue()


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class RegistryStorage(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        self.root = self.temp/'registry'
        self.docker = self.root/'docker'
        self.v2 = self.docker/'registry/v2'
        for directory in (self.root, self.docker):
            directory.mkdir(mode=0o700)
            directory.chmod(0o700)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)
        self.expected = {}
        self.shared = layer(b'shared')
        self.node = self.image('base/node')
        self.python = self.image('base/python')

    def mkdir(self, path):
        if not path.exists():
            self.mkdir(path.parent)
            path.mkdir()
            path.chmod(0o755)
        return path

    def write(self, path, raw):
        self.mkdir(path.parent)
        if path.exists():
            self.assertEqual(path.read_bytes(), raw)
        else:
            with path.open('xb') as f:
                f.write(raw)
            path.chmod(0o644)
        return path

    def blob(self, raw):
        h = digest(raw)[7:]
        return self.write(self.v2/'blobs/sha256'/h[:2]/h/'data', raw)

    def image(self, name, extra=None, *, schema=2):
        def descriptor(kind, raw):
            return dict(mediaType=OCI+kind, size=len(raw), digest=digest(raw))
        layers = (self.shared, layer(extra or name.encode()))
        config = encode(dict(os='linux', architecture='amd64', config={'User':'65534:65534'},
                             rootfs=dict(type='layers', diff_ids=[digest(b) for b in layers])))
        manifest = encode(dict(schemaVersion=schema, mediaType=OCI+'manifest.v1+json',
                               config=descriptor('config.v1+json', config),
                               layers=[descriptor('layer.v1.tar', b) for b in layers]))
        blobs = tuple((digest(b), len(b)) for b in (config, *layers))
        target = 'registry:5000/' + name + '@' + digest(manifest)
        self.expected[target] = SimpleNamespace(manifest=manifest, blobs=blobs)
        repo = self.v2/'repositories'/name
        links = [self.write(repo/'_layers/sha256'/h[7:]/'link', h.encode()) for h, _ in blobs]
        h = digest(manifest)
        tag = repo/'_manifests/tags'/('approved-'+h[7:])
        links.extend(self.write(path, h.encode()) for path in (
            repo/'_manifests/revisions/sha256'/h[7:]/'link', tag/'current/link',
            tag/'index/sha256'/h[7:]/'link'))
        data = [self.blob(b) for b in (manifest, config, *layers)]
        return SimpleNamespace(repo=repo, target=target, links=links, data=data, tag=tag)

    def verify(self):
        return S.verify(self.fd, self.expected, V, P)

    def test_real_archive_repeated_layer_shares_a_single_blob_and_link(self):
        source = load('owner_mirror_source')
        image = self.image('connectors/samba', b'shared')
        value = self.expected[image.target]
        self.assertEqual(value.blobs[1], value.blobs[2])
        desc = dict(size=len(value.manifest), digest=digest(value.manifest),
                    mediaType=json.loads(value.manifest)['mediaType'])
        files = {'index.json': encode(dict(schemaVersion=2, manifests=[desc])),
                 'oci-layout': encode(dict(imageLayoutVersion='1.0.0'))}
        for path in image.data:
            raw = path.read_bytes()
            files['blobs/sha256/' + digest(raw)[7:]] = raw
        archive = self.temp/'archive.tar'
        with tarfile.open(archive, 'x:', format=tarfile.USTAR_FORMAT) as tar:
            for name, raw in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(raw)
                tar.addfile(member, io.BytesIO(raw))
        archive.chmod(0o600)
        inspected = dict(Os='linux', Architecture='amd64', Descriptor=desc, Id=desc['digest'],
                         RootFS=dict(Type='layers', Layers=[h for h, _ in value.blobs[1:]]))
        with source.open_image(archive, inspected) as parsed:
            self.assertEqual(parsed.blobs, value.blobs)
            self.assertEqual(parsed.manifest, value.manifest)
            self.expected[image.target] = parsed
            self.assertEqual(self.verify(), dict(imagesVerified=3, filesVerified=26, productionAuthorized=False))

    def test_exact_images_with_shared_data_empty_uploads_and_repeat_readback(self):
        self.assertEqual(self.node.data[2], self.python.data[2])
        self.assertNotEqual(self.node.links[1], self.python.links[1])
        self.mkdir(self.node.repo/'_uploads')
        self.image('connectors/samba')
        self.image('connectors/filesystem', b'x'*(2 << 20))
        def snapshot():
            return {p:(p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size)
                    for p in (self.root, *self.root.rglob('*'))}
        before = snapshot()
        for _ in range(2):
            proof = self.verify()
            self.assertEqual(proof.get('imagesVerified'), 4)
            # Six links, manifest, config and one unique layer per repository.
            self.assertEqual(proof.get('filesVerified'), 4 * 9 + 1)
            self.assertIs(proof.get('productionAuthorized'), False)
            self.assertEqual(before, snapshot())
            self.assertTrue(os.path.samestat(os.fstat(self.fd), self.root.stat()))

    def test_same_size_corruption_and_truncation_of_each_object_and_link(self):
        for path in self.node.data + self.node.links:
            original = path.read_bytes()
            for damaged in (original[:-1], bytes([original[0] ^ 1])+original[1:], original+b'\n'):
                with self.subTest(path=path.relative_to(self.root), size=len(damaged)):
                    path.write_bytes(damaged)
                    with self.assertRaises(ValueError):
                        self.verify()
                    self.assertEqual(path.read_bytes(), damaged)
                    path.write_bytes(original)

    def test_cross_repository_link_and_stale_tag(self):
        current = self.node.tag/'current/link'
        current.write_bytes((self.python.tag/'current/link').read_bytes())
        with self.assertRaises(ValueError):
            self.verify()
        current.write_bytes(digest(self.expected[self.node.target].manifest).encode())
        self.node.tag.rename(self.node.tag.with_name('latest'))
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_data_unexpected_directory_unfinished_upload_or_unlisted_blob(self):
        for item in (self.docker/'other', self.v2/'repositories/unexpected',
                     self.node.repo/'_uploads/unfinished', self.node.repo/'_manifests/tags/extra'):
            with self.subTest(item=item):
                self.mkdir(item)
                with self.assertRaises(ValueError):
                    self.verify()
                item.rmdir()
        path = self.node.links[1]
        path.rename(self.temp/'saved')
        with self.assertRaises(ValueError):
            self.verify()
        (self.temp/'saved').rename(path)
        self.blob(b'unreferenced')
        with self.assertRaises(ValueError):
            self.verify()

    def test_file_or_directory_link_and_hard_link_to_otherwise_matching_content(self):
        for path in (self.node.data[0], self.node.links[0], self.node.repo, self.docker):
            with self.subTest(item=path):
                outside = self.temp/'moved'
                path.rename(outside)
                path.symlink_to(outside)
                with self.assertRaises(ValueError):
                    self.verify()
                path.unlink()
                outside.rename(path)
        for path in (self.node.data[1], self.python.links[-1]):
            with self.subTest(item=path):
                os.link(path, self.temp/'alias')
                with self.assertRaises(ValueError):
                    self.verify()
                (self.temp/'alias').unlink()

    def test_owner_group_and_writable_modes(self):
        for path in (self.root, self.docker, self.node.repo, self.python.links[0], self.node.data[1]):
            original = path.stat().st_mode & 0o777
            for uid, gid, mode in ((10001, 0, original), (0, 10001, original), (0, 0, original | 0o022)):
                with self.subTest(item=path, uid=uid, gid=gid, mode=mode):
                    os.chown(path, uid, gid)
                    path.chmod(mode)
                    with self.assertRaises(ValueError):
                        self.verify()
                    os.chown(path, 0, 0)
                    path.chmod(original)

    def test_rejects_malformed_inventory_unapproved_targets_and_manifest_disagreement(self):
        target = self.node.target
        original = self.expected[target]
        valid = dict(self.expected)
        def replace(ref=target, content=original):
            return {ref:content, self.python.target:valid[self.python.target]}
        first, *rest = original.blobs
        invalid = [None, {}, [], replace(content=None),
                   replace(content=SimpleNamespace(manifest=original.manifest+b' ', blobs=original.blobs)),
                   replace(content=SimpleNamespace(manifest=original.manifest, blobs=tuple(reversed(original.blobs))))]
        for name in ('base/other', 'base/./node', 'base/../base/node', 'connectors/custom'):
            invalid.append(replace(target.replace('base/node', name)))
        invalid.append(replace(target.replace('registry:5000', 'example.invalid')))
        for pair in ((first[0], True), (first[0], 0), (first[0], first[1]+1), ('sha256:bad', first[1])):
            invalid.append(replace(content=SimpleNamespace(manifest=original.manifest, blobs=(pair, *rest))))
        for n, bad in enumerate(invalid):
            with self.subTest(case=n), self.assertRaises(ValueError):
                S.verify(self.fd, bad, V, P)
        self.assertEqual(self.verify().get('imagesVerified'), 2)

    def test_mount_identity_changes_on_an_open_file(self):
        expected = self.node.data[2].stat()
        mount = V._mount
        visits = 0
        def changed(fd):
            nonlocal visits
            if os.path.samestat(os.fstat(fd), expected):
                visits += 1
                if visits > 1:
                    return b'other-mount'
            return mount(fd)
        with patch.object(V, '_mount', changed), self.assertRaises(ValueError):
            self.verify()
        self.assertGreaterEqual(visits, 2)

    def test_digest_consistent_but_non_integer_manifest_schema(self):
        # All on-disk links and blob digests agree with this malformed source.
        self.image('connectors/filesystem', schema=2.0)
        with self.assertRaises(ValueError):
            self.verify()

    def test_identical_file_replaced_after_read_before_descriptor_closes(self):
        target = self.node.data[1]
        original = target.stat()
        replacement = self.write(self.temp/'replacement', target.read_bytes())
        opened = P._open

        @contextmanager
        def switch(*args, **kwargs):
            with opened(*args, **kwargs) as fd:
                yield fd
                if os.path.samestat(os.fstat(fd), original):
                    replacement.replace(target)

        with patch.object(P, '_open', switch), self.assertRaises(ValueError):
            self.verify()
        self.assertFalse(replacement.exists())
        self.assertFalse(os.path.samestat(original, target.stat()))


if __name__ == '__main__':
    unittest.main()
