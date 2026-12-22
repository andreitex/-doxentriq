"""Inert OCI archive bytes and temporary private files. No registry or Docker."""
import copy
import gzip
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
SPEC = importlib.util.spec_from_file_location('owner_mirror_source', ROOT/'scripts/owner_mirror_source.py')
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, indent=2).encode() + b'\n'


def fixture(docker=False, nested=False, change='', large=False):
    prefix = 'application/vnd.docker.' if docker else 'application/vnd.oci.image.'
    plain = b'first' * (240000 if large else 1)
    second = b'second layer'
    compressed = gzip.compress(second, mtime=0)
    ids = [digest(plain), digest(second)]
    parts = {'oci-layout':b'{"imageLayoutVersion":"1.0.0"}'}

    def store(kind, raw):
        desc = dict(mediaType=prefix+kind, size=len(raw), digest=digest(raw))
        parts['blobs/sha256/'+desc['digest'][7:]] = raw
        return desc

    cfg = dict(architecture='amd64', os='linux', config={'User':'10001'},
               rootfs=dict(type='layers', diff_ids=list(ids)))
    if change == 'raw-diff':
        cfg['rootfs']['diff_ids'][0] = ids[0] = digest(b'wrong')
    if change == 'config-diff':
        cfg['rootfs']['diff_ids'].reverse()
    if change == 'foreign-os':
        cfg['os'] = 'other'
    config = encode(cfg)
    if change == 'duplicate-json':
        config = config.replace(b'"User":', b'"User":"first","User":')
    cd = store('container.image.v1+json' if docker else 'config.v1+json', config)
    first = store('image.rootfs.diff.tar' if docker else 'layer.v1.tar', plain)
    last = store('image.rootfs.diff.tar.gzip' if docker else 'layer.v1.tar+gzip', compressed)
    media = 'distribution.manifest.v2+json' if docker else 'manifest.v1+json'
    if change == 'url':
        last['urls'] = ['https://example.invalid/foreign']
    if change == 'embedded':
        cd['data'] = 'aQ=='
    if change == 'foreign':
        first['mediaType'] = 'application/vnd.docker.image.rootfs.foreign.diff.tar.gzip'
    if change == 'layer-size':
        last['size'] += 1
    if change == 'config-type':
        cd['mediaType'] = first['mediaType']
    manifest = encode(dict(schemaVersion=2, mediaType=prefix+media, config=cd, layers=[first,last]))
    selected = store(media, manifest)
    selected['platform'] = dict(os='linux', architecture='amd64')
    selected['annotations'] = {'config.digest':cd['digest']}
    image = dict(Id=selected['digest'], Descriptor=copy.deepcopy(selected), Os='linux', Architecture='amd64',
                 Config=cfg['config'], RootFS=dict(Type='layers', Layers=ids))
    if change == 'index-platform':
        selected['platform']['architecture'] = 'arm64'
    index = dict(schemaVersion=2, manifests=[selected])
    if nested:
        kind = 'distribution.manifest.list.v2+json' if docker else 'index.v1+json'
        nested_index = store(kind, encode(dict(index, mediaType=prefix+kind)))
        index = dict(schemaVersion=2, manifests=[nested_index])
    if change == 'two-images':
        index['manifests'] *= 2
    parts['index.json'] = encode(index)
    if docker:
        paths = ['blobs/sha256/' + d['digest'][7:] for d in (cd, first, last)]
        parts['manifest.json'] = encode([dict(Config=paths[0], Layers=paths[1:], RepoTags=None)])
    return SimpleNamespace(parts=parts, image=image, manifest=manifest, media=prefix+media,
                           blobs=(config, plain, compressed))


def archive(example, extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:', format=tarfile.USTAR_FORMAT) as tar:
        for name in ('blobs/', 'blobs/sha256/'):
            member = tarfile.TarInfo(name)
            member.type = tarfile.DIRTYPE
            tar.addfile(member)
        for name, raw in example.parts.items():
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
        if extra is not None:
            tar.addfile(extra)
    return buf.getvalue()


class Archive(unittest.TestCase):
    def parse(self, example, data=None):
        data = archive(example) if data is None else data
        def read(offset, size):
            self.assertTrue(0 < size <= 2 << 20 and 0 <= offset <= len(data)-size)
            return data[offset:offset+size]
        return S._validate(read, len(data), example.image)

    def test_exact_bytes_and_independent_bounded_cursors(self):
        for docker in (False, True):
            for nested in (False, True):
                e = fixture(docker, nested, large=True)
                with patch.object(gzip, 'decompress', side_effect=AssertionError('unexpected decompression')):
                    content = self.parse(e)
                self.assertEqual((content.manifest, content.media_type), (e.manifest, e.media))
                self.assertEqual(content.blobs, tuple((digest(b),len(b)) for b in e.blobs))
                for raw in e.blobs:
                    with content.open_blob(digest(raw)) as stream, content.open_blob(digest(raw)) as other:
                        self.assertEqual(stream.read(0), b'')
                        self.assertEqual(other.read(3), raw[:3])
                        chunks = list(iter(lambda:stream.read(1 << 35), b''))
                        self.assertLessEqual(max(map(len, chunks)), 1 << 20)
                        self.assertEqual(b''.join(chunks), raw)
                        self.assertEqual(stream.read(1), b'')
                        with self.assertRaises(ValueError):
                            other.read(-1)
                    with self.assertRaises(ValueError):
                        other.read(1)
                with self.assertRaises(ValueError), content.open_blob(digest(e.manifest)):
                    self.fail('unexpected manifest in blob inventory')

    def test_changed_bytes_fail_before_any_upload(self):
        for raw in (*fixture().blobs, fixture().manifest):
            e = fixture()
            e.parts['blobs/sha256/'+digest(raw)[7:]] = raw[:-1]+bytes([raw[-1]^1])
            with self.assertRaises(ValueError):
                self.parse(e)

    def test_bound_metadata_and_platform(self):
        for change in ('url','embedded','foreign','layer-size','config-type','config-diff','raw-diff',
                       'foreign-os','duplicate-json','index-platform','two-images'):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.parse(fixture(change=change))
        for key in ('Id','Descriptor','Config','RootFS','Architecture','Os'):
            e = fixture()
            if key == 'Descriptor':
                e.image[key]['annotations']['config.digest'] = digest(b'changed')
            elif key == 'Config':
                e.image[key]['User'] = '0'
            elif key == 'RootFS':
                e.image[key]['Layers'].reverse()
            else:
                e.image[key] = digest(b'wrong')
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.parse(e)

    def test_unsafe_duplicate_and_extra_archive_members(self):
        for name, kind in (('index.json',tarfile.REGTYPE), ('blobs',tarfile.DIRTYPE),
                           ('../file',tarfile.REGTYPE), ('/file',tarfile.REGTYPE),
                           ('blobs//sha256/',tarfile.DIRTYPE), ('malformed',tarfile.XHDTYPE),
                           ('manifest.json',tarfile.SYMTYPE), ('manifest.json',tarfile.LNKTYPE),
                           ('manifest.json',tarfile.FIFOTYPE)):
            e = fixture()
            member = tarfile.TarInfo(name)
            member.type = kind
            with self.subTest(name=name, kind=kind), self.assertRaises(ValueError):
                self.parse(e, archive(e, member))
        e = fixture()
        e.parts['blobs/sha256/'+digest(b'other')[7:]] = b'other'
        with self.assertRaises(ValueError):
            self.parse(e)
        e = fixture(docker=True)
        e.parts['manifest.json'] = encode([dict(Config='../redirect', Layers=[])])
        with self.assertRaises(ValueError):
            self.parse(e)

    def test_bad_tar_checksum_truncated_content_padding_and_concatenation(self):
        e = fixture()
        data = archive(e)
        pad = data.index(e.parts['oci-layout']) + len(e.parts['oci-layout'])
        for changed in (data[:-1], data[:512], data[:-1]+b'x', data[:pad]+b'x'+data[pad+1:],
                        data+data, gzip.compress(data)):
            with self.assertRaises(ValueError):
                self.parse(e, changed)
        with self.assertRaises(tarfile.TarError):
            self.parse(e, b'X'+data[1:])

    def test_limits_on_descriptors_total_and_archive(self):
        e = fixture()
        for limit in (S._LAYER, S._META):
            for size in (True, 0, 1.5, limit+1):
                with self.assertRaises(ValueError):
                    S._descriptor(dict(e.image['Descriptor'], size=size), S._MANIFESTS, limit)
        with patch.object(S, '_TOTAL', sum(map(len, e.blobs[1:]))-1), self.assertRaises(ValueError):
            self.parse(e)
        with self.assertRaises(ValueError):
            S._members(lambda *_: self.fail('must refuse before reading'), (7 << 30)+512)

    def test_legacy_layer_sources_never_authorize_foreign_locations(self):
        e = fixture(docker=True)
        legacy = json.loads(e.parts['manifest.json'])
        layer = json.loads(e.manifest)['layers'][1]
        legacy[0]['LayerSources'] = {layer['digest']:layer}
        e.parts['manifest.json'] = encode(legacy)
        self.assertEqual(self.parse(e).manifest, e.manifest)
        layer['urls'] = ['https://example.invalid/other']
        e.parts['manifest.json'] = encode(legacy)
        with self.assertRaises(ValueError):
            self.parse(e)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class PrivateFile(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        self.path = self.root/'image.tar'
        self.example = fixture(docker=True)
        self.raw = archive(self.example)
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)

    def test_no_extraction_or_reads_after_context(self):
        with S.open_image(self.path, self.example.image) as image:
            with image.open_blob(image.blobs[-1][0]) as blob:
                self.assertEqual(blob.read(1024), self.example.blobs[-1])
        self.assertEqual(list(self.root.iterdir()), [self.path])
        with self.assertRaises(ValueError), image.open_blob(image.blobs[0][0]):
            self.fail('closed source reused')

    def test_protected_file_parent_links_and_ownership(self):
        def refused(path):
            with self.assertRaises(ValueError), S.open_image(path, self.example.image):
                self.fail('unprotected file')
        self.path.chmod(0o640)
        refused(self.path)
        self.path.chmod(0o600)
        self.root.chmod(0o755)
        refused(self.path)
        self.root.chmod(0o700)
        os.chown(self.path, 10001, 10001)
        refused(self.path)
        os.chown(self.path, 0, 0)
        link = self.root/'link'
        link.symlink_to(self.path)
        refused(link)
        os.link(self.path, self.root/'second')
        refused(self.path)

    def test_bad_last_layer_is_never_yielded(self):
        raw = self.example.blobs[-1]
        self.path.write_bytes(self.raw.replace(raw, b'?'*len(raw)))
        with self.assertRaises(ValueError), S.open_image(self.path, self.example.image):
            self.fail('unverified archive reached uploader')

    def test_change_during_blob_read_or_replacement_on_close_is_detected(self):
        with self.assertRaises(ValueError), S.open_image(self.path, self.example.image) as image:
            with image.open_blob(image.blobs[0][0]) as blob:
                self.path.chmod(0o644)
                blob.read(1)
        self.path.chmod(0o600)
        with self.assertRaises(ValueError), S.open_image(self.path, self.example.image):
            self.path.rename(self.root/'old')
            self.path.write_bytes(self.raw)
            self.path.chmod(0o600)
        with self.assertRaises(ValueError), S.open_image(self.path, self.example.image):
            self.root.chmod(0o755)


if __name__ == '__main__':
    unittest.main()
