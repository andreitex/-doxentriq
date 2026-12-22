"""Rebuild the four unsigned engine RPMs twice in a private Rocky builder.

Run as an unprivileged user in a dedicated, network-isolated builder. The
builder supplies trusted RPM macros and tools, a private filesystem and limits.
Only generated recipes are used. No signing or installation occurs here.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


producer = sibling('producer')
verifier = sibling('verify')
require = producer.require


def output_path(path):
    # RPM expands macros and interpolates its build directories into shell
    # fragments. Only the output path is supplied to those fragments.
    path = Path.cwd() / path
    require(len(str(path)) < 512 and re.fullmatch('/[a-zA-Z0-9_./-]+', str(path))
            and '..' not in path.parts and path.name and path.resolve() == path,
            'Choose a short output path without links, spaces or shell characters')
    return path


def environment(work, epoch):
    return dict(PATH='/usr/bin:/bin', LC_ALL='C', LANG='C', TZ='UTC',
                HOME=str(work / 'home'), TMPDIR=str(work / 'tmp'),
                SOURCE_DATE_EPOCH=str(epoch), OMP_NUM_THREADS='2')


def command(stage, work, role):
    require(role in producer.ROLES, 'Unknown package role')
    options = [
        '_topdir ' + str(work), '_sourcedir ' + str(stage / 'SOURCES'),
        '_tmppath ' + str(work / 'tmp'), '_dbpath ' + str(work / 'db'),
        '_buildhost build.doxentriq.invalid', '_binary_payload w7.zstdio',
        '_binary_filedigest_algorithm 8', '_build_id_links none',
        'use_source_date_epoch_as_buildtime 1', 'clamp_mtime_to_source_date_epoch 1',
        '_smp_build_ncpus 2',
    ]
    return ['/usr/bin/rpmbuild', '-bb',
            *[arg for option in options for arg in ('--define', option)],
            str(stage / 'SPECS' / (producer.NAMES[role] + '.spec'))]


def build_one(stage, work, manifest, role):
    recipe = stage / 'SPECS' / (producer.NAMES[role] + '.spec')
    require(producer._read_manifest(recipe) == producer.spec(manifest, role),
            'Generated recipe changed before packaging')
    with (work / (role + '.log')).open('xb') as log:
        with subprocess.Popen(command(stage, work, role), cwd=work, start_new_session=True,
                              env=environment(work, manifest['sourceDateEpoch']),
                              stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT) as proc:
            try:
                status = proc.wait(timeout=300)
            except BaseException:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise
    require(status == 0, 'Build failed for ' + role + '. Check its log in ' + work.name)


def check_run(report, manifest):
    require(report.get('payloadComparisonComplete') is True and report.get('headersOnly') is False,
            'Incomplete package comparison')
    inventories = {role: hashlib.sha256(producer.payload_inventory(manifest, role)).hexdigest()
                   for role in producer.ROLES}
    require(report['inventorySha256'] == inventories, 'Inventory differs from the original manifest')
    require(set(report['packages']) == set(producer.ROLES), 'Incomplete package set')
    for role, result in report['packages'].items():
        require(result['payloadFilesChecked'] == len(producer.files_for(role)), 'Incomplete payload')
        require(result['build']['epoch'] == manifest['sourceDateEpoch']
                and result['build']['compression'] == 'zstd', 'Unexpected build metadata')


def build(path, pin, inputs, output):
    require(sys.platform == 'linux' and sys.version_info >= (3, 11) and sys.flags.isolated,
            'Run with Python 3.11 or newer on Linux using -I -B')
    require(os.geteuid() != 0, 'Use an unprivileged account inside the isolated builder')
    output = output_path(output)
    raw = producer._read_manifest(path)
    manifest = producer.decode(raw, pin)
    epoch = manifest['sourceDateEpoch']
    require(epoch <= time.time(), 'Build epoch is in the future')
    # Never accept an externally supplied spec or a pre-existing output tree.
    producer.stage(raw, pin, input_root=inputs, output_root=output)
    reports = []
    for name in ('first', 'second'):
        work = output / name
        work.mkdir(mode=0o700)
        for directory in ('home', 'tmp', 'db'):
            (work / directory).mkdir(mode=0o700)
        for role in producer.ROLES:
            build_one(output, work, manifest, role)
        result = verifier.verify(output / 'INVENTORIES', work / 'RPMS' / 'x86_64', epoch)
        check_run(result, manifest)
        reports.append(result)
    require(reports[0] == reports[1], 'Repeated builds differ. Keep both sets for investigation')
    result = dict(scope='UNSIGNED_REPRODUCIBILITY_CHECK', manifestSha256=pin, builds=2,
                  byteIdentical=True, signed=False, installed=False, qualified=False, comparison=reports[0])
    with (output / 'comparison.json').open('xb') as stream:
        stream.write(producer.canonical(result))
        stream.flush()
        os.fsync(stream.fileno())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--manifest', required=True, action=producer._Once, type=Path)
    parser.add_argument('--sha256', required=True, action=producer._Once)
    parser.add_argument('--inputs', required=True, action=producer._Once, type=Path)
    parser.add_argument('--output', required=True, action=producer._Once, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = build(args.manifest, args.sha256, args.inputs, args.output)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        parser.error('RPM build stopped. Preserve the workspace. ' + ascii(str(error))[:384])
    print(producer.canonical(result).decode('ascii'), end='')


if __name__ == '__main__':
    main()
