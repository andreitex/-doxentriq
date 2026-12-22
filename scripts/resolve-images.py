#!/usr/bin/env python3
"""Resolve Linux amd64 images or import a separately reviewed upstream lock offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

UPSTREAM = {"mysql", "redis", "rabbitmq", "keycloak", "registry", "caddy", "lego",
            "prometheus", "loki", "grafana", "otel", "trivy", "node", "python"}
BUILT = {"platform", "runtime", "dependency_proxy"}
KEYS = UPSTREAM | BUILT
OPTIONAL_KEYS = {"samba_connector", "filesystem_connector", "mysql_recovery"}
PLATFORM = "linux/amd64"
LIMIT = 65536
HEX = r"(?!0{64})[a-f0-9]{64}"
DIGEST = re.compile(r"sha256:" + HEX)
PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
PATH = re.compile(PART + r"(?:/" + PART + ")*")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(LABEL + r"(?:\." + LABEL + r")*(?::([1-9][0-9]{0,4}))?")
PIN = re.compile(r"(?=.{1,255}@)(?:[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/)?"
                 + PATH.pattern + "@sha256:" + HEX)
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def repository(name):
    """Match familiar Docker Hub names without aliasing unrelated registry hosts."""
    require(0 < len(name) <= 255, "Invalid repository length")
    host, _, tail = name.partition("/")
    if not tail or ("." not in host and ":" not in host and host != "localhost"):
        host, tail = "docker.io", name
    if host == "index.docker.io":
        host = "docker.io"
    if host == "docker.io" and "/" not in tail:
        tail = "library/" + tail
    match = HOST.fullmatch(host)
    require(match and int(match[1] or "1") <= 65535 and PATH.fullmatch(tail), "Invalid image repository")
    result = host + "/" + tail
    require(len(result) <= 255, "Repository name exceeds Docker's limit")
    return result


def pin(value):
    require(type(value) is str and PIN.fullmatch(value), "Expected an immutable repository@sha256 digest")
    name, digest = value.split("@")
    return repository(name) + "@" + digest


def tagged(value):
    require(type(value) is str and len(value) <= 384, "Invalid tagged image")
    name, _, tag = value.rpartition(":")
    require(TAG.fullmatch(tag) and name != "sha256", "Invalid Docker tag")
    return repository(name) + ":" + tag


def source(value):
    if type(value) is str and "@" in value:
        return pin(value)
    ref = tagged(value)
    require(re.search(r"[0-9]", ref.rsplit(":", 1)[1]), "An explicit version tag or digest is required")
    return ref


def keys(images, required, optional=()):
    require(type(images) is dict and required <= images.keys() <= required | set(optional),
            f"Expected image keys {sorted(required)} and only recognized optional entries")


def upstream(profile):
    require(profile in ("full", "core"), "Unknown monitoring profile")
    return UPSTREAM - {"grafana"} if profile == "core" else set(UPSTREAM)


def validate(images, *, profile="full"):
    """Public API also called with authenticated source bytes by verify-release.py."""
    keys(images, upstream(profile) | BUILT, OPTIONAL_KEYS)
    for value in images.values():
        pin(value)
    return images


def decode(raw):
    def unique(rows):
        value = dict(rows)
        require(len(value) == len(rows), "Duplicate image metadata field")
        return value

    def invalid(_):
        raise ValueError("Invalid image metadata constant")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


def inspect(ref):
    raw = subprocess.check_output(["docker", "image", "inspect", "--platform="+PLATFORM, "--", ref],
                                  stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    require(0 < len(raw) <= 4*1024**2, "Unexpected Docker inspection size")
    rows = decode(raw)
    require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict, "Expected exactly one image")
    row = rows[0]
    require(row.get("Os") == "linux" and row.get("Architecture") == "amd64" and
            row.get("Variant", "") in ("", "v1") and type(row.get("Id")) is str and DIGEST.fullmatch(row["Id"]),
            "Expected a Linux amd64 image with a unique image ID")
    digests = row.get("RepoDigests")
    require(type(digests) is list and digests, "Missing registry digests")
    repo = ref.split("@")[0] if "@" in ref else ref.rsplit(":", 1)[0]
    matches = {pin(value) for value in digests}
    matches = {value for value in matches if value.split("@")[0] == repo}
    require(len(matches) == 1, "Missing or ambiguous digest for the requested repository")
    selected = matches.pop()
    if "@" in ref:
        require(ref == selected, "The registry digest differs from the requested pin")
    else:
        tags = row.get("RepoTags")
        require(type(tags) is list and ref in {tagged(value) for value in tags},
                "The inspection did not identify the requested tag")
    return row["Id"], selected


def resolve(sources, complete=True, *, profile="full"):
    required = upstream(profile)
    if complete:
        keys(sources, required | BUILT, OPTIONAL_KEYS)
    else:
        require(type(sources) is dict and sources and sources.keys() <= required, "Unexpected upstream image")
    # Validate the entire request before the first potentially mutating pull.
    requested = {name: source(value) for name, value in sources.items()}
    result = {}
    for name, ref in requested.items():
        try:
            subprocess.run(["docker", "pull", "--platform="+PLATFORM, "--", ref], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1800)
            identity, selected = inspect(ref)
            require(inspect(selected) == (identity, selected), "Requested image and immutable reference differ")
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError(f"{name}: Linux amd64 pull or inspection failed") from error
        result[name] = selected
    return validate(result, profile=profile) if complete else result


def location(value, *, new=False):
    require(value and not value.startswith("-") and not value.endswith(("/", "/.")) and ".." not in Path(value).parts
            and not any(ord(c) < 32 or ord(c) == 127 for c in value), "Invalid image file path")
    path = Path(value).absolute()
    require(path.name and path.parent.is_dir() and path.parent.resolve(strict=True) == path.parent,
            "Use an existing, unlinked image file directory")
    if new:
        require(not os.path.lexists(path) and os.access(path.parent, os.W_OK | os.X_OK),
                "A new writable image lock path is required")
    return path


def read(value):
    path = location(value)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= LIMIT,
            "Supply one bounded, unlinked image file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(fd)
        raw = stream.read(LIMIT+1)
        # On Windows the path and descriptor views can use different clocks
        # for ctime. Check each for stability and compare mtime across both.
        final, after = os.fstat(fd), path.lstat()
        for actual in (opened, final, after):
            require(os.path.samestat(info, actual) and actual.st_nlink == 1
                    and stat.S_ISREG(actual.st_mode) and info.st_mtime_ns == actual.st_mtime_ns
                    and info.st_size == actual.st_size == len(raw)
                    and (os.name == "nt" or info.st_ctime_ns == actual.st_ctime_ns),
                    "Image file changed during capture")
        require(info.st_ctime_ns == after.st_ctime_ns and opened.st_ctime_ns == final.st_ctime_ns,
                "Image file changed during capture")
    return raw


def publish(path, parent, raw):
    # Link only flushed, private bytes. A file arriving during the pull wins.
    require(path.parent.resolve(strict=True) == path.parent and os.path.samestat(parent, path.parent.stat()),
            "Image lock directory changed")
    staged = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            staged = Path(handle.name)
            if os.name == "posix":
                os.fchmod(handle.fileno(), 0o600)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(staged, path, follow_symlinks=False)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)
    if os.name == "posix":
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("Supply each option only once")
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ("validate", "sources", "reviewed-upstream"):
        action.add_argument("--"+name, action=Once)
    for name in ("output", "platform", "runtime", "dependency-proxy", "reviewed-sha256"):
        parser.add_argument("--"+name, action=Once)
    parser.add_argument("--upstream-only", action="count", default=0)
    parser.add_argument("--profile", choices=("full", "core"), action=Once)
    args = parser.parse_args(argv)
    profile = args.profile or "full"
    require(args.upstream_only <= 1, "Supply --upstream-only only once")
    built = {name: getattr(args, name) for name in BUILT if getattr(args, name) is not None}
    if args.validate is not None:
        require(not (built or args.upstream_only or args.output is not None or args.reviewed_sha256 is not None),
                "Use --validate on its own")
        validate(decode(read(args.validate)), profile=profile)
        print("Image digest lock is valid.")
        return
    output = location(args.output, new=True)
    parent = output.parent.stat()
    if args.reviewed_upstream is not None:
        require(not built and re.fullmatch(HEX, args.reviewed_sha256 or ""),
                "Reviewed mode needs an independent SHA-256 and no additional images")
        raw = read(args.reviewed_upstream)
        require(hashlib.sha256(raw).hexdigest() == args.reviewed_sha256, "Reviewed lock digest differs")
        images = decode(raw)
        keys(images, upstream(profile))
        for value in images.values():
            pin(value)
        publish(output, parent, raw)
        print("Reviewed upstream pins copied offline. Platform and image availability still require verification.")
        return
    require(args.reviewed_sha256 is None and set(built) == (set() if args.upstream_only else BUILT),
            "Use --upstream-only or supply all three built images")
    sources = decode(read(args.sources))
    keys(sources, upstream(profile), () if args.upstream_only else OPTIONAL_KEYS)
    images = resolve({**sources, **built}, not args.upstream_only, profile=profile)
    publish(output, parent, (json.dumps(images, sort_keys=True, indent=2) + "\n").encode())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        raise SystemExit("Image lock operation stopped. " +
                         (str(error) if isinstance(error, ValueError) else type(error).__name__)) from None
