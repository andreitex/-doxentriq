"""Authenticated, read-only readiness checks for the three private data services.

Bind only within owner_services.local_services under its exclusive installation
lock. No business records, test tables, keys, messages or queues are needed.
"""
import base64
import ipaddress
import os
import re
import socket
import ssl
import struct
import subprocess
import time


_PORT = {'mysql': 3306, 'redis': 6379, 'rabbitmq': 5671}
_PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
_LIMIT = 300
_RECHECK = 15
_ROOT_QUERY = """
SELECT @@GLOBAL.require_secure_transport, @@GLOBAL.default_table_encryption,
       @@GLOBAL.table_encryption_privilege_check, @@GLOBAL.innodb_redo_log_encrypt,
       @@GLOBAL.innodb_undo_log_encrypt, @@GLOBAL.binlog_encryption, @@GLOBAL.log_bin;
SELECT COUNT(*) FROM information_schema.SCHEMATA
 WHERE SCHEMA_NAME IN ('platform','keycloak') AND DEFAULT_ENCRYPTION='YES';
SELECT COUNT(*) FROM information_schema.INNODB_TABLESPACES
 WHERE NAME='mysql' AND ENCRYPTION='Y';
SELECT COUNT(*) FROM performance_schema.keyring_component_status
 WHERE (STATUS_KEY='Component_status' AND STATUS_VALUE='Active')
    OR (STATUS_KEY='Data_file' AND STATUS_VALUE='/var/lib/mysql-keyring/keyring');
SELECT COUNT(*) FROM mysql.user
 WHERE User='platform' AND Host='%' AND ssl_type='ANY';
"""
_SESSION_QUERY = "SELECT CURRENT_USER(), DATABASE(); SHOW SESSION STATUS LIKE 'Ssl_version';"


def _require(ok):
    if not ok:
        raise ValueError


def _left(deadline, maximum):
    remaining = deadline - time.monotonic()
    _require(remaining > 0)
    return min(remaining, maximum)


def _inputs(path, vault, projection, role):
    directory = os.O_DIRECTORY | os.O_RDONLY
    name = 'mysql-platform' if role == 'mysql' else role + '-password'
    with vault._directory(path) as (_, fd):
        with projection._open(fd, 'tls', directory, vault._mount) as tls:
            projection._identity(os.fstat(tls), True, 0, 0o700)
            ca = projection._read(tls, 'ca.crt', 0, 0o644, vault._mount)
            if role == 'mysql':
                with projection._open(tls, 'mysql', directory, vault._mount) as mounted:
                    projection._identity(os.fstat(mounted), True, 999, 0o700)
                    _require(projection._read(mounted, 'ca.crt', 999, 0o644, vault._mount) == ca)
        with projection._open(fd, 'secrets', directory, vault._mount) as secrets:
            projection._identity(os.fstat(secrets), True, 0, 0o700)
            with projection._open(secrets, 'platform', directory, vault._mount) as platform:
                projection._identity(os.fstat(platform), True, 10001, 0o700)
                password = projection._read(platform, name, 10001, 0o600, vault._mount)
    # Only the generated 32-byte service tokens. Never reuse owner or provider inputs.
    _require(re.fullmatch(rb'[A-Za-z0-9_-]{43}', password)
             and base64.urlsafe_b64encode(base64.urlsafe_b64decode(password + b'=')) == password + b'=')
    _require(0 < len(ca) <= 16384)
    return ca, password


def _connect(ip, role, deadline, verify):
    address = ipaddress.IPv4Address(ip)
    _require(str(address) == ip and any(address in net for net in _PRIVATE))
    recheck = time.monotonic() + _RECHECK
    while True:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(_left(deadline, 5))
            sock.connect((ip, _PORT[role]))
            return sock
        except (ConnectionRefusedError, TimeoutError):
            # Only retry a missing TCP listener. Never repeat an authentication.
            sock.close()
            time.sleep(_left(deadline, 2))
            if time.monotonic() >= recheck:
                verify()
                recheck = time.monotonic() + _RECHECK
        except BaseException:
            sock.close()
            raise


class _Wire:
    def __init__(self, sock, deadline):
        self.socket = sock
        self.deadline = deadline

    def send(self, data):
        self.socket.settimeout(_left(self.deadline, 8))
        self.socket.sendall(data)

    def receive(self, size):
        _require(0 <= size <= 131072)
        result = bytearray()
        while len(result) < size:
            self.socket.settimeout(_left(self.deadline, 8))
            part = self.socket.recv(size - len(result))
            _require(part)
            result.extend(part)
        return bytes(result)


def _redis(wire, password):
    def call(*args):
        wire.send(b'*%d\r\n' % len(args) + b''.join(b'$%d\r\n' % len(a) + a + b'\r\n' for a in args))
        line = bytearray()
        while not line.endswith(b'\r\n'):
            _require(len(line) < 512)
            line.extend(wire.receive(1))
        return line[:-2]

    _require(call(b'PING').startswith(b'-NOAUTH '))
    _require(call(b'AUTH', b'platform', password) == b'+OK')
    _require(call(b'PING') == b'+PONG')
    # Redis 8.12.2 registers Vector Sets inside the pinned server binary.
    # Reject any change, including optional modules loaded by the image
    # entrypoint, without granting MODULE access or logging server metadata.
    builtin = (b'# Modules\r\nmodule:name=vectorset,ver=1,api=1,filters=0,usedby=[],using=[],'
               b'options=[handle-io-errors|handle-repl-async-load]\r\n')
    _require(call(b'INFO', b'modules') == b'$%d' % len(builtin))
    _require(wire.receive(len(builtin) + 2) == builtin + b'\r\n')


def _rabbitmq(wire, password):
    # AMQP 0-9-1 connection methods only. Open the protected vhost and close cleanly.
    def send(method, data):
        body = struct.pack('!HH', 10, method) + data
        wire.send(struct.pack('!BHI', 1, 0, len(body)) + body + b'\xce')

    def expect(method):
        kind, channel, size = struct.unpack('!BHI', wire.receive(7))
        _require(kind == 1 and channel == 0 and size >= 4)
        body = wire.receive(size)
        _require(wire.receive(1) == b'\xce' and body[:4] == struct.pack('!HH', 10, method))
        return body[4:]

    wire.send(b'AMQP\x00\x00\x09\x01')
    start = expect(10)
    offset = 6 + struct.unpack('!I', start[2:6])[0]
    end = offset + 4 + struct.unpack('!I', start[offset:offset+4])[0]
    _require(end <= len(start))
    methods = start[offset+4:end].split()
    _require(b'PLAIN' in methods and b'ANONYMOUS' not in methods)
    auth = b'\0platform\0' + password
    send(11, b'\0'*4 + b'\x05PLAIN' + struct.pack('!I', len(auth)) + auth + b'\x05en_US')
    channels, size, heartbeat = struct.unpack('!HIH', expect(30))
    _require(not size or size >= 4096)
    send(31, struct.pack('!HIH', min(64, channels or 64), min(131072, size or 131072), heartbeat))
    send(40, b'\x08platform\0\0')
    expect(41)
    send(50, struct.pack('!H', 200) + b'\x06normal' + b'\0'*4)
    expect(51)


def _mysql(cid, password, engine, runtime, fd, verify, deadline):
    # Use the approved image's mysql client. Only the local socket can read
    # privileged encryption metadata. Require the platform login over verified TLS.
    def query(options, sql, prompt=False):
        verify()
        until = time.monotonic() + _left(deadline, 25)
        command = [*runtime._DOCKER, 'exec', *(['-i'] if prompt else []), cid, 'mysql', *options,
                   '--batch', '--skip-column-names', '--connect-timeout=8', '--execute=' + sql]
        source = subprocess.DEVNULL
        if prompt:
            # One short line fits a fresh pipe. No password in argv, env or files.
            source, writer = os.pipe()
            try:
                with os.fdopen(writer, 'wb') as stream:
                    _require(stream.write(password + b'\n') == 44)
            except BaseException:
                os.close(source)
                raise
        try:
            proc = subprocess.Popen(command, shell=False, env=engine.ENV, cwd='/', pass_fds=(fd,),
                                    stdin=source, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    bufsize=0, start_new_session=True)
        finally:
            if prompt:
                os.close(source)
        return runtime._output(proc, 1024, until).splitlines()

    rows = query(['--no-defaults', '--protocol=TCP', '--host=mysql', '--port=3306',
                  '--ssl-mode=VERIFY_IDENTITY', '--ssl-ca=/etc/autosoft/tls/ca.crt',
                  '--user=platform', '--database=platform', '--password'], _SESSION_QUERY, True)
    _require(len(rows) == 2 and rows[0] == b'platform@%\tplatform'
             and rows[1] in (b'Ssl_version\tTLSv1.2', b'Ssl_version\tTLSv1.3'))
    _require(query(['--defaults-extra-file=/run/secrets/client.cnf'], _ROOT_QUERY)
             == [b'1\t1\t1\t1\t1\t1\t1', b'2', b'1', b'2', b'1'])


def bind(path, vault, projection, client, host, engine, inventory, guard, *, runtime):
    """Return probe(role, cid) using the same verified client and release guard as the caller."""
    def probe(role, cid):
        try:
            _require(type(role) is str and role in _PORT and type(cid) is str
                     and re.fullmatch('[a-f0-9]{64}', cid) and cid != '0'*64)
            deadline = time.monotonic() + _LIMIT
            fd = host.lock_fd
            proof = inventory.daemon()
            ip = client.check(role, cid, running=True)

            def authorize():
                _require(guard() is None and host.state['proposal']['data_dir'] == str(path.parent)
                         and type(fd) is int and fd > 2 and host.lock_fd == fd
                         and os.path.samestat(os.fstat(fd), engine.HOST.lstat())
                         and client.check(role, cid, running=True) == ip and inventory.daemon() == proof)
                _left(deadline, 1)

            authorize()
            ca, password = _inputs(path, vault, projection, role)

            def verify():
                authorize()
                _require(_inputs(path, vault, projection, role) == (ca, password))

            if role == 'mysql':
                # The image's temporary initialization server disables TCP.
                with _connect(ip, role, deadline, verify):
                    pass
                _mysql(cid, password, engine, runtime, fd, verify, deadline)
            else:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.hostname_checks_common_name = False
                context.load_verify_locations(cadata=ca.decode('ascii'))
                with _connect(ip, role, deadline, verify) as sock:
                    sock.settimeout(_left(deadline, 8))
                    with context.wrap_socket(sock, server_hostname=role) as secure:
                        wire = _Wire(secure, time.monotonic() + _left(deadline, 25))
                        (_redis if role == 'redis' else _rabbitmq)(wire, password)
            verify()
            return None
        except Exception:
            pass
        raise ValueError('Authenticated service readiness failed. Preserve the service data for IT inspection.')

    return probe
