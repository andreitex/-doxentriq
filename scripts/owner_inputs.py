"""Collect or revalidate a community installation draft. No deployment effects.

Only the trusted caller persists the returned pair. Treat the second dictionary
as secret. The caller must separately check live routes and mount availability.
"""
import base64
from decimal import Decimal
import getpass
import json
import re
import sys
import warnings
from zoneinfo import ZoneInfo


_LIMIT = 3900  # Below Linux canonical terminal line limits, including a newline.
_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_UUID = r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'


def _matches(pattern, text):
    return re.fullmatch(pattern, text, re.ASCII) is not None


def _dns(text):
    return (len(text) <= 253 and '.' in text and text.rsplit('.', 1)[1][0:1].isalpha()
            and all(_matches(_LABEL, label) for label in text.split('.')))


def _origin(text):
    return text.startswith('https://') and _dns(text[8:])


def _canonical_url(value):
    url = value.lower().removesuffix('/')
    return url.removesuffix(':443') if url.count(':') == 2 else url


def _mail(text):
    local, sep, domain = text.partition('@')
    return (sep == '@' and len(text) <= 254 and 0 < len(local) <= 64
            and _matches(r'[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*', local) and _dns(domain))


def _budget(text):
    return (_matches(r'(?:0|[1-9][0-9]{0,6})(?:\.[0-9]{1,6})?', text)
            and 0 < Decimal(text) <= 1_000_000)


def _timezone(text):
    if text == 'UTC':
        return True
    return (len(text) <= 128 and not text.startswith(('localtime', 'posix/', 'right/'))
            and _matches(r'[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)*', text) and ZoneInfo(text).key == text)


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('Repeated field.')
    return result


def _google_account(value):
    # No external-account credentials, alternate domains, token servers or file references.
    required = {'type', 'project_id', 'client_email', 'client_id', 'private_key_id',
                'private_key', 'auth_uri', 'token_uri', 'auth_provider_x509_cert_url',
                'client_x509_cert_url'}
    if (type(value) is not dict or not required <= value.keys() <= required | {'universe_domain'}
            or not all(type(v) is str and v.isascii() for v in value.values())
            or len(json.dumps(value, separators=(',', ':'))) > _LIMIT):
        return False
    project, email = value['project_id'], value['client_email']
    key = value['private_key']
    if not (value['type'] == 'service_account'
            and value.get('universe_domain', 'googleapis.com') == 'googleapis.com'
            and _matches(r'[a-z][a-z0-9-]{4,28}[a-z0-9]', project)
            and _matches(r'[a-z][a-z0-9-]{4,28}[a-z0-9]@' + re.escape(project) + r'\.iam\.gserviceaccount\.com', email)
            and _matches(r'[1-9][0-9]{9,29}', value['client_id'])
            and _matches(r'[a-f0-9]{40}', value['private_key_id'])
            and value['auth_uri'] == 'https://accounts.google.com/o/oauth2/auth'
            and value['token_uri'] == 'https://oauth2.googleapis.com/token'
            and value['auth_provider_x509_cert_url'] == 'https://www.googleapis.com/oauth2/v1/certs'
            and value['client_x509_cert_url'] == 'https://www.googleapis.com/robot/v1/metadata/x509/' + email.replace('@', '%40')
            and _matches('-----BEGIN ' + r'PRIVATE KEY-----\n(?:[a-zA-Z0-9+/=]{1,64}\n)+-----END ' +
                         r'PRIVATE KEY-----\n?', key)):
        return False
    # Structural checks only. The credential has not been used or authenticated.
    body = ''.join(key.splitlines()[1:-1])
    return len(base64.b64decode(body, validate=True)) >= 256


def _line(prompt, hidden):
    if hidden:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            try:
                return getpass.getpass(prompt, stream=sys.stderr)
            except (OSError, getpass.GetPassWarning, UnicodeError):
                raise ValueError('A protected terminal is required for credentials.') from None
    print(prompt, end='', file=sys.stderr, flush=True)
    raw = sys.stdin.readline(_LIMIT + 2)
    if not raw:
        raise EOFError
    if not raw.endswith('\n'):
        raise ValueError('Incomplete terminal input.')
    return raw[:-1]


def _form(quota, saved=None):
    settings, secrets = {}, {}

    def field(name, label, check, *, default='', hidden=False, convert=None, hint=''):
        target = secrets if hidden else settings
        prompt = label + (' [' + default + ']' if default else '') + ': '
        while True:
            if saved is not None:
                value = saved[int(hidden)].get(name)
            else:
                value = _line(prompt, hidden) or default
            try:
                if type(value) is str:
                    if len(value) > _LIMIT or not value.isascii() or not value.isprintable():
                        raise ValueError
                    if saved is None and convert:
                        value = convert(value)
                if check(value):
                    target[name] = value
                    return value
            except (ValueError, KeyError, TypeError, RecursionError, OverflowError, AttributeError, OSError):
                pass
            if saved is not None:
                raise ValueError('Invalid installation field ' + name + '.')
            error = 'Credential format not accepted.' if hidden else 'Invalid entry.'
            print((hint or error) + ' Please try again.', file=sys.stderr, flush=True)

    def optional(test):
        return lambda text: text == '' or test(text)

    def token(text):
        return _matches(r'[!-~]{16,2048}', text)

    def sso_token(text):
        # Keycloak expands environment placeholders while importing a realm.
        return token(text) and '${' not in text

    def identifier(text):
        return _matches(_UUID, text) and text != '00000000-0000-0000-0000-000000000000'

    admin = field('admin_origin', 'Administrative HTTPS URL', _origin, convert=_canonical_url,
                  hint='Use an HTTPS domain without credentials or a path, for example https://admin.example.com.')
    apps = field('apps_base_url', 'Applications HTTPS base URL',
                 lambda v: _origin(v) and len(v[8:]) <= 189 and v != admin and not admin.endswith('.' + v[8:]),
                 convert=_canonical_url, hint='Use a separate HTTPS domain such as https://apps.example.com.')
    identity = 'https://auth.' + apps[8:]
    field('auth_origin', 'Identity HTTPS URL', lambda v: v == identity,
          default=identity, convert=_canonical_url,
          hint='Press Enter to use the reserved identity address shown above.')
    mode = field('certificate_mode', 'Certificate mode (selfsigned/route53/gcloud/cpanel)',
                 lambda v: v in ('selfsigned', 'route53', 'gcloud', 'cpanel'), default='selfsigned')
    if mode == 'selfsigned':
        # The private CA renderer also writes this hostname as the certificate CN.
        if len(admin[8:]) > 64:
            field('admin_origin', 'Administrative HTTPS URL (hostname up to 64 characters)',
                  lambda v: _origin(v) and len(v[8:]) <= 64 and v != apps and not v.endswith('.' + apps[8:]),
                  convert=_canonical_url, hint='Use a shorter administrative domain outside the apps domain.')
        settings['acme_email'] = ''
    else:
        field('acme_email', 'ACME contact email', _mail)
    if mode == 'route53':
        field('aws_access_key_id', 'Route53 access key ID', lambda v: _matches('[A-Z0-9]{20}', v), hidden=True)
        field('aws_secret_access_key', 'Route53 secret access key', lambda v: _matches('[A-Za-z0-9/+=]{40}', v), hidden=True)
        field('aws_region', 'Route53 region', lambda v: _matches(r'[a-z]{2}(?:-[a-z]+){1,3}-[1-9][0-9]?', v), hidden=True)
        field('aws_hosted_zone_id', 'Route53 hosted zone ID', lambda v: _matches('Z[A-Z0-9]{6,31}', v), hidden=True)
    elif mode == 'gcloud':
        field('gcloud_service_account', 'Google DNS service account (hidden compact JSON, one line, max 3900 bytes)',
              _google_account, hidden=True, convert=lambda s: json.loads(s, object_pairs_hook=_unique))
    elif mode == 'cpanel':
        field('cpanel_base_url', 'WHM HTTPS origin (port 2087 or 443)',
              lambda v: _origin(v.removesuffix(':2087')), hidden=True, convert=_canonical_url)
        field('cpanel_username', 'WHM user', lambda v: _matches('[A-Za-z0-9_-]{1,64}', v), hidden=True)
        field('cpanel_token', 'WHM token',
              lambda v: token(v) and not any(c in v for c in ("'", '"', '$', '`', '\\')), hidden=True,
              hint='Use a WHM token without quotes, backticks, dollar signs or backslashes.')

    sso = field('sso', 'SSO providers (none/microsoft/google/both)',
                lambda v: v in ('none', 'microsoft', 'google', 'both'), default='none')
    if sso != 'none':
        settings['sso_scopes'] = 'openid profile email'
    settings.update(microsoft_tenant='', google_domain='')
    if sso in ('microsoft', 'both'):
        field('microsoft_tenant', 'Microsoft tenant UUID', identifier, convert=str.lower)
        field('microsoft_client_id', 'Microsoft client UUID', identifier, convert=str.lower)
        field('microsoft_client_secret', 'Microsoft client secret', sso_token, hidden=True,
              hint='Use a Microsoft client secret without an environment placeholder (${).')
    if sso in ('google', 'both'):
        field('google_domain', 'Google Workspace domain', _dns, convert=str.lower)
        field('google_client_id', 'Google OAuth client ID',
              lambda v: _matches(r'[0-9]{6,30}(?:-[a-z0-9]{8,80})?\.apps\.googleusercontent\.com', v))
        field('google_client_secret', 'Google client secret', sso_token, hidden=True,
              hint='Use a Google client secret without an environment placeholder (${).')
    job = field('job_budget_usd', 'Per-job limit USD', _budget,
                hint='Enter a positive dollar amount up to 1000000, for example 2.50.')
    field('monthly_budget_usd', 'Monthly limit USD', lambda v: _budget(v) and Decimal(v) >= Decimal(job),
          hint='Enter at least the per-job amount, up to 1000000.')
    field('timezone', 'Schedule timezone', _timezone, default='UTC')
    field('app_network_pool', 'Unused private IPv4 pool (/16 to /24)',
          lambda v: type(v) is str and str(quota.app_network_pool(v)) == v)
    field('backup_directory', 'Off-VM backup mount (optional)',
          optional(lambda v: len(v) <= 512 and _matches(
              r'/(?:mnt|media|srv|data|var/backups|backups?)(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,127})+', v)),
          hint='Enter a mounted directory such as /mnt/backups or leave blank.')
    if field('notification_email', 'Notification email (optional)', optional(_mail)):
        field('smtp_host', 'SMTP STARTTLS host', _dns, convert=str.lower)
        field('smtp_port', 'SMTP STARTTLS port', lambda v: type(v) is int and 1 <= v <= 65535,
              default='587', convert=lambda v: int(v) if _matches('[1-9][0-9]{0,4}', v) else None)
        field('smtp_sender', 'SMTP sender email', _mail)
        user = field('smtp_username', 'SMTP username (blank for relay)',
                     lambda v: _matches(r'[!-~]{0,254}', v), hidden=True)
        if user:
            field('smtp_password', 'SMTP password',
                  lambda v: type(v) is str and 0 < len(v) <= 2048 and v == v.strip(), hidden=True,
                  hint='Use 1 to 2048 printable ASCII characters without leading or trailing spaces.')
        else:
            secrets['smtp_password'] = ''
    while True:
        first = field('openai_key', 'OpenAI API key (optional)', optional(token), hidden=True)
        second = field('anthropic_key', 'Anthropic API key (optional)', optional(token), hidden=True)
        if first or second:
            break
        if saved is not None:
            raise ValueError('At least one model API key is required.')
        print('Enter at least one model API key.', file=sys.stderr, flush=True)
    if saved is not None and (settings, secrets) != saved:
        raise ValueError('Unexpected or missing installation fields.')
    return settings, secrets


def collect(quota):
    """Prompt on a terminal only. Keep credentials out of stdout and error messages."""
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError('An interactive terminal is required.')
    return _form(quota)


def validate(settings, secrets, quota):
    """Recheck exact JSON types, choices and conditional fields without prompting."""
    if type(settings) is not dict or type(secrets) is not dict:
        raise ValueError('Expected settings and credentials.')
    _form(quota, (settings, secrets))
