"""Finite Lego v5.5.2 action grammar and no-replay orchestration.

The authenticated render/renewal entry supplies the company-owned filesystem
and native adapters. This module is not a request-driven command runner. Image,
tool and bounded-storage admission must finish before the first durable intent;
portable tests do not qualify those native adapters or issue ACME authority.
"""
import hashlib
import json
import re

SOURCE_COMMIT='452dc82113609488fb680acf8fc72712b1794f8d'
SERVER='https://acme-v02.api.letsencrypt.org/directory'
ENV_KEYS={
    'route53':{'AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_REGION','AWS_HOSTED_ZONE_ID'},
    'gcloud':{'GCE_PROJECT','GCE_SERVICE_ACCOUNT_FILE'},
    'cpanel':{'CPANEL_MODE','CPANEL_BASE_URL','CPANEL_USERNAME','CPANEL_TOKEN'},
}
MAX_STATE_BYTES=32*1024**2
MAX_STATE_FILES=256
BACKING_BYTES=512*1024**2


def require(value):
    if not value:raise ValueError('ACME operation is unconfirmed; preserve its evidence and do not retry')


def canonical(v):return(json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
def sha(raw):return hashlib.sha256(raw).hexdigest()


def credentials(provider,raw):
    """Accept only the existing questionnaire's literal provider keys.

    In particular LEGO_* hook/config/CA overrides and SDK file/metadata/role
    fallbacks cannot enter the container through an arbitrary dotenv file.
    Returned values stay in memory; receipts contain only the original pin.
    """
    require(provider in ENV_KEYS and type(raw)is bytes and 0<len(raw)<=16384)
    text=raw.decode('ascii');require(text.endswith('\n'));result={}
    for line in text.splitlines():
        match=re.fullmatch(r"([A-Z][A-Z0-9_]*)='([^'\x00-\x1f\x7f]*)'",line)
        require(match is not None);key,value=match.groups()
        require(key in ENV_KEYS[provider] and key not in result and value
            and not any(c in value for c in('$','`','\\','"')))
        result[key]=value
    require(set(result)==ENV_KEYS[provider])
    if provider=='gcloud':require(result['GCE_SERVICE_ACCOUNT_FILE']=='/run/secrets/gcloud.json')
    if provider=='cpanel':
        from urllib.parse import urlsplit
        parsed=urlsplit(result['CPANEL_BASE_URL'])
        require(result['CPANEL_MODE']=='whm' and parsed.scheme=='https' and parsed.hostname
            and not parsed.username and not parsed.password and not parsed.fragment)
    return result


def arguments(contract):
    config=contract['configuration'];phase=contract['phase']
    require(phase in('initial-issuance','renewal'))
    # Exact command-scoped flags are declared by v5.5.2 CreateRunFlags. There
    # is no hook, alternative CA, disabled verification or caller argv escape.
    argv=['run','--path','/acme','--env-file','/run/secrets/dns.env','--email',config['email'],
        '--server',SERVER,'--accept-tos','--dns',config['provider'],'--renew-days','30']
    if phase=='renewal':argv+=['--reuse-key','--no-random-sleep']
    for domain in config['domains']:argv+=['--domains',domain]
    return argv


def action(contract,*,parent_action,operation):
    require(re.fullmatch('[a-f0-9]{64}',parent_action) and re.fullmatch('[a-f0-9]{32}',operation))
    return sha(canonical(dict(scope='COMPANY_ACME_EFFECT_V1',phase=contract['phase'],inputSha256=sha(canonical(contract)),
        parentActionSha256=parent_action,operationId=operation,commandSha256=sha(canonical(arguments(contract))))))


def state(files,contract,*,prior_key=None):
    """Validate inert captured output; no package, account or hook is executed."""
    require(type(files)is dict and 3<=len(files)<=MAX_STATE_FILES)
    total=0;rows=[]
    for name,raw in sorted(files.items()):
        require(type(name)is str and 0<len(name)<=512 and name.isascii()
            and re.fullmatch(r'[A-Za-z0-9_@./-]+',name) and name.split('/')[0]in('accounts','certificates','archives')
            and all(part not in('','.','..')for part in name.split('/'))
            and type(raw)is bytes and 0<len(raw)<=1048576)
        total+=len(raw);require(total<=MAX_STATE_BYTES)
        rows.append(dict(path=name,bytes=len(raw),sha256=sha(raw)))
    primary=contract['configuration']['domains'][0];base='certificates/'+primary
    require(all(base+suffix in files for suffix in('.key','.crt','.json')))
    key,crt=files[base+'.key'],files[base+'.crt']
    if contract['phase']=='renewal':require(type(prior_key)is bytes and key==prior_key)
    else:require(prior_key is None)
    return dict(files=rows,totalBytes=total,sha256=sha(canonical(rows))),crt,key


def run(contract,*,authority,io,commands,verify_certificate,parent_action,operation,prior_key=None):
    """One company-wired effect, retaining ambiguous outcomes without replay.

    io.admit verifies unused durable operation, captured inputs, capacity and
    storage/tool qualification. commands.admit independently verifies exact
    image/network/profile before any operation-owned state is created.
    After start intent even a lost CLI response can mean a real DNS operation.
    No automatic second create/start/issuance or generic cleanup is performed.
    """
    authority.validate(contract)
    effect=action(contract,parent_action=parent_action,operation=operation)
    io.admit(contract,effect);commands.admit(contract,effect)
    identifier=None;started=False;phase='admitted'
    try:
        io.record('intent.json',dict(actionSha256=effect,phase=contract['phase'],inputSha256=sha(canonical(contract)),
            externalActionMayHaveOccurred=False,automaticRetryAllowed=False))
        phase='storage';storage=io.prepare_storage(BACKING_BYTES)
        io.check();commands.check()
        phase='create';io.record('create-intent.json',dict(actionSha256=effect))
        identifier=commands.create(contract,storage,effect)
        require(type(identifier)is str and re.fullmatch('[a-f0-9]{64}',identifier))
        commands.inspect(identifier,contract,storage,effect,state='created')
        io.record('created.json',dict(containerId=identifier,actionSha256=effect))
        phase='start';io.check();commands.check()
        io.record('start-intent.json',dict(containerId=identifier,actionSha256=effect,externalActionMayHaveOccurred=True))
        started=True;commands.start_once(identifier,maximum_seconds=contract['profile']['maximumSeconds'])
        commands.inspect(identifier,contract,storage,effect,state='exited-successfully')
        phase='capture';files=io.capture_state(MAX_STATE_FILES,MAX_STATE_BYTES)
        census,certificate,key=state(files,contract,prior_key=prior_key)
        trust=io.trust_bytes()
        proof=verify_certificate(certificate,key,trust,contract['configuration']['domains'],existing_key=prior_key)
        require(proof['offlineChainVerified']is True and proof['keyMatches']is True and proof['liveEndpointVerified']is False
            and proof['certificateSha256']==sha(certificate)and proof['keySha256']==sha(key)
            and proof['trustSha256']==sha(trust)and proof['domains']==contract['configuration']['domains']
            and proof['keyRetained']is(prior_key is not None))
        io.check();commands.check();io.record('verified-output.json',dict(state=census,certificate=proof))
        phase='close';commands.remove_stopped(identifier,contract,storage,effect)
        io.close_storage(storage);commands.check();io.check()
        # Initial issuance writes into an absent, not-yet-served pair. Renewal
        # retains the old key and delegates certificate-only atomic publication
        # to the existing protected boot-binding refresh/lock protocol.
        phase='publish';io.publish(certificate,key,proof,contract)
        result=dict(status='ACME_OUTPUT_VERIFIED',phase=contract['phase'],actionSha256=effect,containerId=identifier,
            inputSha256=sha(canonical(contract)),stateSha256=census['sha256'],certificate=proof,
            nativeResourcesClosed=True,externalActionMayHaveOccurred=True,liveEndpointVerified=False)
        io.record('complete.json',result);return result
    except BaseException:
        # A known container can be stopped only by the adapter's independently
        # checked exact-ID/profile bounded abort. Failure to reconcile remains
        # recorded; storage and partial outputs are never silently removed.
        stopped=False
        if identifier is not None and started:
            try:stopped=commands.stop_owned_on_failure(identifier,contract,effect)is True
            except BaseException:pass
        try:io.record('uncertain.json',dict(actionSha256=effect,failedPhase=phase,containerId=identifier,
            externalActionMayHaveOccurred=started,knownContainerStopped=stopped,automaticRetryAllowed=False))
        except BaseException:pass
        raise
