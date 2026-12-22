"""Inactive ACME input contract for the existing authenticated company parent.

This module validates data; it does not authenticate a signature, create an
authorization, run Lego or accept an administrator's arbitrary image/path. The
future producer must call derive only inside its held company-source and render
input scope, bind the result to its versioned action and independently verify
the native profile. The current guarded renewal entry remains refused.
"""
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

COMPOSE_SHA256='423727467a187dfc7f5e882862e8d58d7bf05705834cfb4c193bd5385b38645e'
SCOPE='COMPANY_ACME_INPUTS_V1'
PROVIDERS=('route53','gcloud','cpanel')
ORIGINS=('admin_origin','apps_base_url','auth_origin')
DNS_ENV='secrets/dns.env'
GOOGLE_KEY='secrets/dns/gcloud.json'
PHASES={'initial-issuance':'bridge','renewal':'autosoft_outbound'}
PROFILE=dict(user='10001:10001',memoryBytes=268435456,nanoCpus=1000000000,pidsLimit=64,
    readOnlyRootfs=True,noNewPrivileges=True,capabilities=[],publishedPorts=[],restartPolicy='no',
    tmpfsBytes=134217728,pullAllowed=False,buildAllowed=False,
    daemonSocketAllowed=False,automaticRetryAllowed=False,maximumSeconds=600,diagnosticBytes=1048576)


def require(value):
    if not value:raise ValueError('Unqualified or mismatched company ACME input contract')


def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(value):require(type(value)is str and re.fullmatch('[a-f0-9]{64}',value));return value
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
def pairs(rows):
    result={}
    for key,value in rows:require(key not in result);result[key]=value
    return result

def reference(value):
    # Same Docker Hub canonicalization used by the existing infrastructure
    # policy; preserve repository and immutable digest, never just the digest.
    require(type(value)is str and re.fullmatch('[a-z0-9._:/-]+@sha256:[a-f0-9]{64}',value))
    repository,digest_=value.split('@');parts=repository.split('/')
    require(all(p and p not in('.','..')for p in parts))
    if len(parts)>1 and('.'in parts[0]or':'in parts[0]or parts[0]=='localhost'):registry,parts=parts[0],parts[1:]
    else:registry='docker.io'
    require(not any(':'in p for p in parts))
    if registry=='docker.io'and len(parts)==1:parts=['library',*parts]
    return registry+'/'+('/'.join(parts))+'@'+digest_

def network_projection(value):
    keys=('Id','Name','Scope','Driver','Internal','Attachable','Ingress','EnableIPv6','IPAM','Options','Labels','Containers')
    require(type(value)is dict)
    result={name:value[name]for name in keys}
    # Docker represents an empty default-bridge label map as null on some
    # supported engines. This one absent-map normalization grants no label.
    if result['Labels']is None:result['Labels']={}
    return result


def pin(raw,maximum):
    require(type(raw)is bytes and 0<len(raw)<=maximum)
    return dict(bytes=len(raw),sha256=sha(raw))


def configuration(cfg):
    require(type(cfg)is dict and cfg.get('certificate_mode')in PROVIDERS)
    email=cfg.get('acme_email');require(type(email)is str and len(email)<=254 and re.fullmatch(r'[A-Za-z0-9.!#$%&\x27*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+',email))
    hosts=[];origins={}
    for name in ORIGINS:
        value=cfg.get(name);require(type(value)is str and len(value)<=2048 and value.isascii())
        parsed=urlsplit(value);host=parsed.hostname
        require(parsed.scheme=='https'and parsed.port in(None,443)and not parsed.username and not parsed.password
            and parsed.path in('','/')and not parsed.query and not parsed.fragment and host
            and re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?',host))
        require(all(0<len(label)<=63 and not label.startswith('-')and not label.endswith('-')for label in host.split('.')))
        require('.'in host and not host.rsplit('.',1)[1].isdigit())
        try:ipaddress.ip_address(host)
        except ValueError:pass
        else:raise ValueError('Public ACME requires DNS identifiers, not IP address origins')
        hosts.append(host);origins[name]=value
    require(len(set(hosts))==3)
    require(len('*.'+hosts[1])<=253)
    return dict(provider=cfg['certificate_mode'],email=email,origins=origins,domains=hosts+['*.'+hosts[1]])


def network(phase,observation):
    """Admit an observed bridge, never an implicit name-only Docker default.

    The producer projects these fields from a bounded native inspection and
    rechecks its complete original inspection before and after the operation.
    Initial issuance is alone on Docker's existing default bridge. Renewal
    instead requires the retained platform outbound bridge's independently
    bound identity. Neither phase may choose the other's network.
    """
    require(phase in PHASES and type(observation)is dict and set(observation)=={
        'Id','Name','Scope','Driver','Internal','Attachable','Ingress','EnableIPv6','IPAM','Options','Labels','Containers'})
    digest(observation['Id'])
    require(observation['Name']==PHASES[phase] and observation['Scope']=='local' and observation['Driver']=='bridge')
    require(all(observation[k] is False for k in ('Internal','Attachable','Ingress','EnableIPv6')))
    require(type(observation['Containers'])is dict and len(observation['Containers'])<=64)
    for cid,item in observation['Containers'].items():
        digest(cid);require(type(item)is dict and len(canonical(item))<=8192)
    ipam=observation['IPAM'];require(type(ipam)is dict and set(ipam)=={'Driver','Options','Config'}
        and ipam['Driver']=='default' and ipam['Options'] in(None,{}) and type(ipam['Config'])is list and len(ipam['Config'])==1)
    row=ipam['Config'][0];require(type(row)is dict and set(row)=={'Subnet','Gateway'})
    subnet=ipaddress.ip_network(row['Subnet']);gateway=ipaddress.ip_address(row['Gateway'])
    require(subnet.version==4 and any(subnet.subnet_of(ipaddress.ip_network(pool))for pool in('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
        and gateway in subnet and gateway not in (subnet.network_address,subnet.broadcast_address))
    options=observation['Options'];require(type(options)is dict and len(canonical(options))<=4096)
    labels=observation['Labels'];require(type(labels)is dict and all(type(k)is str and type(v)is str for k,v in labels.items()))
    if phase=='initial-issuance':
        require(not observation['Containers'] and not labels and options.get('com.docker.network.bridge.default_bridge')=='true')
        require(set(options)<=set(('com.docker.network.bridge.default_bridge','com.docker.network.bridge.enable_icc',
            'com.docker.network.bridge.enable_ip_masquerade','com.docker.network.bridge.host_binding_ipv4',
            'com.docker.network.bridge.name','com.docker.network.driver.mtu')))
        require(options.get('com.docker.network.bridge.name')=='docker0'
            and options.get('com.docker.network.bridge.enable_ip_masquerade')=='true'
            and options.get('com.docker.network.bridge.enable_icc') in ('true','false'))
    else:
        require(options.get('com.docker.network.bridge.default_bridge')not in('true',True)
            and labels.get('com.docker.compose.project')=='autosoft'
            and labels.get('com.docker.compose.network')=='outbound')
    raw=canonical(observation);require(len(raw)<=32768)
    return dict(name=PHASES[phase],id=observation['Id'],configurationSha256=sha(raw))


def validate(value):
    require(type(value)is dict and set(value)=={'schemaVersion','scope','phase','source','configuration','image','dnsInputs','network','profile',
        'authorizationIssued','nativeProfileQualified','producerActionBound'})
    require(type(value['schemaVersion'])is int and value['schemaVersion']==1 and value['scope']==SCOPE)
    require(all(value[name]is False for name in('authorizationIssued','nativeProfileQualified','producerActionBound')))
    source=value['source'];require(type(source)is dict and set(source)=={'releaseSha256','compose','images','installation'})
    digest(source['releaseSha256'])
    for name,maximum in(('compose',131072),('images',1048576),('installation',65536)):
        item=source[name];require(type(item)is dict and set(item)=={'bytes','sha256'}and type(item['bytes'])is int and 0<item['bytes']<=maximum);digest(item['sha256'])
    require(source['compose']['sha256']==COMPOSE_SHA256)
    cfg=value['configuration'];require(type(cfg)is dict and set(cfg)=={'provider','email','origins','domains'}and type(cfg['origins'])is dict and set(cfg['origins'])==set(ORIGINS))
    require(cfg==configuration(dict(cfg['origins'],certificate_mode=cfg['provider'],acme_email=cfg['email'])))
    image=value['image'];require(type(image)is dict and set(image)=={'reference','id','configSha256'})
    require(type(image['reference'])is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}',image['reference']))
    require(type(image['id'])is str and re.fullmatch('sha256:[a-f0-9]{64}',image['id']));digest(image['configSha256'])
    expected=[DNS_ENV]+([GOOGLE_KEY]if cfg['provider']=='gcloud'else[])
    rows=value['dnsInputs'];require(type(rows)is list and len(rows)==len(expected))
    for row,name in zip(rows,expected):
        require(type(row)is dict and set(row)=={'path','bytes','sha256','mode','uid','gid'}and row['path']==name
            and type(row['bytes'])is int and 0<row['bytes']<=(1048576 if name==GOOGLE_KEY else 16384)
            and all(type(row[k])is int for k in('mode','uid','gid'))and(row['mode'],row['uid'],row['gid'])==(0o600,0,0));digest(row['sha256'])
    require(value['phase'] in PHASES)
    observed=value['network'];require(type(observed)is dict and set(observed)=={'name','id','configurationSha256'}
        and observed['name']==PHASES[value['phase']]);digest(observed['id']);digest(observed['configurationSha256'])
    require(type(value['profile'])is dict and canonical(value['profile'])==canonical(PROFILE))
    require(len(canonical(value))<=16384);return value


def derive(*,release_sha256,signed_files,signed_configs,installation_raw,dns_records,image_observation,phase,network_observation):
    """Project already-held inputs; returned data deliberately grants no effect."""
    require(type(signed_files)is dict and type(signed_configs)is dict)
    compose=signed_files['deploy/compose.yaml'];images_raw=signed_configs['images.lock.json']
    source=dict(releaseSha256=digest(release_sha256),compose=pin(compose,131072),images=pin(images_raw,1048576),installation=pin(installation_raw,65536))
    require(source['compose']['sha256']==COMPOSE_SHA256)
    images=json.loads(images_raw,object_pairs_hook=pairs);cfg=json.loads(installation_raw,object_pairs_hook=pairs);config=configuration(cfg)
    ref=images['lego'];observation=image_observation
    require(type(observation)is dict and set(observation)=={'Id','Os','Architecture','RepoDigests','Config'}
        and observation['Os']=='linux'and observation['Architecture']=='amd64'and type(observation['RepoDigests'])is list
        and reference(ref)in[reference(v)for v in observation['RepoDigests']]and type(observation['Config'])is dict)
    config_raw=canonical(observation['Config']);require(len(config_raw)<=1048576)
    value=dict(schemaVersion=1,scope=SCOPE,phase=phase,source=source,configuration=config,image=dict(reference=ref,id=observation['Id'],configSha256=sha(config_raw)),
        dnsInputs=json.loads(canonical(dns_records)),network=network(phase,network_observation),profile=json.loads(canonical(PROFILE)),
        authorizationIssued=False,nativeProfileQualified=False,producerActionBound=False)
    return validate(value)


def decode(raw):
    require(type(raw)is bytes and 0<len(raw)<=16384)
    value=json.loads(raw,object_pairs_hook=pairs);require(canonical(value)==raw);return validate(value)
