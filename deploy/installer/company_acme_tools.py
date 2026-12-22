"""Project ACME storage tools from the existing authenticated prerequisite input.

The guided company producer supplies independent profile/snapshot/backend pins.
No installed-tool observation, request field, or self-declared digest grants
authority. This projection does not qualify the image, filesystem or lifecycle.
"""
import hashlib
import json
import re

SCOPE='COMPANY_ACME_PREREQUISITE_TOOLS_V1'
ROLES={
    'mount':('/usr/bin/mount','util-linux-core',0o4755),
    'umount':('/usr/bin/umount','util-linux-core',0o4755),
    'losetup':('/usr/sbin/losetup','util-linux-core',0o755),
    'mkfs.xfs':('/usr/sbin/mkfs.xfs','xfsprogs',0o755),
}
EVIDENCE={'metadataReportSha256','solverReportSha256','qualificationReportSha256',
    'advisoryReportSha256','licenseReportSha256','scriptletReportSha256','payloadInventorySha256',
    'metadataRetrievedAt','qualifiedAt','validUntil'}

def require(value):
    if not value:raise ValueError('Authenticated ACME storage tools are unavailable; ask IT for a qualified company package')

def canonical(value):return(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pin(value):require(type(value)is str and re.fullmatch('[a-f0-9]{64}',value)and value!='0'*64)

def validate(value,*,now=None):
    require(type(value)is dict and set(value)=={'schemaVersion','scope','platform','profileSha256','snapshotSha256',
        'backendSha256','evidence','tools','nativeProfileQualified','packageActionsAuthorized'})
    require(type(value['schemaVersion'])is int and value['schemaVersion']==1 and value['scope']==SCOPE
        and value['nativeProfileQualified']is False and value['packageActionsAuthorized']is False)
    require(type(value['platform'])is dict and set(value['platform'])=={'osId','versionId','architecture'}
        and value['platform']['osId']=='rocky'and value['platform']['architecture']=='x86_64'
        and type(value['platform']['versionId'])is str
        and re.fullmatch(r'(?:9\.(?:[4-9]|[1-9][0-9])|10\.[1-9][0-9]?)',value['platform']['versionId']))
    for key in ('profileSha256','snapshotSha256','backendSha256'):pin(value[key])
    evidence=value['evidence'];require(type(evidence)is dict and set(evidence)==EVIDENCE)
    for key in EVIDENCE-{'metadataRetrievedAt','qualifiedAt','validUntil'}:pin(evidence[key])
    for key in ('metadataRetrievedAt','qualifiedAt','validUntil'):require(type(evidence[key])is int and evidence[key]>0)
    require(evidence['metadataRetrievedAt']<=evidence['qualifiedAt']<evidence['validUntil']
        and evidence['validUntil']-evidence['qualifiedAt']<=86400)
    if now is not None:
        require(type(now)is int and evidence['qualifiedAt']<=now<evidence['validUntil']
            and now-evidence['metadataRetrievedAt']<=86400)
    tools=value['tools'];require(type(tools)is dict and set(tools)==set(ROLES))
    for role,(path,owner,mode)in ROLES.items():
        row=tools[role];require(type(row)is dict and set(row)=={'path','bytes','sha256','mode','package'}
            and row['path']==path and type(row['bytes'])is int and 0<row['bytes']<=128*1024**2
            and type(row['mode'])is int and row['mode']==mode)
        pin(row['sha256']);package=row['package']
        require(type(package)is dict and set(package)=={'name','epoch','version','release','architecture'}
            and package['name']==owner and package['architecture']=='x86_64'
            and type(package['epoch'])is int and 0<=package['epoch']<=2**31-1)
        for key in ('version','release'):
            require(type(package[key])is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9.+_~^%-]{0,127}',package[key]))
    require(len(canonical(value))<=8192);return value

def prepare(inputs,*,prerequisites,runtime,external_inputs,backend_sha256,now):
    """Use the producer's existing full no-op validation, not a second authority."""
    if inputs is None:return None
    require(type(inputs)is dict and set(inputs)=={'profile','snapshot','expected_profile_sha256',
        'expected_snapshot_sha256','expected_platform'})
    metadata=external_inputs.prepare(inputs['profile'],inputs['snapshot'],
        expected_profile_sha256=inputs['expected_profile_sha256'],expected_snapshot_sha256=inputs['expected_snapshot_sha256'],
        expected_platform=inputs['expected_platform'],expected_backend_sha256=backend_sha256,
        prerequisites=prerequisites,runtime=runtime,now=now)
    bound=external_inputs.bind_bytes(metadata,inputs['profile'],inputs['snapshot'],
        expected_backend_sha256=backend_sha256,prerequisites=prerequisites,runtime=runtime,now=now)
    profile=runtime.thaw(bound['profileBinding']['profile']);rows={row['path']:row for row in profile['finalTools']}
    if not all(path in rows for path,owner,mode in ROLES.values()):return None
    require(profile['schemaVersion']==3)
    result=dict(schemaVersion=1,scope=SCOPE,platform=profile['platform'],profileSha256=metadata['profile']['sha256'],
        snapshotSha256=metadata['snapshot']['sha256'],backendSha256=backend_sha256,evidence=profile['evidence'],
        tools={role:rows[path]for role,(path,owner,mode)in ROLES.items()},
        nativeProfileQualified=False,packageActionsAuthorized=False)
    return validate(result,now=now)
