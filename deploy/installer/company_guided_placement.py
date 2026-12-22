"""Build a pre-Python delivery placer from the original closed guided package.

The company authenticates this new entry independently. Its embedded package
pins do not make initial executing code trustworthy. This producer grants no
installation or package eligibility authority and performs no host effects.
"""
import hashlib
import re

MAX_ENTRY=40*1024


def require(value,reason):
    if not value:raise ValueError(reason)


def build(template,lock,records,*,intake):
    """The authenticated company producer supplies the original intake module."""
    require(type(template)is bytes and 0<len(template)<=24*1024,'placement-template-size')
    require(type(lock)is bytes and 0<len(lock)<=32*1024,'placement-lock-size')
    require(type(records)is dict,'placement-exact-package-required')
    foundation=None
    if set(records)!=set(intake.FILES)|{'guided-delivery.txt'}:
        require(set(intake.FILES)|{'guided-delivery.txt'}<=set(records),'placement-exact-package-required')
        additions=set(records)-set(intake.FILES)-{'guided-delivery.txt'}
        require(len(additions)==2 and all(re.fullmatch(r'prerequisites/[a-f0-9]{64}\.(?:profile|rpmdb)\.json',name)is not None for name in additions),'placement-exact-package-required')
        raw=records['company_install.py']
        require(type(raw)is bytes and 0<len(raw)<=intake.FILES['company_install.py'],'placement-foundation-size')
        foundation=intake.foundation_delivery_data(raw)
    limits,extra=intake.delivery_files(foundation)
    require(set(records)==set(limits)|{'guided-delivery.txt'},'placement-exact-package-required')
    delivered={name:records[name]for name in limits}
    require(records['guided-delivery.txt']==intake.delivery_receipt(delivered,foundation=foundation),'placement-receipt-binding')
    require(type(records['guided-delivery.txt'])is bytes and 0<len(records['guided-delivery.txt'])<=4096,'placement-receipt-size')
    for name,limit in {**limits,'guided-delivery.txt':4096}.items():
        require(type(name)is str and (re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}',name)is not None
            or(name in extra and re.fullmatch(r'prerequisites/[a-f0-9]{64}\.(?:profile|rpmdb)\.json',name)is not None)),'placement-fixed-member-name')
        require(type(records[name])is bytes and 0<len(records[name])<=limit,'placement-member-size')
    markers=(b'# @EMBED_INSTALL_LOCK@',b'@BOOTSTRAP_RECEIPT_SHA256@',b'@BOOTSTRAP_TOTAL_BYTES@',b'# @BOOTSTRAP_FILE_TABLE@')
    require(all(template.count(marker)==1 for marker in markers),'placement-template-marker')
    additions=(b'@BOOTSTRAP_FILE_COUNT@',b'@BOOTSTRAP_HAS_PREREQUISITES@',b'@BOOTSTRAP_PLACEMENT_VERSION@')
    # Keep the retained legacy regression template usable only for legacy data.
    require(all(template.count(marker)==1 for marker in additions)
        or(not extra and all(template.count(marker)==0 for marker in additions)),'placement-template-marker')
    total=sum(map(len,records.values()));require(total<=intake.MAX_PACKAGE+4096,'placement-package-size')
    lines='\n'.join('  "$1" '+name+' '+str(len(raw))+' '+hashlib.sha256(raw).hexdigest()for name,raw in sorted(records.items())).encode('ascii')
    result=template.replace(markers[0],lock).replace(markers[1],hashlib.sha256(records['guided-delivery.txt']).hexdigest().encode())
    result=result.replace(markers[2],str(total).encode()).replace(markers[3],lines)
    result=result.replace(additions[0],str(len(records)).encode()).replace(additions[1],b'true'if extra else b'false').replace(additions[2],b'2'if extra else b'1')
    require(len(result)<=MAX_ENTRY,'placement-entry-size')
    return result
