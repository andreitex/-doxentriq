"""Finite captured-input/state publication adapter for company ACME effects.

The render or retained renewal parent owns all collaborators. This is not a
request entry point and grants no native qualification. Secret bytes stay in
protected memory/files; public evidence contains only fixed metadata and pins.
"""
import copy
import hashlib
import json
import re

RECORDS={'intent.json','create-intent.json','created.json','start-intent.json','verified-output.json',
    'complete.json','uncertain.json','storage-create-intent.json','loop-attach-intent.json','loop-attached.json',
    'format-intent.json','mount-intent.json','storage-ready.json','storage-close-intent.json',
    'backing-unlink-intent.json','storage-closed.json'}

def require(value):
    if not value:raise ValueError('ACME state is incomplete; preserve its recorded operation for IT review')

def sha(raw):return hashlib.sha256(raw).hexdigest()

class CapturedIO:
    def __init__(self,*,contract,lifecycle,storage,commands,data,operation,check_authority,
                 dns_inputs,trust_bytes,record,assert_unused,publish,seed=None,clock):
        require(type(dns_inputs)is dict and type(trust_bytes)is bytes and 0<len(trust_bytes)<=2*1024**2
            and re.fullmatch('[a-f0-9]{32}',operation)and callable(record)and callable(assert_unused))
        expected=contract['dnsInputs'];require(set(dns_inputs)=={row['path']for row in expected})
        for row in expected:
            raw=dns_inputs[row['path']];require(type(raw)is bytes and len(raw)==row['bytes']and sha(raw)==row['sha256'])
        lifecycle.credentials(contract['configuration']['provider'],dns_inputs['secrets/dns.env'])
        if contract['phase']=='initial-issuance':require(seed is None)
        else:require(type(seed)is dict and bool(seed))
        self.contract=copy.deepcopy(contract);self.commands=commands;self.storage=storage;self.lifecycle=lifecycle
        self.data=data;self.operation=operation;self.authority=check_authority;self.dns=dict(dns_inputs);self.trust=trust_bytes
        self.write_record=record;self.assert_unused=assert_unused;self.publisher=publish;self.seed=copy.deepcopy(seed)
        self.clock=clock;self.deadline=clock()+600;self.effect=None;self.records=set();self.spent=False
        self.workspace=None;self.state=None;self.exported=None;self.published=False;self._storage=None

    def check(self):
        require(self.clock()<self.deadline);self.authority()
        if self.workspace is not None:self.workspace.check()

    def admit(self,contract,effect):
        require(not self.spent and self.effect is None and contract==self.contract and re.fullmatch('[a-f0-9]{64}',effect))
        self.check();self.assert_unused();self.effect=effect

    def record(self,name,value):
        require(name in RECORDS and name not in self.records and type(value)is dict)
        raw=self.lifecycle.canonical(value);require(0<len(raw)<=131072)
        # A descriptor-close failure must occur before the completed record.
        # The lifecycle catches it and retains an uncertainty record instead.
        if name=='complete.json':self.close()
        # A failed durable write is spent too; no second write can adopt it.
        self.records.add(name)
        if name=='intent.json':self.spent=True
        self.write_record(name,raw)

    def prepare_storage(self,size):
        require(self.spent and size==self.storage.SIZE and self.workspace is None)
        self.check();self.workspace=self.storage.Workspace(self.data,self.operation,native=self.commands,
            authority=self.authority,record=self.record,clock=self.clock)
        self._storage=self.workspace.open(seed=self.seed)
        values={'dns.env':self.dns['secrets/dns.env']}
        if 'secrets/dns/gcloud.json'in self.dns:values['gcloud.json']=self.dns['secrets/dns/gcloud.json']
        self.workspace.install_inputs(values,selinux=self.commands.transport.selinux);self.check()
        return copy.deepcopy(self._storage)

    def capture_state(self,maximum_files,maximum_bytes):
        require(self.workspace is not None and self.state is None
            and maximum_files==self.storage.MAX_FILES and maximum_bytes==self.storage.MAX_BYTES)
        self.check();self.state=self.workspace.capture();return dict(self.state)

    def trust_bytes(self):self.check();return self.trust

    def close_storage(self,storage):
        require(storage==self._storage and self.state is not None and self.exported is None)
        self.check();self.exported=self.workspace.export_state(self.state)
        self.workspace.close_success(self.exported);self.check()

    def publish(self,certificate,key,proof,contract):
        require(contract==self.contract and self.workspace is not None and self.workspace.closed
            and self.exported is not None and not self.published and proof['certificateSha256']==sha(certificate)
            and proof['keySha256']==sha(key)and proof['trustSha256']==sha(self.trust))
        self.check();self.published=True # Lost publisher outcome cannot be replayed.
        self.publisher(certificate,key,copy.deepcopy(proof),copy.deepcopy(contract));self.check()

    def close(self):
        if self.workspace is not None:
            self.workspace.release();self.workspace=None

def execute(*,modules,contract,transport,host,image_config,network,data,operation,parent_action,
            authority,abort_transport,dns_inputs,trust_bytes,record,assert_unused,publish,seed=None,prior_key=None,clock,pause):
    """The one adapter composition used by the authenticated parent consumer.

    The producer must separately qualify native tools/image/storage before this
    call. Passing a data contract is insufficient to reach it from the CLI: the
    current company-render ACME readiness gate remains deliberately closed.
    """
    A,L,S,C=(modules[n]for n in('acme_authority','acme_lifecycle','acme_storage','acme_commands'))
    if contract['phase']=='renewal':L.state(seed,contract,prior_key=prior_key)
    else:require(seed is None and prior_key is None)
    commands=C.Commands(transport=transport,host=host,authority=A,profile=modules['acme_profile'],storage=S,
        contract=contract,image_config=image_config,network=network,data=data,operation=operation,
        argv=L.arguments(contract),check_authority=authority,abort_transport=abort_transport,clock=clock,pause=pause)
    io=CapturedIO(contract=contract,lifecycle=L,storage=S,commands=commands,data=data,operation=operation,
        check_authority=authority,dns_inputs=dns_inputs,trust_bytes=trust_bytes,record=record,assert_unused=assert_unused,
        publish=publish,seed=seed,clock=clock)
    primary=None
    try:
        return L.run(contract,authority=A,io=io,commands=commands,verify_certificate=modules['acme_certificates'].verify,
            parent_action=parent_action,operation=operation,prior_key=prior_key)
    except BaseException as error:primary=error;raise
    finally:
        try:io.close()
        except BaseException:
            # Preserve the original effect failure; either way there is no
            # success marker/activation from a failed descriptor closure.
            if primary is None:raise
