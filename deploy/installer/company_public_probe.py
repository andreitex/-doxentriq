"""Finite read-only service probes; no business write, redirect or ambient CA.

Telemetry probes establish the configured service/listener readiness, not
end-to-end delivery. Browser MFA and backups remain separate acceptance work.
"""
import http.client
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urlsplit

ENDPOINTS={'control':('edge',3000,'/readyz'),'broker':('runtime',8090,'/healthz'),
    'packager':('runtime',8091,'/healthz'),'prometheus':('observability',9090,'/-/ready'),
    'loki':('observability',3100,'/ready'),'grafana':('observability',3000,'/telemetry/grafana/api/health'),
    'otel':('observability',8889,'/metrics')}


def readiness(P,H):
    class Readiness:
        def __init__(self,io,transport,cfg,*,clock=time.monotonic):
            self.io,self.transport,self.cfg,self.clock=io,transport,cfg,clock
            self.private=H.Readiness(io,transport,clock=clock)

        def _http(self,address,port,host,path,deadline,*,tls=True,public=False,method='GET',max_body=65536):
            P.require(ipaddress.ip_address(address).version==4 and '\r'not in host+path and '\n'not in host+path)
            P.require(type(max_body)is int and 0<=max_body<=65536)
            remaining=deadline-self.clock();P.require(remaining>0)
            raw=socket.create_connection((address,port),timeout=min(3,remaining));sock=raw
            try:
                if tls:
                    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.minimum_version=ssl.TLSVersion.TLSv1_2
                    ca=self.io.read('public-tls/server.crt'if public else'tls/ca.crt').decode('ascii')
                    context.load_verify_locations(cadata=ca)
                    if public:context.verify_flags|=ssl.VERIFY_X509_PARTIAL_CHAIN
                    raw.settimeout(min(3,max(0.001,deadline-self.clock())));sock=context.wrap_socket(raw,server_hostname=host)
                P.require(deadline>self.clock());sock.settimeout(min(3,deadline-self.clock()))
                sock.sendall((method+' '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode('ascii'))
                response=http.client.HTTPResponse(H.HttpSocket(sock,deadline,self.clock))
                try:
                    response.begin();body=response.read(max_body+1)if max_body else b''
                    P.require(len(body)<=max_body and deadline>self.clock())
                    return response.status,body
                finally:response.close()
            finally:sock.close();raw.close()

        def ready(self,name,row,*,deadline):
            self.io.check();deadline=min(deadline,self.clock()+8)
            try:
                if name in P.SERVICES:return self.private.ready(name,row,deadline=deadline)
                if name=='worker':return row['State'].get('Health',{}).get('Status')=='healthy'
                if name=='dependency-proxy':
                    address=row['NetworkSettings']['Networks']['autosoft_dependency']['IPAddress']
                    status,_=self._http(address,3128,'denied.invalid:444','denied.invalid:444',deadline,tls=False,method='CONNECT')
                    P.require(status==403);return True
                if name=='caddy':
                    # Check the externally bound HTTPS listener with each real
                    # configured SNI. Only the exact captured certificate chain
                    # is trusted; no machine roots or arbitrary URL is used.
                    admin=urlsplit(self.cfg['admin_origin']).hostname
                    status,body=self._http('127.0.0.1',443,admin,'/readyz',deadline,public=True)
                    if status==503:return False
                    P.require(status==200 and json.loads(body)=={'status':'ready','storage':'mysql','auth':'oidc'})
                    status,_=self._http('127.0.0.1',443,admin,'/internal/installer-probe',deadline,public=True)
                    P.require(status==403)
                    auth=urlsplit(self.cfg['auth_origin']).hostname
                    status,body=self._http('127.0.0.1',443,auth,'/realms/platform/.well-known/openid-configuration',deadline,public=True)
                    P.require(status==200 and json.loads(body)['issuer']==self.cfg['auth_origin']+'/realms/platform')
                    apps=urlsplit(self.cfg['apps_base_url']).hostname
                    status,_=self._http('127.0.0.1',443,apps,'/',deadline,public=True)
                    P.require(status==200);return True
                network,port,path=ENDPOINTS[name]
                address=row['NetworkSettings']['Networks']['autosoft_'+network]['IPAddress']
                status,body=self._http(address,port,name,path,deadline,max_body=0 if name=='otel'else 65536)
                if status==503:return False
                P.require(status==200)
                if name=='control':P.require(json.loads(body)=={'status':'ready','storage':'mysql','auth':'oidc'})
                elif name in('broker','packager'):P.require(json.loads(body)=={'status':'ok','mode':name})
                elif name=='grafana':P.require(json.loads(body)['database']=='ok')
                elif name=='loki':P.require(body.strip()==b'ready')
                elif name=='prometheus':P.require(b'ready'in body.lower())
                # Empty OTEL exporter output is valid before application
                # metrics arrive. TLS identity plus HTTP200 proves this one
                # configured exporter listener, never pipeline delivery.
                return True
            except (ConnectionRefusedError,TimeoutError,socket.timeout):return False
            except ssl.SSLCertVerificationError:raise ValueError('Service TLS identity differs; startup remains unconfirmed')from None
            finally:self.io.check()
    return Readiness
