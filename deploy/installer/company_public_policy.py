"""Fixed public-service continuation of the company Compose installation.

This is a policy for company source, never generated application manifests.
Source, release, images, predecessor and parent authenticity remain external.
The declaration data below is the reviewed Compose source with YAML aliases
expanded. Runtime code parses no YAML, shells and administrator expressions.
"""
import copy
import hashlib
import ipaddress
import json
import re

SERVICES=('dependency-proxy','otel','prometheus','loki','grafana','packager','broker','control','worker','caddy')
PRIVATE=('mysql','redis','rabbitmq','registry','keycloak')
NETWORKS={'edge':True,'database':True,'cache':True,'queue':True,'identity':True,'runtime':True,
          'artifact':True,'observability':True,'outbound':False,'ingress':False,'dependency':True}
IMAGE_KEYS={'control':'platform','worker':'platform','broker':'runtime','packager':'runtime','dependency-proxy':'dependency_proxy'}
COMPOSE_SHA256='423727467a187dfc7f5e882862e8d58d7bf05705834cfb4c193bd5385b38645e'

DECLARATIONS = json.loads('{"broker":{"cap_drop":["ALL"],"environment":{"APPS_BASE_URL":"${APPS_BASE_URL:?}","APP_DIRECTORY_AUTHORIZATION_ENABLED":"${APP_DIRECTORY_AUTHORIZATION_ENABLED:-0}","APP_NETWORK_POOL":"${APP_NETWORK_POOL:-}","APP_TLS_CA_CERT_FILE":"/run/secrets/app-issuer.crt","APP_TLS_CA_KEY_FILE":"/run/secrets/app-issuer.key","AUTH_ORIGIN":"${AUTH_ORIGIN:?}","BROKER_APPROVAL_KEY_FILE":"/run/secrets/publication-proof-key","BROKER_TOKEN_FILE":"/run/secrets/broker-token","BROKER_VAULT_KEY_FILE":"/run/secrets/vault-key","CADDY_ADMIN_SOCKET_FILE":"/run/caddy/admin.sock","CADDY_SERVER_NAME":"apps","DATA_DIR":"/data/runtime","DEPENDENCY_NETWORK":"autosoft_dependency","DEPENDENCY_PROXY_URL":"http://dependency-proxy:3128","DOCKER_CONFIG":"/run/secrets","FILESYSTEM_SOURCE_CATALOG":"/etc/autosoft/filesystem-sources.json","HOST_DATA_DIR":"${DATA_DIR:?}","HOST_RUNTIME_DIR":"${DATA_DIR:?}/runtime","HOST_SECURITY_CACHE_DIR":"${DATA_DIR:?}/security-cache","HOST_WORKSPACE_ROOT":"${DATA_DIR:?}/workspaces","INTERNAL_CA_FILE":"/etc/autosoft/ca.crt","KEYCLOAK_CA_FILE":"/etc/autosoft/ca.crt","KEYCLOAK_CLIENT_ID":"autosoft-provisioner","KEYCLOAK_CLIENT_SECRET_FILE":"/run/secrets/keycloak-client","KEYCLOAK_DIRECTORY_READER_SECRET_FILE":"/run/secrets/keycloak-directory-reader","KEYCLOAK_INTERNAL_URL":"https://keycloak:8443","KEYCLOAK_PLATFORM_CLIENT_ID":"platform-provisioner","KEYCLOAK_PLATFORM_CLIENT_SECRET_FILE":"/run/secrets/keycloak-platform-client","KEYCLOAK_PROVISIONER_REALM":"master","KEYCLOAK_REALM":"platform","KEYCLOAK_URL":"https://keycloak:8443","LISTEN_ADDR":":8090","MODE":"broker","MYSQL_CA_FILE":"/etc/autosoft/ca.crt","MYSQL_HOST":"mysql","MYSQL_PASSWORD_FILE":"/run/secrets/mysql-provisioner","MYSQL_PROVISIONER_PASSWORD_FILE":"/run/secrets/mysql-provisioner","MYSQL_USER":"provisioner","OWNER_SUBJECT":"${OWNER_SUBJECT:?}","PACKAGER_TOKEN_FILE":"/run/secrets/broker-token","PACKAGER_URL":"https://packager:8091","PORT":"8090","QUOTA_HELPER_SOCKET_FILE":"/run/autosoft/quota.sock","QUOTA_HELPER_TOKEN_FILE":"/run/secrets/quota-token","RABBITMQ_ADMIN_PASSWORD_FILE":"/run/secrets/rabbitmq-admin","RABBITMQ_ADMIN_USER":"provisioner","RABBITMQ_CA_FILE":"/etc/autosoft/ca.crt","RABBITMQ_MANAGEMENT_URL":"https://rabbitmq:15671","REDIS_ADMIN_PASSWORD_FILE":"/run/secrets/redis-admin","REDIS_CA_FILE":"/etc/autosoft/ca.crt","REDIS_PASSWORD_FILE":"/run/secrets/redis-admin","REDIS_URL":"rediss://redis:6379","REDIS_USER":"provisioner","REGISTRY_CA_FILE":"/etc/autosoft/ca.crt","REGISTRY_URL":"https://registry:5000","RUNSC_RUNTIME":"runsc","RUNTIME_MANIFEST_PATH":"/etc/autosoft/runtime-manifest.json","SERVER_TLS_CERT_FILE":"/etc/autosoft/tls/broker.crt","SERVER_TLS_KEY_FILE":"/etc/autosoft/tls/broker.key","STORAGE_QUOTA_ENFORCED":"1","WORKSPACE_ROOT":"/data/workspaces"},"group_add":["${DOCKER_GID:?}"],"image":"${RUNTIME_IMAGE:?company digest required}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"512m","networks":["runtime","artifact","edge","database","cache","queue","dependency"],"read_only":true,"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"stop_grace_period":"60s","tmpfs":["/tmp:size=128m,mode=1777"],"user":"10001:10001","volumes":["/var/run/docker.sock:/var/run/docker.sock","/run/autosoft:/run/autosoft:ro,z","${DATA_DIR:?}/caddy-admin:/run/caddy:z","${DATA_DIR:?}/runtime:/data/runtime:z","${DATA_DIR:?}/workspaces:/data/workspaces:z","${DATA_DIR:?}/security-cache:/data/security-cache:ro,z","${DATA_DIR:?}/config/runtime-manifest.json:/etc/autosoft/runtime-manifest.json:ro,z","${DATA_DIR:?}/config/filesystem-sources.json:/etc/autosoft/filesystem-sources.json:ro,z","${DATA_DIR:?}/imports:/data/imports:ro,z","${DATA_DIR:?}/secrets/runtime:/run/secrets:ro,z","${DATA_DIR:?}/tls/broker:/etc/autosoft/tls:ro,z","${DATA_DIR:?}/tls/ca.crt:/etc/autosoft/ca.crt:ro,z"]},"caddy":{"cap_add":["NET_BIND_SERVICE"],"cap_drop":["ALL"],"command":["caddy","run","--resume","--config","/etc/caddy/caddy.json"],"image":"${CADDY_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"512m","networks":["edge","identity","runtime","observability","ingress"],"ports":["80:80","443:443"],"restart":"no","security_opt":["no-new-privileges:true"],"user":"10001:10001","volumes":["${DATA_DIR:?}/config/caddy.json:/etc/caddy/caddy.json:ro,Z","${DATA_DIR:?}/public-tls:/etc/autosoft/public-tls:ro,z","${DATA_DIR:?}/tls/ca.crt:/etc/autosoft/ca.crt:ro,z","${DATA_DIR:?}/caddy:/data:Z","${DATA_DIR:?}/caddy-config:/config:Z","${DATA_DIR:?}/caddy-admin:/run/caddy:z"]},"control":{"cap_drop":["ALL"],"depends_on":{"mysql":{"condition":"service_healthy"},"rabbitmq":{"condition":"service_healthy"}},"environment":{"ADMIN_ORIGIN":"${ADMIN_ORIGIN:?}","ANTHROPIC_API_KEY_FILE":"/run/secrets/anthropic-key","APPS_BASE_URL":"${APPS_BASE_URL:?}","AUTH_MODE":"oidc","BROKER_APPROVAL_KEY_FILE":"/run/secrets/publication-proof-key","BROKER_TOKEN_FILE":"/run/secrets/broker-token","BROKER_URL":"https://broker:8090","CONTROL_TLS_CERT_FILE":"/etc/autosoft/tls/control.crt","CONTROL_TLS_KEY_FILE":"/etc/autosoft/tls/control.key","DATA_DIR":"/data/platform","JOB_BUDGET_USD":"${JOB_BUDGET_USD:?}","METRICS_TOKEN_FILE":"/run/control-secrets/metrics-token","MODEL_CATALOG_FILE":"/etc/autosoft/models.json","MODEL_CATALOG_PATH":"/etc/autosoft/models.json","MONTHLY_BUDGET_USD":"${MONTHLY_BUDGET_USD:?}","MYSQL_CA_FILE":"/etc/autosoft/ca.crt","MYSQL_DATABASE":"platform","MYSQL_HOST":"mysql","MYSQL_PASSWORD_FILE":"/run/secrets/mysql-platform","MYSQL_PORT":"3306","MYSQL_TLS":"true","MYSQL_USER":"platform","NODE_ENV":"production","NODE_EXTRA_CA_CERTS":"/etc/autosoft/ca.crt","OIDC_CLIENT_ID":"autosoft-admin","OIDC_CLIENT_SECRET_FILE":"/run/secrets/oidc-client","OIDC_ISSUER":"${OIDC_ISSUER:?}","OPENAI_API_KEY_FILE":"/run/secrets/openai-key","OTEL_EXPORTER_OTLP_CERTIFICATE":"/etc/autosoft/ca.crt","OTEL_EXPORTER_OTLP_ENDPOINT":"https://otel:4318","OWNER_SUBJECT":"${OWNER_SUBJECT:?}","PACKAGER_URL":"https://packager:8091","PORT":"3000","PUBLIC_ORIGIN":"${ADMIN_ORIGIN:?}","RABBITMQ_CA_FILE":"/etc/autosoft/ca.crt","RABBITMQ_URL_FILE":"/run/secrets/rabbitmq-url","REDIS_CA_FILE":"/etc/autosoft/ca.crt","REDIS_URL_FILE":"/run/secrets/redis-url","REPORT_TOKEN_FILE":"/run/control-secrets/report-token","SECRETS_KEY_FILE":"/run/secrets/secret-key","SECRET_KEY_FILE":"/run/secrets/secret-key","WORKSPACE_DIR":"/data/workspaces"},"image":"${PLATFORM_IMAGE:?company digest required}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"1g","networks":["edge","database","cache","queue","identity","runtime","observability","outbound"],"read_only":true,"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"stop_grace_period":"60s","tmpfs":["/tmp:size=128m,mode=1777"],"volumes":["${DATA_DIR:?}/platform:/data/platform:z","${DATA_DIR:?}/workspaces:/data/workspaces:z","${DATA_DIR:?}/config/models.json:/etc/autosoft/models.json:ro,z","${DATA_DIR:?}/tls/ca.crt:/etc/autosoft/ca.crt:ro,z","${DATA_DIR:?}/secrets/platform:/run/secrets:ro,z","${DATA_DIR:?}/secrets/control:/run/control-secrets:ro,z","${DATA_DIR:?}/tls/control:/etc/autosoft/tls:ro,z"]},"dependency-proxy":{"cap_drop":["ALL"],"image":"${DEPENDENCY_PROXY_IMAGE:?company digest required}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"256m","networks":["dependency","outbound"],"read_only":true,"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"tmpfs":["/tmp:size=16m,mode=1777","/run:size=16m","/var/log/squid:size=16m","/var/spool/squid:size=16m"],"volumes":["${DATA_DIR:?}/config/squid.conf:/etc/squid/squid.conf:ro,Z"]},"grafana":{"environment":{"GF_AUTH_ANONYMOUS_ENABLED":"false","GF_AUTH_BASIC_ENABLED":"false","GF_AUTH_DISABLE_LOGIN_FORM":"true","GF_AUTH_PROXY_AUTO_SIGN_UP":"true","GF_AUTH_PROXY_ENABLED":"true","GF_AUTH_PROXY_HEADER_NAME":"X-Auth-User","GF_AUTH_PROXY_HEADER_PROPERTY":"username","GF_SECURITY_ADMIN_PASSWORD__FILE":"/run/secrets/grafana-password","GF_SECURITY_ADMIN_USER":"owner","GF_SERVER_CERT_FILE":"/etc/autosoft/tls/grafana.crt","GF_SERVER_CERT_KEY":"/etc/autosoft/tls/grafana.key","GF_SERVER_MIN_TLS_VERSION":"TLS1.2","GF_SERVER_PROTOCOL":"https","GF_SERVER_ROOT_URL":"${ADMIN_ORIGIN:?}/telemetry/grafana/","GF_SERVER_SERVE_FROM_SUB_PATH":"true","GF_USERS_ALLOW_SIGN_UP":"false","GF_USERS_AUTO_ASSIGN_ORG_ROLE":"Viewer"},"image":"${GRAFANA_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"512m","networks":["observability"],"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"volumes":["${DATA_DIR:?}/grafana:/var/lib/grafana:Z","${DATA_DIR:?}/config/grafana-datasources.yml:/etc/grafana/provisioning/datasources/default.yml:ro,Z","${DATA_DIR:?}/secrets/grafana:/run/secrets:ro,Z","${DATA_DIR:?}/tls/grafana:/etc/autosoft/tls:ro,z"]},"loki":{"command":["-config.file=/etc/loki/config.yml"],"image":"${LOKI_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"768m","networks":["observability"],"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"volumes":["${DATA_DIR:?}/config/loki.yml:/etc/loki/config.yml:ro,Z","${DATA_DIR:?}/loki:/loki:Z","${DATA_DIR:?}/tls/loki:/etc/autosoft/tls:ro,z"]},"otel":{"command":["--config=/etc/otel/config.yml"],"image":"${OTEL_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"512m","networks":["observability"],"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"user":"10001:10001","volumes":["${DATA_DIR:?}/config/otel.yml:/etc/otel/config.yml:ro,Z","${DATA_DIR:?}/logs:/var/log/autosoft:ro,z","${DATA_DIR:?}/otel-offsets:/var/lib/otel:Z","${DATA_DIR:?}/tls/otel:/etc/autosoft/tls:ro,z"]},"packager":{"cap_drop":["ALL"],"environment":{"BROKER_TOKEN_FILE":"/run/secrets/broker-token","DATA_DIR":"/data/runtime","INTERNAL_CA_FILE":"/etc/autosoft/ca.crt","LISTEN_ADDR":":8091","MODE":"packager","PORT":"8091","REGISTRY_CA_FILE":"/etc/autosoft/ca.crt","REGISTRY_CREDENTIALS_FILE":"/run/secrets/registry.json","REGISTRY_URL":"https://registry:5000","RUNTIME_MANIFEST_PATH":"/etc/autosoft/runtime-manifest.json","SERVER_TLS_CERT_FILE":"/etc/autosoft/tls/packager.crt","SERVER_TLS_KEY_FILE":"/etc/autosoft/tls/packager.key"},"image":"${RUNTIME_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"1g","networks":["runtime","artifact"],"read_only":true,"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"stop_grace_period":"60s","tmpfs":["/tmp:size=256m,mode=1777"],"user":"10001:10001","volumes":["${DATA_DIR:?}/runtime/artifacts:/data/runtime/artifacts:ro,z","${DATA_DIR:?}/config/runtime-manifest.json:/etc/autosoft/runtime-manifest.json:ro,z","${DATA_DIR:?}/secrets/packager:/run/secrets:ro,Z","${DATA_DIR:?}/tls/packager:/etc/autosoft/tls:ro,z","${DATA_DIR:?}/tls/ca.crt:/etc/autosoft/ca.crt:ro,z"]},"prometheus":{"command":["--config.file=/etc/prometheus/prometheus.yml","--web.config.file=/etc/prometheus/web.yml","--storage.tsdb.path=/prometheus","--storage.tsdb.retention.time=7d","--web.external-url=${ADMIN_ORIGIN:?}/telemetry/prometheus","--web.route-prefix=/"],"image":"${PROMETHEUS_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"768m","networks":["observability"],"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"volumes":["${DATA_DIR:?}/config/prometheus.yml:/etc/prometheus/prometheus.yml:ro,Z","${DATA_DIR:?}/prometheus:/prometheus:Z","${DATA_DIR:?}/secrets/metrics:/run/secrets:ro,z","${DATA_DIR:?}/config/prometheus-web.yml:/etc/prometheus/web.yml:ro,Z","${DATA_DIR:?}/tls/prometheus:/etc/autosoft/tls:ro,z"]},"worker":{"cap_drop":["ALL"],"command":["node","apps/control/src/worker-main.js"],"depends_on":{"mysql":{"condition":"service_healthy"},"rabbitmq":{"condition":"service_healthy"}},"environment":{"ADMIN_ORIGIN":"${ADMIN_ORIGIN:?}","ANTHROPIC_API_KEY_FILE":"/run/secrets/anthropic-key","APPS_BASE_URL":"${APPS_BASE_URL:?}","AUTH_MODE":"oidc","BROKER_APPROVAL_KEY_FILE":"/run/secrets/publication-proof-key","BROKER_TOKEN_FILE":"/run/secrets/broker-token","BROKER_URL":"https://broker:8090","DATA_DIR":"/data/platform","JOB_BUDGET_USD":"${JOB_BUDGET_USD:?}","MODEL_CATALOG_FILE":"/etc/autosoft/models.json","MODEL_CATALOG_PATH":"/etc/autosoft/models.json","MONTHLY_BUDGET_USD":"${MONTHLY_BUDGET_USD:?}","MYSQL_CA_FILE":"/etc/autosoft/ca.crt","MYSQL_DATABASE":"platform","MYSQL_HOST":"mysql","MYSQL_PASSWORD_FILE":"/run/secrets/mysql-platform","MYSQL_PORT":"3306","MYSQL_TLS":"true","MYSQL_USER":"platform","NODE_ENV":"production","NODE_EXTRA_CA_CERTS":"/etc/autosoft/ca.crt","OIDC_CLIENT_ID":"autosoft-admin","OIDC_CLIENT_SECRET_FILE":"/run/secrets/oidc-client","OIDC_ISSUER":"${OIDC_ISSUER:?}","OPENAI_API_KEY_FILE":"/run/secrets/openai-key","OTEL_EXPORTER_OTLP_CERTIFICATE":"/etc/autosoft/ca.crt","OTEL_EXPORTER_OTLP_ENDPOINT":"https://otel:4318","OWNER_SUBJECT":"${OWNER_SUBJECT:?}","PACKAGER_URL":"https://packager:8091","PORT":"3000","PUBLIC_ORIGIN":"${ADMIN_ORIGIN:?}","RABBITMQ_CA_FILE":"/etc/autosoft/ca.crt","RABBITMQ_URL_FILE":"/run/secrets/rabbitmq-url","REDIS_CA_FILE":"/etc/autosoft/ca.crt","REDIS_URL_FILE":"/run/secrets/redis-url","SECRETS_KEY_FILE":"/run/secrets/secret-key","SECRET_KEY_FILE":"/run/secrets/secret-key","WORKSPACE_DIR":"/data/workspaces"},"healthcheck":{"interval":"10s","retries":3,"start_period":"60s","test":["CMD","node","-e","fetch(\'http://127.0.0.1:3001/readyz\',{signal:AbortSignal.timeout(2000),redirect:\'error\'}).then(r=>process.exit(r.status===200?0:1),()=>process.exit(1))"],"timeout":"3s"},"image":"${PLATFORM_IMAGE:?}","labels":{"io.autosoft.managed":"true"},"logging":{"driver":"journald","options":{"tag":"autosoft/{{.Name}}"}},"mem_limit":"2g","networks":["database","cache","queue","identity","runtime","observability","outbound"],"read_only":true,"restart":"unless-stopped","security_opt":["no-new-privileges:true"],"stop_grace_period":"60s","tmpfs":["/tmp:size=128m,mode=1777"],"volumes":["${DATA_DIR:?}/platform:/data/platform:z","${DATA_DIR:?}/workspaces:/data/workspaces:z","${DATA_DIR:?}/config/models.json:/etc/autosoft/models.json:ro,z","${DATA_DIR:?}/tls/ca.crt:/etc/autosoft/ca.crt:ro,z","${DATA_DIR:?}/secrets/platform:/run/secrets:ro,z"]}}')


def require(value,reason='Public service plan differs; preserve evidence and do not retry startup'):
    if not value:raise ValueError(reason)


def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()


def environment(data,cfg,images,docker_gid):
    require(type(docker_gid)is int and 0<=docker_gid<2**31)
    result=dict(DATA_DIR=data,DOCKER_GID=str(docker_gid),ADMIN_ORIGIN=cfg['admin_origin'],
        APPS_BASE_URL=cfg['apps_base_url'],AUTH_ORIGIN=cfg['auth_origin'],
        OIDC_ISSUER=cfg['auth_origin']+'/realms/platform',OWNER_SUBJECT=cfg['owner_subject'],
        JOB_BUDGET_USD=str(cfg['job_budget_usd']),MONTHLY_BUDGET_USD=str(cfg['monthly_budget_usd']),
        APP_DIRECTORY_AUTHORIZATION_ENABLED='1' if cfg.get('directory_authorization_enabled')is True else '0',
        APP_NETWORK_POOL=cfg.get('app_network_pool') or '')
    result.update({name.upper()+'_IMAGE':value for name,value in images.items()})
    require(all(type(v)is str and '\0' not in v and '\n' not in v for v in result.values()))
    return result


def substitute(value,env):
    if isinstance(value,dict):return {k:substitute(v,env)for k,v in value.items()}
    if isinstance(value,list):return [substitute(v,env)for v in value]
    if not isinstance(value,str):return value
    def replace(match):
        key=match[1];require(key in env);return env[key]
    result=re.sub(r'\$\{([A-Z_]+)(?::[?\-][^}]*)?\}',replace,value)
    require('${'not in result);return result


def normalize(declaration):
    row=copy.deepcopy(declaration)
    # Exact Compose .2 normalization measured with the captured full source.
    if row.get('stop_grace_period')=='60s':row['stop_grace_period']='1m0s'
    if row.get('healthcheck',{}).get('start_period')=='60s':row['healthcheck']['start_period']='1m0s'
    row['mem_limit']=str(int(row['mem_limit'][:-1])*{'m':1024**2,'g':1024**3}[row['mem_limit'][-1]])
    row['networks']={name:None for name in row['networks']}
    row.setdefault('command',None);row.setdefault('entrypoint',None)
    volumes=[]
    for text in row['volumes']:
        fields=text.split(':');require(len(fields)in(2,3))
        source,target=fields[:2];options=fields[2].split(',')if len(fields)==3 else []
        require(set(options)<={'ro','z','Z'})
        label=next((v for v in options if v in('z','Z')),None)
        mount=dict(type='bind',source=source,target=target,read_only='ro'in options,bind={})
        if label:mount['bind']['selinux']=label
        volumes.append(mount)
    row['volumes']=volumes
    if 'ports'in row:
        row['ports']=[dict(mode='ingress',target=int(text.split(':')[1]),published=text.split(':')[0],protocol='tcp')for text in row['ports']]
    for dependency in row.get('depends_on',{}).values():dependency['required']=True
    return row


def expected_services(data,cfg,images,docker_gid):
    env=environment(data,cfg,images,docker_gid)
    return {name:normalize(substitute(DECLARATIONS[name],env))for name in SERVICES}


def validate_model(model,*,private_policy,data,cfg,images,docker_gid,compose_source):
    require(type(compose_source)is bytes and hashlib.sha256(compose_source).hexdigest()==COMPOSE_SHA256)
    require(type(data)is str and re.fullmatch(r'/[A-Za-z0-9_./-]+',data)and not data.endswith('/')
        and all(p not in('.','..')for p in data.split('/')))
    require(type(model)is dict and set(model)<={'name','services','networks','x-platform-env','x-platform-volumes','x-service'}
        and model.get('name')=='autosoft' and set(model['services'])==set(PRIVATE+SERVICES)
        and set(model['networks'])==set(NETWORKS))
    for name,internal in NETWORKS.items():
        row=model['networks'][name]
        require(set(row)<={'name','internal','driver','ipam'} and row['name']=='autosoft_'+name
            and row.get('internal',False)is internal and row.get('driver','bridge')=='bridge' and row.get('ipam')=={})
    prior={key:copy.deepcopy(value)for key,value in model.items()}
    prior['services']={name:prior['services'][name]for name in PRIVATE}
    prior['networks']={name:prior['networks'][name]for name in private_policy.NETWORKS}
    private=private_policy.validate_model(prior,data=data,cfg=cfg,images=images,compose_source=compose_source)
    wanted=expected_services(data,cfg,images,docker_gid)
    for name in SERVICES:
        actual=copy.deepcopy(model['services'][name]);expected=wanted[name]
        # Compose may omit read_only=false and mark short binds with an
        # implicit create_host_path. All source paths are separately held
        # before create; no absent path can be supplied by this policy.
        for mount in actual.get('volumes',[]):
            mount.setdefault('read_only',False)
            bind=mount.setdefault('bind',{})
            if 'create_host_path'in bind:require(bind.pop('create_host_path')is True)
        actual.setdefault('environment',{}) if 'environment'in expected else None
        require(actual==expected,'Unexpected normalized Compose setting for '+name)
        require(private_policy.reference(actual['image'])==private_policy.reference(images[IMAGE_KEYS.get(name,name)]))
    return dict(schema=1,project='autosoft',data=data,services=model['services'],networks=model['networks'],
        modelSha256=digest(model),privateModelSha256=private['modelSha256'])


def bindings(plan):
    return {name:tuple((m['source'],m['target'],m.get('read_only',False),m.get('bind',{}).get('selinux'))
        for m in plan['services'][name]['volumes'])for name in SERVICES}


def image_profile(P,name,row,wanted,plan):
    require(row['Os']=='linux' and row['Architecture']=='amd64' and re.fullmatch('sha256:[a-f0-9]{64}',row['Id']))
    require(any(P.reference(v)==P.reference(wanted)for v in row.get('RepoDigests',[])))
    config=row['Config'];require(type(config)is dict)
    require(set(config.get('Volumes')or {})<={m['target']for m in plan['services'][name]['volumes']})
    for field in('Env','Entrypoint','Cmd'):
        value=config.get(field);require(value is None or type(value)is list and all(type(v)is str and '\0'not in v for v in value))
    P._environment(config.get('Env')or [])
    return dict(id=row['Id'],config=config)


def inspect_container(P,name,row,*,plan,image,network_ids,config_hash,created):
    spec=plan['services'][name];c,h,s=row['Config'],row['HostConfig'],row['State']
    require(re.fullmatch('[a-f0-9]{64}',row['Id'])and row['Name']=='/autosoft-'+name+'-1'and row['Image']==image['id'])
    labels=c.get('Labels')or {}
    require(all(labels.get(k)==v for k,v in {'com.docker.compose.project':'autosoft','com.docker.compose.service':name,
        'com.docker.compose.container-number':'1','com.docker.compose.oneoff':'False',
        'com.docker.compose.config-hash':config_hash,'io.autosoft.managed':'true'}.items()))
    require(P.reference(c['Image'])==P.reference(spec['image']))
    env=P._environment(image['config'].get('Env')or []);env.update(spec.get('environment',{}))
    require(P._environment(c.get('Env')or [])==env and not c['Tty'] and not c['OpenStdin'])
    require(c.get('User','')==spec.get('user',image['config'].get('User','')))
    entry,command=spec.get('entrypoint'),spec.get('command')
    require(c.get('Entrypoint')==(entry if entry is not None else image['config'].get('Entrypoint')))
    require(c.get('Cmd')==(command if command is not None or entry is not None else image['config'].get('Cmd')))
    require(c.get('WorkingDir','')==image['config'].get('WorkingDir',''))
    health=spec.get('healthcheck')
    if health:
        measured=c.get('Healthcheck')or {}
        expected=dict(Test=health['test'],Interval=int(health['interval'][:-1])*10**9,
            Timeout=int(health['timeout'][:-1])*10**9,Retries=health['retries'],
            StartPeriod={'1m0s':60*10**9}[health['start_period']])
        require(all(measured.get(k)==v for k,v in expected.items())and set(measured)<=set(expected)|{'StartInterval'}
            and measured.get('StartInterval',0)==0)
    else:require(c.get('Healthcheck')==image['config'].get('Healthcheck'))
    require(not h['Privileged'] and h['ReadonlyRootfs']is spec.get('read_only',False) and h['Memory']==int(spec['mem_limit']))
    require((h.get('CapAdd')or [])==spec.get('cap_add',[])and(h.get('CapDrop')or [])==spec.get('cap_drop',[]))
    restart='no' if name=='caddy' else 'unless-stopped'
    require(spec['restart']==restart and h.get('RestartPolicy')==dict(Name=restart,MaximumRetryCount=0)
        and type(h['RestartPolicy']['MaximumRetryCount'])is int)
    require(h['SecurityOpt']==['no-new-privileges:true']
        and h['LogConfig']==dict(Type='journald',Config={'tag':'autosoft/{{.Name}}'}))
    require((h.get('GroupAdd')or [])==spec.get('group_add',[])and not h.get('Devices')and not h.get('DeviceRequests')
        and not h.get('ExtraHosts')and not h.get('VolumesFrom')and h.get('PidMode','')==h.get('UTSMode','')=='')
    require((h.get('Tmpfs')or {})=={item.split(':',1)[0]:item.split(':',1)[1]for item in spec.get('tmpfs',[])})
    ports={str(v['target'])+'/tcp':[dict(HostIp='',HostPort=v['published'])]for v in spec.get('ports',[])}
    require((h.get('PortBindings')or {})==ports and not h.get('PublishAllPorts'))
    expected={m['target']:(m['source'],not m.get('read_only',False))for m in spec['volumes']}
    mounts=row['Mounts'];require(len(mounts)==len(expected) and all(m.get('Type')=='bind'for m in mounts)
        and len({m['Destination']for m in mounts})==len(expected)
        and {m['Destination']:(m['Source'],m['RW'])for m in mounts}==expected)
    names=set(spec['networks']);require(h['NetworkMode']in {'autosoft_'+n for n in names}|{network_ids[n]for n in names})
    endpoints=row['NetworkSettings']['Networks'];require(set(endpoints)=={'autosoft_'+n for n in names})
    for logical in names:
        endpoint=endpoints['autosoft_'+logical]
        require(endpoint['NetworkID']in(network_ids[logical],'')if created else endpoint['NetworkID']==network_ids[logical])
        require(name in(endpoint.get('Aliases')or [])and not endpoint.get('IPAMConfig')and not endpoint.get('Links'))
        if not created:require(ipaddress.ip_address(endpoint['IPAddress']).version==4)
    require(not s.get('Error')and not s.get('OOMKilled')and not s.get('Restarting')and row.get('RestartCount',0)==0)
    require(s['Status']=='created'and s['Pid']==0 and not s['Running']if created else s['Status']=='running'and s['Running']and s['Pid']>0)
    return row['Id']
