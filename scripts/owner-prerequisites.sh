#!/bin/bash -p
# Community preview for preparing a fresh OS. No engine or company admission.
set -Eeuo pipefail
set +x +v
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC
cache=/var/cache/doxentriq-prerequisites
journal=/var/lib/doxentriq-prerequisites
declare -A installed=() additions=()
declare -a missing=() files=()
kernel_release='' extra_request='' extra_identity=''

usage() {
  printf '%s\n' 'Doxentriq operating system prerequisites for IT' \
    '  --status            List missing packages without contacting repositories.' \
    '  --plan              Resolve and download a proposal without installing it.' \
    '  --install SHA256    Approve that exact proposal once, within one hour.' \
    'Run a trusted copy with sudo /bin/bash -p. Use a fresh, dedicated VM.' \
    'This command never installs an engine or initializes platform storage.'
}
trap 'printf "Doxentriq stopped during %s at line %s. Review the preceding diagnostic.\n" "${mode:-startup}" "$LINENO" >&2' ERR
refuse() { printf 'Doxentriq stopped. %s\n' "$*" >&2; exit 74; }
clean() { /usr/bin/env -i PATH="$PATH" LC_ALL=C LANG=C HOME=/ TZ=UTC DEBIAN_FRONTEND=noninteractive "$@"; }
digest() { local result; result=$(sha256sum) || refuse 'Cannot hash input.'; printf '%s' "${result%% *}"; }
protected() {
  local p=$1 owner
  [[ "$p" = /* && ! -L "$p" ]] || refuse "Unsafe path $p."
  if [[ $2 = file ]]; then
    [[ -f "$p" && $(stat -c %h -- "$p") = 1 ]] || refuse "Expected one regular file at $p."
  else
    [[ -d "$p" ]] || refuse "Missing directory $p."
  fi
  while :; do
    [[ ! -L "$p" ]] || refuse "Unexpected link at $p."
    owner=$(stat -c '%u:%g:%a' -- "$p")
    [[ "$owner" =~ ^0:0:([0-7]{3,4})$ ]] && (( (8#${BASH_REMATCH[1]} & 8#022)==0 )) ||
      refuse "Use root-owned paths without other writers at $p."
    [[ "$p" != / ]] || break
    p=${p%/*}; p=${p:-/}
  done
}
platform() {
  local release=$1 id='' version='' line
  local ip="^ID=([\"']?)([a-z]+)\\1$" vp="^VERSION_ID=([\"']?)([0-9.]+)\\1$"
  while IFS= read -r line || [[ -n $line ]]; do
    case "$line" in
      ID=*) [[ -z "$id" && $line =~ $ip ]] || refuse 'Ambiguous distribution.'; id=${BASH_REMATCH[2]} ;;
      VERSION_ID=*) [[ -z "$version" && $line =~ $vp ]] || refuse 'Ambiguous version.'; version=${BASH_REMATCH[2]} ;;
    esac
  done < "$release"
  family=$id; release_id=$version; major=${version%%.*}
  case "$id:$version" in
    debian:12|debian:13)
      suite=bookworm; [[ $major = 12 ]] || suite=trixie
      roots=(ca-certificates curl gnupg openssl cryptsetup cryptsetup-bin util-linux iproute2
             xfsprogs e2fsprogs python3 tar xz-utils zstd rsync git apache2-utils)
      [[ $major = 12 ]] || roots+=(systemd-cryptsetup)
      ;;
    rocky:9.[4-9]|rocky:9.[1-9][0-9]|rocky:10.[1-9]|rocky:10.[1-9][0-9])
      roots=(ca-certificates curl gnupg2 openssl cryptsetup util-linux iproute xfsprogs e2fsprogs
             python3 tar xz zstd rsync git httpd-tools policycoreutils policycoreutils-python-utils
             libselinux-utils shadow-utils container-selinux nftables iptables-nft systemd-udev)
      [[ $major = 10 ]] || roots+=(python3.12 python3.12-libs)
      ;;
    *) refuse 'Expected Debian 12/13 or Rocky 9.4+ or 10.x.' ;;
  esac
}
engine_package() {
  case "$1" in
    docker|docker-*|docker.io|moby-*|containerd|containerd.*|containerd-*|runc|podman-docker|runsc|gvisor*|doxentriq-*) return 0 ;;
    *) return 1 ;;
  esac
}
runtime_absent() {
  [[ ! -e "$1" && ! -L "$1" ]] || refuse "Found $1. Existing runtimes and storage require IT review."
}
fresh_host() {
  local unit path state
  for unit in docker.service docker.socket containerd.service; do
    state=$(clean systemctl show --property=LoadState --value "$unit") || refuse "Cannot check $unit."
    [[ $state = not-found ]] || refuse "Found an existing $unit. Preserve this host for IT review."
    state=$(clean systemctl show --property=ActiveState --value "$unit") || refuse "Cannot check $unit."
    [[ $state = inactive ]] || refuse "$unit is changing or active."
  done
  for path in /etc/{autosoft,docker,containerd} /var/lib/{docker,containerd} /run/{docker,docker.sock,docker.pid,containerd,containerd.pid} \
      /usr/{,local/}bin/{docker,dockerd,docker-proxy,containerd,runc,runsc,containerd-shim-*} \
      /usr/{,local/}{lib,libexec}/docker /usr/lib64/doxentriq-runtime /usr/share/doxentriq-{engine,cli,containerd,compose} \
      /usr/local/bin/gvisor-bin /dev/mapper/autosoft-data /usr/local/sbin/autosoft \
      /{etc,run,usr/lib,usr/local/lib}/systemd/system/{,multi-user.target.wants/,sockets.target.wants/}{docker.service,docker.socket,containerd.service}{,.d}; do
    runtime_absent "$path"
  done
}
inventory() {
  if [[ $family = debian ]]; then
    local audit
    audit=$(clean dpkg --audit) || refuse 'Cannot read package state.'
    [[ -z "$audit" ]] || refuse 'There is a pending package operation. Ask IT to reconcile it first.'
    clean dpkg-query -W -f='${db:Status-Status} ${Package} ${Version} ${Architecture}\n' |
      awk '$1=="installed"{print $2,$3,$4}' | sort
  else
    clean rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' | sort
  fi
}
rocky10_modules() {
  local evr file magic expected rc=0
  kernel_release=$(clean uname -r) || refuse 'Cannot determine the running Rocky kernel.'
  [[ $kernel_release =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+(\.[0-9]+)*\.el10(_[0-9]+)?\.x86_64$ ]] ||
    refuse 'Use the standard Rocky 10 x86_64 kernel for this VM.'
  evr="0:${kernel_release%.x86_64}"
  grep -Fxq "kernel-core $evr x86_64" <<< "$baseline" ||
    refuse 'The running kernel does not match an installed Rocky kernel-core. Ask IT to reconcile the VM and reboot.'
  file=$(clean modinfo -k "$kernel_release" -F filename xt_addrtype 2>/dev/null) || rc=$?
  if (( rc == 0 )); then
    [[ $file != '(builtin)' ]] || return 0
    expected="/lib/modules/$kernel_release/kernel/net/netfilter/xt_addrtype.ko"
    case "${file#/usr}" in
      "$expected"|"$expected.xz"|"$expected.zst"|"$expected.gz") ;;
      *) refuse 'Unexpected xt_addrtype module location. Ask IT to check the running kernel.' ;;
    esac
    magic=$(clean modinfo -k "$kernel_release" -F vermagic xt_addrtype) ||
      refuse 'Cannot inspect the xt_addrtype kernel module.'
    [[ ${magic%% *} == "$kernel_release" ]] || refuse 'xt_addrtype was built for another kernel.'
    return 0
  fi
  (( rc == 1 )) || refuse 'Cannot inspect xt_addrtype. Ask IT to check the distribution kmod tools.'
  extra_request="kernel-modules-extra-$kernel_release"
  extra_identity="$evr x86_64"
  if grep -Fxq "kernel-modules-extra $extra_identity" <<< "$baseline"; then
    refuse "$extra_request is installed but xt_addrtype is unavailable. Ask IT to inspect the module files and indexes."
  fi
  missing+=("$extra_request")
}
observe() {
  local package version arch extra
  installed=(); missing=()
  kernel_release=''; extra_request=''; extra_identity=''
  baseline=$(inventory) || refuse 'Cannot read the installed package inventory.'
  [[ -n "$baseline" ]] || refuse 'No installed packages were identified.'
  while read -r package version arch extra; do
    [[ $package =~ ^[a-zA-Z0-9_][a-zA-Z0-9+._-]*$ && $version && $arch && ! $extra ]] || refuse 'Unexpected installed package identity.'
    if engine_package "$package"; then refuse "Found existing $package. This tool is for fresh VMs."; fi
    case "$family:$arch" in
      debian:amd64|debian:all|rocky:x86_64|rocky:noarch) installed[$package]=native ;;
      *) if [[ ! -v installed[$package] ]]; then installed[$package]=foreign; fi ;;
    esac
  done <<< "$baseline"
  for package in "${roots[@]}"; do
    [[ ${installed[$package]:-} == native ]] || missing+=("$package")
  done
  if [[ $family:${major:-} == rocky:10 ]]; then rocky10_modules; fi
}

debian_key() {
  local root=$1
  key="$root/debian-archive-keyring.gpg"
  # Trixie may expose the transition filename as a package-owned alias.
  # Accept only the known target in this directory, with no second link.
  if [[ -L $key ]]; then
    protected "$root" directory
    case "$(readlink -- "$key")" in
      debian-archive-keyring.pgp|"$root/debian-archive-keyring.pgp") key="$root/debian-archive-keyring.pgp" ;;
      *) refuse 'Unexpected Debian distribution keyring link.' ;;
    esac
  fi
}
debian_lines() {
  local path
  for path in "$@"; do
    [[ -e "$path" ]] || continue
    protected "$path" file
    case "$path" in
      *.list)
        awk '$1=="deb" && $4=="main"{print $2,$3}
             $1=="deb" && $2=="[signed-by=/usr/share/keyrings/debian-archive-keyring.gpg]" && $5=="main"{print $3,$4}' "$path"
        ;;
      *.sources)
        awk 'BEGIN{RS="";FS="\n"}
          {
            types=uri=suites=main=enabled=key=""
            for(i=1;i<=NF;i++){
              split($i,f,/[ \t]+/)
              if(f[1]=="Types:") types=f[2]
              if(f[1]=="URIs:" && !f[3]) uri=f[2]
              if(f[1]=="Suites:") suites=$i
              if(f[1]=="Components:") main=f[2]
              if(f[1]=="Enabled:") enabled=f[2]
              if(f[1]=="Signed-By:") key=f[2]
            }
            if(types=="deb" && main=="main" && uri && (enabled=="" || enabled=="yes") &&
              (key=="" || key=="/usr/share/keyrings/debian-archive-keyring.gpg" ||
               key=="/usr/share/keyrings/debian-archive-keyring.pgp")){
              n=split(suites,f,/[ \t]+/)
              for(i=2;i<=n;i++) print uri,f[i]
            }
          }' "$path"
        ;;
    esac
  done
}
debian_sources() {
  local uri pocket path base='' security=''
  declare -A seen=()
  while read -r uri pocket; do
    case "$pocket" in "$suite"|"$suite-security"|"$suite-updates") ;; *) continue ;; esac
    case "$uri" in
      mirror+file:///etc/apt/mirrors/debian.list|mirror+file:///etc/apt/mirrors/debian-security.list)
        path=${uri#mirror+file://}
        protected "$path" file
        uri=$(awk 'NF && $1 !~ /^#/{print $1; n++} END{exit n!=1}' "$path") || refuse 'Expected one Debian mirror.'
        ;;
    esac
    uri=${uri%/}
    [[ "$uri" =~ ^https?://(deb\.debian\.org/debian|((deb|security)\.debian\.org/debian-security))$ ]] || continue
    if [[ $pocket == "$suite-security" ]]; then
      [[ $uri == */debian-security ]] || continue
      security=yes
    else
      [[ $uri == */debian ]] || continue
      if [[ $pocket = "$suite" ]]; then base=yes; fi
    fi
    [[ ! -v seen[$pocket] ]] || continue
    seen[$pocket]=1
    printf 'deb [arch=amd64 signed-by=%s] %s %s main\n' "$key" "$uri" "$pocket"
  done
  [[ $base && $security ]] || refuse 'Expected enabled Debian main and security sources on official Debian mirrors.'
}
debian_plan() {
  install -d -m 0755 "$stage/lists"
  # Use a private APT configuration, indexes and archive cache. Do not run
  # system-wide APT update hooks or fall back to any third-party source.
  printf '%s\n' 'Dir::Etc::parts "-";' 'Dir::Etc::main "-";' > "$stage/apt.conf"
  chmod 0644 "$stage/apt.conf"
  local -a apt=(env APT_CONFIG="$stage/apt.conf" apt-get
    -o Dir::Etc::sourcelist="$stage/sources.list" -o Dir::Etc::sourceparts=-
    -o Dir::State::lists="$stage/lists" -o Dir::Cache::archives="$stage/files"
    -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Acquire::Languages=none
    -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false)
  chmod 0644 "$stage/sources.list"
  clean "${apt[@]}" update --error-on=any
  clean "${apt[@]}" -y --no-install-recommends --no-upgrade --no-remove --download-only install "${missing[@]}"
}

rocky_sources() {
  local path id name check enabled signed url mirror pin origin
  declare -A seen=()
  for path in "$@"; do
    protected "$path" file
    while read -r id check enabled signed url; do
      [[ $enabled == 1 && $check == 1 && $signed == "file://$key" ]] || continue
      case "$id" in baseos) name=BaseOS ;; appstream) name=AppStream ;; *) continue ;; esac
      mirror='mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo='"$name"'-$releasever'
      pin='baseurl=https://dl.rockylinux.org/pub/rocky/$releasever/'"$name"'/$basearch/os'
      origin='baseurl=https://dl.rockylinux.org/pub/rocky/'"$major/$name/x86_64/os"
      # Use the first-party HTTPS origin for these exact installed Rocky
      # repositories. A disposable installroot lacks the host's rltype macro.
      case "${url%/}" in
        "$mirror"|"$mirror"'$rltype'|"$pin"|"$origin") url="$origin/" ;;
        *) refuse "Expected an official Rocky mirror list or download server for $id." ;;
      esac
      [[ ! -v seen[$id] ]] || refuse "Duplicate Rocky $id."
      seen[$id]=1
      printf '[%s]\nname=%s\n%s\nenabled=1\nsslverify=1\ngpgcheck=1\ngpgkey=file://%s\nskip_if_unavailable=0\n\n' \
        "$id" "$name" "$url" "$key"
    done < <(awk '
      function emit(){
        if(id=="[baseos]" || id=="[appstream]") print substr(id,2,length(id)-2),check,enabled,signed,url
      }
      BEGIN{FS="="}
      /^[[:space:]]*[#;]/ {next}
      {gsub(/[ \t\r]/,"")}
      /^\[/ {emit();id=$0; check=0;enabled=1;signed="-";url="-";next}
      $1=="enabled" {enabled=$2}
      $1=="gpgcheck" {check=$2}
      $1=="gpgkey" {signed=$2}
      ($1=="baseurl" || $1=="mirrorlist") && $2 {url=$0}
      END{emit()}' "$path")
  done
  [[ -v seen[baseos] && -v seen[appstream] ]] || refuse 'Expected enabled BaseOS and AppStream with Rocky package signature checks.'
}
rocky_plan() {
  # Isolate all DNF transactions, including automatic key import, in a copy
  # of the guest RPM database. A second keyring verifies only the distro key.
  local db copy="$stage/root" copied
  db=$(clean rpm --eval '%_dbpath')
  case "$db" in /var/lib/rpm|/usr/lib/sysimage/rpm) ;; *) refuse 'Unexpected system RPM database.' ;; esac
  install -d -m 0700 "$copy$db" "$copy/etc/pki/rpm-gpg" "$copy/etc/dnf/vars" "$stage/keydb" "$stage/repositories"
  cp -- "$db/rpmdb.sqlite" "$copy$db/"
  if [[ -s "$db/rpmdb.sqlite-wal" ]]; then cp -- "$db/rpmdb.sqlite-wal" "$copy$db/"; fi
  copied=$(clean rpm --dbpath "$copy$db" -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' | sort)
  [[ $copied == "$baseline" ]] || refuse 'RPM state changed during planning.'
  cp -- "$key" "$copy$key"
  cp -- "$stage/sources.list" "$stage/repositories/distro.repo"
  clean rpm --dbpath "$stage/keydb" --initdb
  clean rpmkeys --dbpath "$stage/keydb" --import "$key"
  if ! clean dnf --noplugins --installroot="$copy" --releasever="$major" --setopt=reposdir="$stage/repositories" \
    --setopt=install_weak_deps=False --setopt=gpgcheck=1 --setopt=keepcache=True \
    --disablerepo='*' --enablerepo=baseos --enablerepo=appstream --downloadonly --downloaddir="$stage/files" \
    -y install "${missing[@]}"; then
    if [[ $extra_request ]]; then
      refuse "Cannot resolve the transaction including $extra_request. If Rocky no longer offers this build, ask IT to update the VM and reboot separately, then run --plan again."
    fi
    refuse 'Cannot resolve or download the Rocky package proposal.'
  fi
}
sources() {
  if [[ $family = debian ]]; then
    debian_lines /etc/apt/sources.list /etc/apt/sources.list.d/*.{list,sources} | debian_sources
  else
    rocky_sources /etc/yum.repos.d/*.repo
  fi
}
identify() {
  local archive=$1 verdict
  if [[ $family = debian ]]; then
    clean dpkg-deb --show --showformat='${Package} ${Version} ${Architecture}\n' "$archive"
  else
    verdict=$(clean rpmkeys --dbpath "$stage/keydb" --checksig --verbose "$archive" 2>&1) ||
      refuse "Rocky package verification failed for ${archive##*/}."
    grep -Eq 'Signature[^:]*: OK$' <<< "$verdict" || refuse 'A Rocky package has no verified signature.'
    if grep -Eq ':[[:space:]]+(NOKEY|NOT OK|BAD|NOTTRUSTED|UNSIGNED)' <<< "$verdict"; then
      refuse 'A Rocky signature or integrity check failed.'
    fi
    clean rpm --dbpath "$stage/keydb" -qp --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' "$archive"
  fi
}

proposal() {
  local archive name version arch extra row bytes sha file script_hash baseline_hash sources_hash key_hash
  local -a rows=()
  additions=()
  if [[ $family = debian ]]; then files=("$stage"/files/*.deb); else files=("$stage"/files/*.rpm); fi
  (( ${#files[@]} > 0 && ${#files[@]} <= 512 )) || refuse 'Empty or excessive package transaction.'
  for archive in "${files[@]}"; do
    file=${archive##*/}
    [[ $file =~ ^[[:alnum:]][[:alnum:]%+:._~^-]+$ ]] || refuse 'Unexpected archive name.'
    protected "$archive" file
    row=$(identify "$archive") || refuse "Cannot verify $file."
    read -r name version arch extra <<< "$row"
    [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9+._-]*$ && $version =~ ^[[:alnum:]][[:alnum:]%+:._~^-]*$ &&
       $row == "$name $version $arch" ]] || refuse "Invalid identity for $file."
    case "$family:$arch" in debian:amd64|debian:all|rocky:x86_64|rocky:noarch) ;; *) refuse "Unexpected architecture $arch." ;; esac
    if engine_package "$name"; then refuse "An engine package ($name) cannot be added."; fi
    case "$name" in
      kernel-modules-extra|kernel-modules)
        # Allow the matching kernel-modules dependency on minimal images.
        # Other install-only builds may coexist but none can be replaced.
        [[ $family:${major:-} == rocky:10 && $extra_request && $row == "$name $extra_identity" ]] ||
          refuse 'Only the required modules for the running Rocky 10 kernel are allowed.'
        if grep -Fxq "$row" <<< "$baseline"; then refuse "Cannot replace installed $row."; fi ;;
      kernel|kernel-*|linux-image-*|grub*|openssh-server*|systemd|rocky-repos|rocky-gpg-keys|rocky-release)
        refuse "A system change ($name) requires separate IT review." ;;
      *) [[ ! -v installed[$name] ]] ||
           refuse "The solver proposed replacing $name. Ask IT to update the VM separately first." ;;
    esac
    [[ ! -v additions[$name] ]] || refuse "Duplicate package $name."
    additions[$name]="$row"
    bytes=$(stat -c %s -- "$archive")
    sha=$(digest < "$archive")
    rows+=("add $row $bytes $sha $file")
  done
  for name in "${missing[@]}"; do
    if [[ $name == "$extra_request" ]]; then name=kernel-modules-extra; fi
    [[ -v additions[$name] ]] || refuse "No exact package was downloaded for $name."
  done
  script_hash=$(digest < "$0")
  baseline_hash=$(digest <<< "$baseline")
  sources_hash=$(digest < "$stage/sources.list")
  key_hash=$(digest < "$key")
  {
    printf 'job=%s\nissued=%s\nplatform=%s-%s-x86_64\n' "${stage##*/}" "$issued" "$family" "$release_id"
    if [[ $kernel_release ]]; then printf 'runningKernel=%s\n' "$kernel_release"; fi
    printf 'script=%s\ninventory=%s\nsources=%s\nkey=%s\n' \
      "$script_hash" "$baseline_hash" "$sources_hash" "$key_hash"
    printf '%s\n' "${rows[@]}"
  } > "$stage/$mode.txt"
}
transaction() {
  # Only reviewed, local files. Neither tool resolves or downloads dependencies.
  local -a args=()
  if [[ $1 = test ]]; then
    if [[ $family = debian ]]; then args=(--dry-run); else args=(--test); fi
  fi
  if [[ $family = debian ]]; then
    clean dpkg "${args[@]}" --install "${files[@]}"
  else
    clean rpm --install "${args[@]}" "${files[@]}"
  fi
}
review() {
  if [[ $extra_request ]]; then
    printf 'Add modules for %s to supply xt_addrtype. Vendor hooks may rebuild module indexes and initramfs. No kernel upgrade or reboot.\n' "$kernel_release"
  fi
  printf '%s\n' 'Only the following additions are requested. Vendor installation scripts and triggers will run.' \
    'Each add row gives the package, version, architecture, bytes, SHA256 and local filename.' \
    "Installation retains the transaction record in $journal/${stage##*/}."
  cat "$stage/sources.list" "$stage/$mode.txt"
}
unconfirmed() {
  refuse "Unconfirmed package operation at $1. Preserve all records for IT reconciliation before proceeding."
}
journal_check() {
  # Installed names alone cannot attest to successful package scripts or a
  # completed inventory check. Even a new plan must stop on uncertain work.
  local entry job attempt confirmation
  local -a rows
  if [[ -e "$journal" || -L "$journal" ]]; then
    protected "$journal" directory
    for entry in "$journal"/*; do
      job=${entry##*/}
      [[ $job =~ ^job\.[a-zA-Z0-9]{10}$ ]] || unconfirmed "$entry"
      protected "$entry" directory
      attempt="$entry/attempt"
      confirmation="$entry/confirmed"
      [[ -f "$attempt" && -f "$confirmation" ]] || unconfirmed "$entry"
      protected "$attempt" file
      protected "$confirmation" file
      [[ $(stat -c %s -- "$attempt") == 130 && $(stat -c %s -- "$confirmation") == 65 ]] ||
        unconfirmed "$entry"
      mapfile -t rows < "$attempt"
      [[ ${#rows[@]} == 2 && ${rows[0]} =~ ^[0-9a-f]{64}$ && ${rows[1]} =~ ^[0-9a-f]{64}$ &&
         $(< "$confirmation") == "$(digest < "$attempt")" ]] || unconfirmed "$entry"
    done
  fi
  if [[ -e "$cache" || -L "$cache" ]]; then
    protected "$cache" directory
    # Older installers retained only this marker. Never infer success.
    for attempt in "$cache"/job.*/attempt; do
      protected "$attempt" file
      job=${attempt%/*}
      entry="$journal/${job##*/}"
      [[ -f "$entry/confirmed" && $(stat -c %s -- "$attempt") == 65 ]] || unconfirmed "$attempt"
      IFS= read -r confirmation < "$entry/attempt" || unconfirmed "$entry"
      [[ $(< "$attempt") == "$confirmation" ]] || unconfirmed "$attempt"
    done
  fi
}
begin_attempt() {
  local entry="$journal/${stage##*/}" projected
  projected=$(digest <<< "$1")
  protected "${journal%/*}" directory
  if [[ ! -e "$journal" && ! -L "$journal" ]]; then mkdir -m 0700 "$journal"; fi
  protected "$journal" directory
  mkdir -m 0700 "$entry"
  (set -o noclobber; printf '%s\n' "$approval" "$projected" > "$entry/attempt")
  sync -f "$entry/attempt"
  (set -o noclobber; printf '%s\n' "$approval" > "$stage/attempt")
  sync -f "$stage/attempt"
}
confirm_attempt() {
  local entry="$journal/${stage##*/}" result
  result=$(digest < "$entry/attempt")
  (set -o noclobber; printf '%s\n' "$result" > "$entry/confirmed")
  sync -f "$entry/confirmed"
}
prepare() {
  journal_check
  stage=$(mktemp -d "$cache/job.XXXXXXXXXX")
  chmod 0755 "$stage"
  install -d -m 0755 "$stage/files"
  sources > "$stage/sources.list"
  printf '%s\n' 'Downloading distribution packages for review. No installation yet.'
  if [[ $family = debian ]]; then debian_plan; else rocky_plan; fi
  issued=$(date +%s)
  proposal
  transaction test
  review
  approval=$(digest < "$stage/plan.txt")
  (set -o noclobber; cat "$stage/plan.txt" > "$cache/$approval.plan")
  printf 'Approval SHA256 %s\n' "$approval"
  printf 'After review, within one hour run sudo /bin/bash -p %q --install %s\n' "$0" "$approval"
}
check_time() {
  local now
  now=$(date +%s)
  (( issued <= now && now - issued < 3600 )) || refuse 'Proposal expired. Run --plan again.'
}
apply() {
  local record="$cache/$approval.plan" job timestamp expected readback
  protected "$record" file
  [[ $(digest < "$record") == "$approval" ]] || refuse 'Proposal digest mismatch.'
  { read -r job; read -r timestamp; } < "$record"
  [[ $job =~ ^job=job\.[a-zA-Z0-9]{10}$ && $timestamp =~ ^issued=[0-9]{10}$ ]] || refuse 'Invalid proposal header.'
  issued=${timestamp#issued=}
  check_time
  stage="$cache/${job#job=}"
  protected "$stage" directory
  protected "$stage/files" directory
  protected "$stage/sources.list" file
  [[ ! -e "$stage/attempt" && ! -L "$stage/attempt" && ! -e "$journal/${stage##*/}" ]] ||
    refuse 'This proposal was attempted. Ask IT to check package state.'
  journal_check
  local current_sources
  current_sources=$(sources | digest)
  [[ $current_sources == "$(digest < "$stage/sources.list")" ]] || refuse 'Distribution sources changed. Run --plan again.'
  proposal
  [[ $(digest < "$stage/install.txt") == "$approval" ]] || refuse 'Host, script or packages changed. Run --plan again.'
  transaction test
  review
  fresh_host
  readback=$(inventory) || refuse 'Cannot recheck the package inventory.'
  [[ "$readback" == "$baseline" ]] || refuse 'Installed packages changed. Run --plan again.'
  expected=$(printf '%s\n' "$baseline" "${additions[@]}" | sort)
  check_time
  begin_attempt "$expected"
  check_time
  transaction add || refuse 'Installation failed. Do not retry blindly. Reconcile package state with IT.'
  observe
  [[ "$baseline" == "$expected" && ${#missing[@]} == 0 ]] || refuse 'Post-install inventory differs. Ask IT to check package state.'
  confirm_attempt
  printf 'Installed %s additions and verified the complete package inventory.\n' "${#files[@]}"
}
main() {
  case "${1:-}" in
    --help|-h) usage; exit 0 ;;
    --status|--plan) [[ $# == 1 ]] || { usage; exit 64; } ;;
    --install) [[ $# == 2 && $2 =~ ^[0-9a-f]{64}$ ]] || { usage; exit 64; }; approval=$2 ;;
    *) usage; exit 64 ;;
  esac
  [[ $EUID = 0 && $- == *p* ]] || refuse 'Use sudo /bin/bash -p with a trusted copy of this script.'
  [[ $(uname -m) = x86_64 ]] || refuse 'Only x86_64 guests are supported.'
  mode=${1#--}
  shopt -s nullglob
  platform /usr/lib/os-release
  fresh_host
  observe
  journal_check
  printf 'Doxentriq prerequisites on %s %s. This is separate from platform installation.\n' "$family" "$release_id"
  if (( ${#missing[@]} )); then
    printf 'Missing packages: %s\n' "${missing[*]}"
    if [[ $mode == status ]]; then exit 3; fi
  elif [[ $mode != install ]]; then
    printf '%s\n' 'All requested packages are present. No transaction is necessary.'
    if ! clean git --no-lazy-fetch --version >/dev/null 2>&1; then
      printf '%s\n' 'This Git lacks --no-lazy-fetch. Company Git production requires separate IT review.'
    fi
    exit 0
  fi
  if [[ $family = debian ]]; then debian_key /usr/share/keyrings
  else key="/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-$major"; fi
  protected "$key" file
  protected /var/cache directory
  if [[ ! -e "$cache" && ! -L "$cache" ]]; then mkdir -m 0755 "$cache"; fi
  protected "$cache" directory
  exec 9< "$cache"
  flock -n 9 || refuse 'Another prerequisite operation is running.'
  if [[ $mode = plan ]]; then prepare; else apply; fi
}
main "$@"
