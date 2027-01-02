#!/usr/bin/env python3
"""Actual DU + RT host process transition, only fresh isolated net/PID namespace.

RT synthetic identity and actual foreground daemon; host-platform path/SELinux
adapter and synthetic KSU attestation. No physical network or production state.
Invoke as root in a fresh network and PID namespace, with actual outer namespace
identities in RT_OUTER_NETNS/RT_OUTER_PIDNS and private /proc mounted. Evidence remains in /run.
"""
import argparse, gzip, shutil, signal, hashlib, io, json, os, pathlib, socket, subprocess as sp, tarfile, tempfile, time, zipfile

P=pathlib.Path
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--fixture-tar',type=P,required=True)
ap.add_argument('--fixture-native-zip',type=P,required=True)
ap.add_argument('--host-rt',type=P,required=True)
ap.add_argument('--du-bin-dir',type=P,required=True)
ap.add_argument('--fresh-no-standalone',action='store_true')
a=ap.parse_args()
assert os.getuid()==0 and os.environ.get('RT_OUTER_NETNS') and os.readlink('/proc/self/ns/net')!=os.environ['RT_OUTER_NETNS']
assert {x['ifname'] for x in json.loads(sp.check_output(['ip','-j','link']))}=={'lo'}
assert not sp.check_output(['ip','route','show','default']).strip()
assert not sp.check_output(['ip','-6','route','show','default']).strip()
assert os.environ.get('RT_OUTER_PIDNS') and os.readlink('/proc/self/ns/pid')!=os.environ['RT_OUTER_PIDNS'], 'requires a fresh PID namespace and private proc'
root=P(tempfile.mkdtemp(prefix='rt-du-transition-',dir='/run'));print('FIXTURE',root,flush=True)
state=root/'du'; rt=root/'rt'; mod=root/'module'; old=root/'old-module'; pending=root/'modules_update'; sockdir=root/'sock'; sock=root/'control.sock'; tools=root/'tools'
dirs=[state,state/'trust',state/'ksu-readiness',mod,pending,sockdir,sockdir/'du-ready',tools]
if not a.fresh_no_standalone:dirs += [rt,old,old/'bin']
for p in dirs:
    p.mkdir(mode=0o700);p.chmod(0o700)
# Mixed V1/V2 host: the shared anchor is traversal only, not readable.
state.chmod(0o711)
sockdir.chmod(0o750)
(root/'packages.list').write_text('')
with zipfile.ZipFile(a.fixture_native_zip) as z:
    (mod/'module.prop').write_bytes(z.read('module.prop'))
# Retained full fallback: fixture placeholder only; actual old-mode RT below
# executes the real host daemon using the exact same disposable state.
if not a.fresh_no_standalone:
    (old/'module.prop').write_text('id=rusttier-one\nversion=v0.1.0\nversionCode=100\n')
    (old/'bin/rusttier-one').write_text('#!/bin/sh\nexit 99\n');(old/'bin/rusttier-one').chmod(0o700)
    (old/'disable').touch()
    (old/'service.sh').write_text('#!/bin/sh\nsleep 30\n');(old/'service.sh').chmod(0o700)
    conf=rt/'ksu.conf';conf.write_text(f'APP_PACKAGE=org.rusttier.android.ksu\nSOCKET_DIR={sockdir}\nSOCKET_PATH={sockdir}/rusttier.sock\nROUTE_TABLE=250\nROUTE_RULE_PRIORITY=9500\n');conf.chmod(0o600)
marker=state/'ksu-readiness/rusttier-one-du-substrate.json';marker.write_text('{}');marker.chmod(0o600)
for name,body in {'getenforce':'echo Enforcing','getprop':'echo 1','chcon':'exit 0','ls':'case "$1" in -Z|-Zd) echo u:object_r:rusttier_sock_file:s0;; *) exec /usr/bin/ls "$@";; esac'}.items():
    p=tools/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o700)
rtbin=a.host_rt.resolve(); du=a.du_bin_dir.resolve(); sample=a.fixture_tar.resolve()
procs=[]; logs=[]
def launch(argv,name):
    f=(root/name).open('w');logs.append(f);p=sp.Popen(argv,stdout=f,stderr=f,start_new_session=True);procs.append(p);return p

def wait(fn,seconds=40):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if value:=fn():return value
        except (OSError,AssertionError,ValueError):pass
        time.sleep(.1)
    raise AssertionError('fixture wait timed out')

def business():
    token=(rt/'authtoken.secret').read_text().strip()  # fixture credential only
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2);s.connect(str(sockdir/'rusttier.sock'))
        s.sendall(f'GET /status HTTP/1.1\r\nHost: localhost\r\nX-ZT1-Auth: {token}\r\nConnection: close\r\n\r\n'.encode())
        response=s.makefile('rb').read();assert response.startswith(b'HTTP/1.1 200 ');return True

def rules():
    return tuple(sp.check_output(['ip',family,'rule','show'],text=True) for family in ('-4','-6'))

try:
    baseline=rules()
    # Initialize a disposable identity in a network namespace with no egress.
    identity_hash=None
    if not a.fresh_no_standalone:
        initial=launch([rtbin,'-U','-D',rt,'--headless','--initialize-identity','--bind','127.0.0.1','--port','0','--management-socket',sockdir/'rusttier.sock','--management-allow-peer-uid','0'],'init.log')
        wait(business); initial.terminate();assert initial.wait(timeout=15)==0
        identity_hash=hashlib.sha256((rt/'identity.secret').read_bytes()).digest()
        assert not (sockdir/'rusttier.sock').exists()
    with tarfile.open(sample,'r:gz') as t:
        payload={m.name:t.extractfile(m).read() for m in t.getmembers() if m.name.startswith('payload/')};base=json.load(t.extractfile('manifest.json'))
    assert base['key_id'].startswith('fixture-')
    # Adapt only host platform paths and policy adapter. Entire signed revision
    # validation, strict substrate, launcher and actual RT daemon execute.
    substitutions={'/system/bin/sh':'/bin/sh','/data/local/droidunit':str(state),'/data/adb/modules/rusttier-one-du-substrate':str(mod),'/data/adb/modules/rusttier-one':str(old),'/data/adb/modules_update':str(pending),'/data/adb/rusttier-one':str(root/'legacy-state'),'/data/local/rusttier-one':str(rt),'/dev/rusttier-one':str(sockdir),'/data/system/packages.list':str(root/'packages.list')}
    # Run actual hybrid native attestation code, with only host platform paths
    # and SELinux/getprop mocked. Prove a stale endpoint revokes any prior marker.
    with zipfile.ZipFile(a.fixture_native_zip) as z:
        for name in ('service.sh','common.sh','du-common.sh','customize.sh'):
            text=z.read(name).decode()
            for source,target in substitutions.items():text=text.replace(source,target)
            path=mod/name;path.write_text(text);path.chmod(0o700)
    provider_env=dict(os.environ,PATH=f'{tools}:/usr/bin:/bin')
    def provider_refuses():
        rejected=sp.run(['/bin/sh',mod/'service.sh'],env=provider_env,capture_output=True,timeout=10)
        assert rejected.returncode!=0 and not marker.exists()
    def customize():
        # Mock only KSU installer UI/perms hooks, run actual staged customize.
        sp.run(['/bin/sh','-c','abort(){ echo "$*" >&2; exit 1; }; ui_print(){ :; }; set_perm_recursive(){ :; }; set_perm(){ :; }; ARCH=arm64; MODPATH="$1"; . "$1/customize.sh"','fixture',mod],env=provider_env,check=True,timeout=10)
    if a.fresh_no_standalone:
        customize();assert not rt.exists(), 'installer must not create state before boot'
        (pending/'rusttier-one').mkdir();provider_refuses();assert not rt.exists();(pending/'rusttier-one').rmdir()
        rt.mkdir(mode=0o700);(rt/'ksu.conf').write_text('partial');(rt/'ksu.conf').chmod(0o600)
        provider_refuses();assert not (rt/'droidunit.fresh').exists() and not (rt/'identity.secret').exists()
        (rt/'ksu.conf').unlink();rt.rmdir()
        legacy=root/'legacy-state';legacy.mkdir(mode=0o700);provider_refuses();assert not rt.exists();legacy.rmdir()
        record=root/'rt.du-provisioned';record.write_text('rusttier-one-du-state-v1\n');record.chmod(0o600)
        provider_refuses();assert not rt.exists() and record.exists();record.unlink()
        print('PASS: no-standalone install leaves state absent until boot; old staged/partial/legacy state denied',flush=True)
    else:
        (old/'disable').unlink();provider_refuses();(old/'disable').touch()
        (pending/'rusttier-one').mkdir();provider_refuses();(pending/'rusttier-one').rmdir()
        old_supervisor=launch(['/bin/sh',old/'service.sh'],'old-supervisor.log')
        sup=rt/'ksu-supervisor.pid';sup.write_text(str(old_supervisor.pid)+'\n')
        # The old supervisor is live even though its module is marked disabled.
        wait(lambda:old_supervisor.poll() is None and b'/old-module/service.sh' in P(f'/proc/{old_supervisor.pid}/cmdline').read_bytes())
        provider_refuses();old_supervisor.terminate();old_supervisor.wait(timeout=10);sup.unlink()
    stale=sockdir/'rusttier.sock';stale.write_text('fixture foreign entry')
    rejected=sp.run(['/bin/sh',mod/'service.sh'],env=provider_env,capture_output=True,timeout=10)
    assert rejected.returncode!=0 and not marker.exists() and stale.read_text()=='fixture foreign entry'
    stale.unlink()
    sp.run(['/bin/sh',mod/'service.sh'],env=provider_env,check=True,timeout=10)
    attestation=json.loads(marker.read_text());assert attestation['id']=='rusttier-one-du-substrate' and attestation['daemon_owner']=='droidunit' and attestation['substrate_ready'] is True
    assert attestation['module_prop_sha256']==hashlib.sha256((mod/'module.prop').read_bytes()).hexdigest()
    assert attestation['boot_id']==P('/proc/sys/kernel/random/boot_id').read_text().strip()
    assert marker.stat().st_mode&0o777==0o600
    if a.fresh_no_standalone:
        assert {p.name for p in rt.iterdir()}=={'ksu.conf','droidunit.fresh'}
        assert (rt/'droidunit.fresh').read_text()=='rusttier-one-du-fresh-v1\n'
    for name in ('launch-daemon','common.sh','du-common.sh'):
        text=payload[f'payload/bin/{name}'].decode()
        for source,target in substitutions.items():text=text.replace(source,target)
        if name=='launch-daemon':
            text=text.replace('umask 077','umask 077\nexport PATH='+str(tools)+':/usr/bin:/bin',1)
            text=text.replace('exec "$BIN/rusttier-one"',f'if [ -f "{state}/pending-operation.json" ]; then echo transition >> "{root}/spawn-evidence"; fi\nexec "$BIN/rusttier-one"')
            text=text.replace(' -U -D "$STATE_DIR" --du-managed',' -U -D "$STATE_DIR" --bind 127.0.0.1 --port 0 --du-managed')
        payload[f'payload/bin/{name}']=text.encode()
    # Keep package small; strip an exact copy of the host debug ELF, not original.
    stripped=root/'host-rt';sp.run(['cp',rtbin,stripped],check=True);sp.run(['strip','--strip-debug',stripped],check=True)
    payload['payload/bin/rusttier-one']=stripped.read_bytes()
    key=root/'fixture.pem';pub=root/'pub.der'
    sp.run(['openssl','genpkey','-algorithm','ED25519','-out',key],check=True)
    sp.run(['openssl','pkey','-in',key,'-pubout','-outform','DER','-out',pub],check=True)
    trust=state/'trust/fixture-rt-transition.pub';trust.write_bytes(pub.read_bytes()[12:]);trust.chmod(0o600)
    def archive(version):
        m=base.copy();m['version']=version;m['key_id']='fixture-rt-transition';m['requires_ksu']=[]
        m['services']=[dict(base['services'][0],readiness={'kind':'unix_socket','path':str(sockdir/'du-ready/ready.sock'),'timeout_ms':45000})]
        m['files']=[dict(path=n,sha256=hashlib.sha256(b).hexdigest(),size=len(b),executable=n.startswith('payload/bin/')) for n,b in sorted(payload.items())]
        raw=json.dumps(m,sort_keys=True,separators=(',',':')).encode();msg=root/'message';sig=root/'sig';msg.write_bytes(b'DroidUnit package v1\0'+raw)
        sp.run(['openssl','pkeyutl','-sign','-rawin','-inkey',key,'-in',msg,'-out',sig],check=True)
        out=root/f'{version}.du.tar.gz'
        with out.open('xb') as stream,gzip.GzipFile(fileobj=stream,filename='',mtime=0,mode='wb') as gz,tarfile.open(fileobj=gz,mode='w',format=tarfile.USTAR_FORMAT) as t:
            for n,b in {'manifest.json':raw,'manifest.sig':sig.read_bytes(),**payload}.items():
                h=tarfile.TarInfo(n);h.size=len(b);h.mode=0o755 if n.startswith('payload/bin/') else 0o644;t.addfile(h,io.BytesIO(b))
        return out
    one=archive('0.1.0+fixture.1');two=archive('0.1.0+fixture.2');key.unlink()
    d=launch([du/'droidunitd','--allow-uid','0','--state-dir',state,'--socket',sock],'droidunit.log')
    def cli(*args):
        p=sp.run([du/'ductl','--socket',sock,'--timeout','90',*args],capture_output=True,text=True,timeout=100)
        print('CLI',args,p.returncode,p.stdout,p.stderr,flush=True);assert p.returncode==0
        return json.loads(p.stdout) if p.stdout.strip() else None
    def pid():
        r=cli('status','rusttier-one-du/daemon');return r.get('pid') if r.get('ready') else None
    def verify():
        wait(business);assert hashlib.sha256((rt/'identity.secret').read_bytes()).digest()==identity_hash
        assert (rt/'droidunit.generation').is_file();assert (sockdir/'du-ready/ready.sock').stat().st_mode & 0o777==0o600
        assert all('lookup 250' in line for line in rules())
    wait(lambda:sock.exists());cli('package','install',one)
    (state/'packages').chmod(0o711)
    # Even with an already-valid attestation, enabling old must block a new
    # owned DU spawn. Stop the failed desired attempt before restoring disable.
    if not a.fresh_no_standalone:
        (old/'disable').unlink();cli('service','start','rusttier-one-du/daemon')
        def owner_refused():
            status=cli('status','rusttier-one-du/daemon')
            return status['state'] in ('backoff','failed') and not status['ready'] and status['pid'] is None
        wait(owner_refused,30);assert not (rt/'droidunit.generation').exists();cli('service','stop','rusttier-one-du/daemon')
        (old/'disable').touch()
    cli('service','start','rusttier-one-du/daemon');first=wait(pid)
    if a.fresh_no_standalone:
        identity_hash=hashlib.sha256((rt/'identity.secret').read_bytes()).digest()
        assert (rt/'identity.public').is_file() and not (rt/'droidunit.fresh').exists()
        print('PASS: direct DU first identity provisioned from native one-time pristine marker',flush=True)
    verify()
    (root/'spawn-evidence').unlink(missing_ok=True);cli('package','upgrade',two);second=wait(pid);assert first!=second;verify()
    assert (root/'spawn-evidence').read_text().strip()=='transition'
    cli('service','restart','rusttier-one-du/daemon');third=wait(pid);assert third!=second;verify()
    cli('service','stop','rusttier-one-du/daemon');assert rules()==baseline
    assert not (rt/'droidunit.generation').exists() and not (sockdir/'rusttier.sock').exists() and not (sockdir/'du-ready/ready.sock').exists()
    status=cli('status');assert not status['safe_mode'] and not status['pending_operation']
    print('PASS: real RT foreground, fixture identity preserved, real policy rules created/removed, DU pending upgrade and independent restart, sockets and generation cleaned',flush=True)
    # Simulate accidental disappearance of only the state directory; retain
    # the external durable record. Never manufacture a second fresh identity.
    saved=root/'temporarily-hidden-state';rt.rename(saved)
    provider_refuses();assert not rt.exists() and (root/'rt.du-provisioned').is_file()
    saved.rename(rt)
    sp.run(['/bin/sh',mod/'service.sh'],env=provider_env,check=True,timeout=10)
    print('PASS: previously provisioned state loss refuses recreation',flush=True)
    # Actual old-mode RT restores the same synthetic identity after a clean
    # new-manager stop. This host fixture is not a real cold boot; dirty
    # on-device fallback must reboot to reset native network state.
    if not a.fresh_no_standalone:
        (mod/'disable').touch();(old/'disable').unlink()
        fallback=launch([rtbin,'-U','-D',rt,'--bind','127.0.0.1','--port','0','--management-socket',sockdir/'rusttier.sock','--management-allow-peer-uid','0','--route-table','250','--route-rule-priority','9500'],'standalone-fallback.log')
        wait(business);assert hashlib.sha256((rt/'identity.secret').read_bytes()).digest()==identity_hash
        fallback.terminate();assert fallback.wait(timeout=15)==0;assert rules()==baseline
        assert not (rt/'droidunit.generation').exists()
        print('PASS: retained standalone fallback identity and management RPC restored after exclusive clean stop',flush=True)
        (old/'disable').touch();(mod/'disable').unlink()
        # Real old removal marker must deny substrate until old module is absent.
        (old/'remove').touch();provider_refuses();assert old.exists()
        shutil.rmtree(old)  # only owned synthetic fixture module, never a live device path
        configure_hash=hashlib.sha256((rt/'ksu.conf').read_bytes()).digest()
        customize();sp.run(['/bin/sh',mod/'service.sh'],env=provider_env,check=True,timeout=10)
        cli('service','start','rusttier-one-du/daemon');wait(pid);verify()
        assert hashlib.sha256((rt/'ksu.conf').read_bytes()).digest()==configure_hash
        cli('service','stop','rusttier-one-du/daemon');assert rules()==baseline
        print('PASS: old standalone removal pending denied; after actual old absence existing identity/config and DU business RPC continue',flush=True)
    # Abrupt failure: this exact owned synthetic child cannot be replaced by
    # a new node while its generation/route state is uncertain.
    cli('service','start','rusttier-one-du/daemon');doomed=wait(pid);verify()
    exe=P(os.readlink(f'/proc/{doomed}/exe'))
    assert exe.is_relative_to(state/'packages/rusttier-one-du/revisions') and exe.name=='rusttier-one'
    os.kill(doomed,signal.SIGKILL)
    def failed_closed():
        status=cli('status','rusttier-one-du/daemon')
        return status['state'] in ('failed','quarantined') and not status['ready'] and status['pid'] is None
    wait(failed_closed,60)
    assert (rt/'droidunit.generation').exists() and hashlib.sha256((rt/'identity.secret').read_bytes()).digest()==identity_hash
    print('PASS: abrupt owned RT death retains dirty generation; DU refuses replacement',flush=True)
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=90)
            except sp.TimeoutExpired:p.kill();p.wait()
    for f in logs:f.close()
    print('evidence retained',root,flush=True)
