#!/usr/bin/env python3
"""Split an exact locally built RT standalone KSU ZIP into native substrate + signed DU.

Formal DU artifact only deterministic .du.tar.gz; fixture keys never distributable.
"""
import argparse, gzip, hashlib, io, json, os, pathlib, re, stat, subprocess, tarfile, tempfile, zipfile

HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
EXPECTED={'LICENSE','LICENSE-MPL.txt','UPSTREAM.md','META-INF/com/google/android/update-binary','META-INF/com/google/android/updater-script','module.prop','skip_mount','bin/rusttier-one','bin/rusttier-cli','customize.sh','common.sh','service.sh','action.sh','uninstall.sh','sepolicy.rule'}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data): return hashlib.sha256(data).hexdigest()

def checked_regular(path):
    require(path.is_file() and not path.is_symlink(),f'Expected regular file: {path}')
    return path.read_bytes()

def archive_info(name, mode):
    i=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0)); i.create_system=3
    i.external_attr=(stat.S_IFREG|mode)<<16
    return i

def build(args):
    require(not args.out.exists(),'Use a new output directory')
    args.out.mkdir(mode=0o700,parents=True)
    blob=checked_regular(args.standalone)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        infos=z.infolist(); require(len(infos)==len(EXPECTED) and set(z.namelist())==EXPECTED,'Unexpected standalone ZIP entries')
        require(z.testzip() is None,'ZIP CRC failure')
        for i in infos:
            require(i.create_system==3 and stat.S_IFMT(i.external_attr>>16)==stat.S_IFREG,'Non-regular ZIP entry')
        files={i.filename:(z.read(i),i) for i in infos}
    prop=dict(line.split('=',1) for line in files['module.prop'][0].decode().splitlines() if '=' in line)
    require(prop.get('id')=='rusttier-one' and 'duManaged' not in prop,'Expected standalone RT module')
    version=prop['version']; require(re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',version),'Version mismatch')
    base=int(prop['versionCode']); require(base>0 and args.version_code>base,'Thin native versionCode must be allocated above standalone')
    arch,abi={'arm64-v8a':('arm64','arm64-v8a'),'x86_64':('x86_64','x86_64')}[args.abi]
    daemon=files.pop('bin/rusttier-one')[0]
    with tempfile.TemporaryDirectory(prefix='rt-du-elf-') as td:
        path=pathlib.Path(td)/'rusttier-one'; path.write_bytes(daemon)
        subprocess.run(['python3',str(ROOT/'tests/android-elf.py'),'--abi',abi,'--executable',str(path)],check=True)
    for name in ('common.sh','service.sh','action.sh','uninstall.sh','sepolicy.rule'):
        require(files[name][0]==checked_regular(HERE.parent/name),f'Standalone source mismatch {name}')
    require(files['bin/rusttier-cli'][0]==checked_regular(HERE.parent/'rusttier-cli'),'Standalone CLI mismatch')
    require(files['customize.sh'][0]==checked_regular(HERE.parent/'customize.sh').replace(b'@ARCH@',arch.encode()),'Standalone installer mismatch')
    prop_bytes=(f'id=rusttier-one-du-substrate\nname=RustTierOne (DroidUnit substrate)\nversion={version}-du.3\nversionCode={args.version_code}\nauthor=RustTierOne\ndescription=Boot substrate only; DroidUnit owns foreground RT daemon\nduManaged=1\n').encode()
    files['module.prop']=(prop_bytes,archive_info('module.prop',0o644))
    for name in ('service.sh','action.sh','uninstall.sh','customize.sh','du-common.sh'):
        content=checked_regular(HERE/name).replace(b'@ARCH@',arch.encode()) if name=='customize.sh' else checked_regular(HERE/name)
        files[name]=(content,archive_info(name,0o755))
    files['bin/rusttier-cli']=(checked_regular(HERE/'rusttier-cli'),archive_info('bin/rusttier-cli',0o755))
    shim=args.out/f'rusttier-one-{version}-android-{arch}-du-substrate.zip'
    with zipfile.ZipFile(shim,'w') as z:
        for name,(data,info) in sorted(files.items()): z.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(shim) as z:
        require(z.testzip() is None and 'bin/rusttier-one' not in z.namelist(),'Thin ZIP verification failed')
        require(z.read('sepolicy.rule')==checked_regular(HERE.parent/'sepolicy.rule'),'SELinux policy changed')
    claim={'schema_version':1,'package':'rusttier-one-du','native_ksu':'rusttier-one-du-substrate','optional_fallback_ksu':'rusttier-one','fresh_provisioning':'one-time-native-permit','version_code':args.version_code,'module_prop_sha256':sha(prop_bytes),'native_zip_sha256':sha(shim.read_bytes()),'standalone_zip_sha256':sha(blob),'daemon_sha256':sha(daemon),'fixture_only':args.fixture_key,'android_runtime_verified':False,'network_restart_required':True}
    payload={'payload/bin/rusttier-one':(daemon,True),'payload/bin/launch-daemon':(checked_regular(HERE/'launch-daemon'),True),'payload/bin/common.sh':(checked_regular(HERE.parent/'common.sh'),True),'payload/bin/du-common.sh':(checked_regular(HERE/'du-common.sh'),True),'payload/claim.json':(json.dumps(claim,sort_keys=True,indent=2).encode()+b'\n',False)}
    manifest={'schema_version':1,'id':'rusttier-one-du','version':version[1:]+'+du.3','key_id':args.key_id,'files':[dict(path=p,sha256=sha(b),size=len(b),executable=exe) for p,(b,exe) in sorted(payload.items())],'services':[dict(id='daemon',argv=['bin/launch-daemon'],env={},depends_on=[],autostart=True,inherit_android_runtime=True,readiness={'kind':'unix_socket','path':'/dev/rusttier-one/du-ready/ready.sock','timeout_ms':45000},restart='on_failure',stop_grace_ms=60000,require_graceful_stop=True)],'requires_ksu':[dict(id='rusttier-one-du-substrate',min_version_code=args.version_code)]}
    raw=json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()
    with tempfile.TemporaryDirectory(prefix='rt-du-sign-') as td:
        temp=pathlib.Path(td); key=args.signing_key
        if args.fixture_key:
            key=temp/'fixture.pem'; subprocess.run(['openssl','genpkey','-algorithm','Ed25519','-out',str(key)],check=True);key.chmod(0o600)
        else:
            require(key.is_file() and not key.is_symlink() and key.stat().st_mode&0o077==0,'Explicit private authorized signing key required')
        public=subprocess.check_output(['openssl','pkey','-in',str(key),'-pubout','-outform','DER'])
        require(len(public)==44 and public[:12]==bytes.fromhex('302a300506032b6570032100'),'Expected Ed25519 key')
        (temp/'pub.der').write_bytes(public); (temp/'message').write_bytes(b'DroidUnit package v1\0'+raw)
        subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(temp/'message'),'-out',str(temp/'sig')],check=True)
        subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(temp/'pub.der'),'-in',str(temp/'message'),'-sigfile',str(temp/'sig')],check=True)
        sig=(temp/'sig').read_bytes();require(len(sig)==64,'Invalid signature')
        (args.out/f'{args.key_id}.pub').write_bytes(public[12:])
    out=args.out/f'rusttier-one-du-{version[1:]}+du.3-{arch}.du.tar.gz'
    with out.open('xb') as stream, gzip.GzipFile(filename='',mode='wb',fileobj=stream,mtime=0) as gz, tarfile.open(fileobj=gz,mode='w',format=tarfile.USTAR_FORMAT) as tar:
        for name,(data,exe) in {'manifest.json':(raw,False),'manifest.sig':(sig,False),**payload}.items():
            i=tarfile.TarInfo(name);i.size=len(data);i.mode=0o755 if exe else 0o644;i.mtime=0;tar.addfile(i,io.BytesIO(data))
    with tarfile.open(out,'r:gz') as tar:
        require(tar.extractfile('manifest.json').read()==raw and tar.extractfile('manifest.sig').read()==sig,'Manifest/signature changed')
        for name,(data,_) in payload.items(): require(tar.extractfile(name).read()==data,f'Payload changed {name}')
    (args.out/'manifest.json').write_bytes(raw)
    receipt={'fixture_only':args.fixture_key,'manifest_revision':sha(raw),'native_version_code':args.version_code,'artifacts':{p.name:{'sha256':sha(p.read_bytes()),'size':p.stat().st_size} for p in sorted(args.out.iterdir()) if p.is_file()}}
    (args.out/'BUILD_RECEIPT.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--standalone',type=pathlib.Path,required=True)
    parser.add_argument('--out',type=pathlib.Path,required=True)
    parser.add_argument('--abi',choices=['arm64-v8a','x86_64'],default='arm64-v8a')
    parser.add_argument('--version-code',type=int,required=True)
    parser.add_argument('--key-id',required=True)
    key=parser.add_mutually_exclusive_group(required=True);key.add_argument('--fixture-key',action='store_true');key.add_argument('--signing-key',type=pathlib.Path)
    args=parser.parse_args()
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',args.key_id),'Invalid key id')
    require(args.fixture_key==args.key_id.startswith('fixture-'),'Fixture key namespace must match explicit mode')
    build(args)
