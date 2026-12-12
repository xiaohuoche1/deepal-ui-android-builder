#!/usr/bin/env python3
"""Private build bootstrap; transport secret is never logged."""
import base64,hashlib,json,os,pathlib,subprocess,sys,urllib.request,zipfile,io,traceback
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
root=pathlib.Path.cwd();out=root/'output';out.mkdir(exist_ok=True)
report={};code=1
try:
    key=base64.b64decode(os.environ['TRANSPORT_KEY']);url=os.environ['PAYLOAD_URL']
    data=urllib.request.urlopen(url,timeout=120).read()
    assert hashlib.sha256(data).hexdigest()==os.environ['PAYLOAD_SHA256'],'payload hash mismatch'
    assert data[:10]==b'DEEPALENC1','bad encryption format'
    raw=AESGCM(key).decrypt(data[10:22],data[22:],None)
    work=root/'work';work.mkdir(exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for n in z.namelist():
            assert not n.startswith('/') and '..' not in pathlib.PurePosixPath(n).parts
        z.extractall(work)
    report['payload_sha256']=hashlib.sha256(raw).hexdigest()
    code=subprocess.call([sys.executable,'remote_build.py',os.environ['OPERATION']],cwd=work)
    report['exit_code']=code
    result=io.BytesIO()
    with zipfile.ZipFile(result,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('transport-report.json',json.dumps(report))
        for p in sorted((work/'result').rglob('*')):
            if p.is_file():z.write(p,str(p.relative_to(work/'result')))
    nonce=os.urandom(12);cipher=b'DEEPALENC1'+nonce+AESGCM(key).encrypt(nonce,result.getvalue(),None)
    target=out/'android-result.enc';target.write_bytes(cipher)
    report['result_sha256']=hashlib.sha256(cipher).hexdigest();report['result_bytes']=len(cipher)
    p=subprocess.run(['curl','--http1.1','--retry','2','--max-time','120','--fail','--silent','--show-error','-F','reqtype=fileupload','-F','time=1h','-F','fileToUpload=@'+str(target),'https://litterbox.catbox.moe/resources/internals/api.php'],capture_output=True,text=True)
    if p.returncode==0 and p.stdout.strip().startswith('https://litter.catbox.moe/'):
        report['result_url']=p.stdout.strip()
    else:report['upload_error']='temporary encrypted result relay failed; use private artifact'
except Exception as e:
    report['error']=type(e).__name__+': '+str(e)
(out/'report.json').write_text(json.dumps(report,indent=2))
print('BUILD_REPORT '+json.dumps(report),flush=True)
sys.exit(code)
