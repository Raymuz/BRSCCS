import os, pathlib, sqlite3, tempfile, time, json, threading, re
import requests
BUCKET='raymuz/brsccs-intelligence'
REMOTE=os.getenv('BRSCCS_BUCKET_OBJECT','production/public-kev.sqlite3')
ROOT=pathlib.Path(os.getenv('BRSCCS_STATE','/app/state'))
DB=ROOT/'public-kev.sqlite3'
URL='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
STATE={'recovery':'pending','sync':'pending','records':0}
def status(): return dict(STATE)
def client():
 import huggingface_hub as hf
 return hf,os.environ['BRSCCS_BUCKET_TOKEN']
def publish_local():
 with sqlite3.connect(DB) as c:
  row=c.execute('SELECT payload FROM public_feed WHERE source=?',(URL,)).fetchone()
 if not row: raise ValueError('Missing public feed')
 data=json.loads(row[0]); tmp=ROOT/'public-kev.tmp'; tmp.write_text(json.dumps(data)); tmp.replace(ROOT/'kev.json'); STATE['records']=len(data['items'])
def recover():
 hf,token=client()
 with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
  p=pathlib.Path(tmp)/'restore.sqlite3'
  hf.download_bucket_files(BUCKET,files=[(REMOTE,str(p))],token=token)
  with sqlite3.connect(p) as c:
   if c.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('Invalid snapshot')
   assert c.execute('SELECT payload FROM public_feed WHERE source=?',(URL,)).fetchone()
  p.replace(DB)
 publish_local(); STATE['recovery']='restored'
def refresh():
 from datetime import datetime, timezone
 r=requests.get(URL,timeout=30); r.raise_for_status()
 items=r.json()['vulnerabilities']; assert isinstance(items,list) and items
 clean=[{k:str(v.get(k,''))[:500] for k in ('cveID','vendorProject','product','vulnerabilityName','dateAdded','dueDate')} for v in items if re.fullmatch(r'CVE-\d{4}-\d+',str(v.get('cveID','')))]
 assert clean
 data={'source':URL,'retrieved':datetime.now(timezone.utc).isoformat(),'items':sorted(clean,key=lambda x:x['dateAdded'],reverse=True)}
 with sqlite3.connect(DB) as c:
  c.execute('CREATE TABLE IF NOT EXISTS public_feed(source TEXT PRIMARY KEY,payload TEXT NOT NULL)')
  c.execute('INSERT OR REPLACE INTO public_feed VALUES (?,?)',(URL,json.dumps(data)))
 publish_local()
def sync():
 hf,token=client()
 with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
  p=pathlib.Path(tmp)/'snapshot.sqlite3'
  with sqlite3.connect(DB) as src,sqlite3.connect(p) as dst: src.backup(dst)
  hf.batch_bucket_files(BUCKET,add=[(str(p),REMOTE)],token=token)
 STATE['sync']='uploaded'
def run():
 ROOT.mkdir(parents=True,exist_ok=True)
 if not DB.exists():
  try: recover()
  except Exception: STATE['recovery']='unavailable_or_first_run'
 while True:
  try: refresh(); sync(); time.sleep(21600)
  except Exception: STATE['sync']='retry_pending'; time.sleep(300)
