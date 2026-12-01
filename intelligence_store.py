import os, sqlite3, json, time, pathlib, hashlib
ROOT=pathlib.Path(os.getenv("BRSCCS_INTELLIGENCE_DIR", "/data/brsccs-intelligence" if (os.path.ismount("/data") or os.path.ismount("/data/brsccs-intelligence")) else os.path.join(os.getenv("BRSCCS_STATE","/app/state"),"intelligence")))
ROOT.mkdir(parents=True,exist_ok=True)
DB=ROOT/"evidence.sqlite3"
def connect():
 c=sqlite3.connect(DB,timeout=15); c.execute("CREATE TABLE IF NOT EXISTS evidence (key TEXT PRIMARY KEY, retrieved REAL, payload TEXT)"); return c
def get(key,ttl=21600):
 with connect() as c: row=c.execute("SELECT retrieved,payload FROM evidence WHERE key=?",(key,)).fetchone()
 if row and time.time()-row[0]<ttl:
  result=json.loads(row[1]); result["cache_status"]="stored public research"; return result
 return None
def put(key,result):
 if result.get("status")!="retrieved" or not result.get("sources") or not result.get("web_search_calls"): return
 with connect() as c:
  c.execute("INSERT OR REPLACE INTO evidence VALUES (?,?,?)",(key,time.time(),json.dumps(result)))
  c.execute("DELETE FROM evidence WHERE retrieved<?",(time.time()-90*86400,))
def status():
 with connect() as c: count=c.execute("SELECT count(*) FROM evidence").fetchone()[0]
 return {"records":count,"storage":"mounted persistent volume" if (os.path.ismount("/data") or os.path.ismount("/data/brsccs-intelligence")) and ROOT.is_relative_to(pathlib.Path("/data")) else "local filesystem; restart durability not established"}

# Stable random installation marker for restart verification.
def durability_probe():
 import uuid
 p=ROOT/"installation-id"
 try:
  with p.open("x") as f: f.write(uuid.uuid4().hex)
 except FileExistsError: pass
 return p.read_text().strip()
_original_status=status
def status():
 result=_original_status(); result["installation_id"]=durability_probe(); result["icon_catalog_cached"]=(ROOT/"azure-icons.json").exists(); return result
