"""Official Azure architecture library discovery; conservative fallback elsewhere."""
import base64, io, json, re, time, zipfile, threading
from urllib.parse import urljoin, urlsplit
from html.parser import HTMLParser
import requests
from lxml import etree
import intelligence_store as store
PAGE='https://learn.microsoft.com/en-us/azure/architecture/icons/'
HOSTS={'learn.microsoft.com','download.microsoft.com','aka.ms','aws.amazon.com','d1.awsstatic.com','d1.awsstatic.com','cloud.google.com','services.google.com','storage.googleapis.com','www.gstatic.com'}
LOCK=threading.Lock()
CACHE=store.ROOT/'azure-icons.json'
class Links(HTMLParser):
 def __init__(self): super().__init__(); self.links=[]
 def handle_starttag(self,tag,attrs):
  if tag=='a': self.links.extend(v for k,v in attrs if k=='href' and v)
def fetch(url,limit):
 for _ in range(6):
  p=urlsplit(url)
  if p.scheme!='https' or p.hostname not in HOSTS or p.username or p.password or p.port not in (None,443): raise ValueError('Unapproved asset host')
  with requests.get(url,stream=True,timeout=(8,30),allow_redirects=False) as r:
   if r.is_redirect: url=urljoin(url,r.headers['Location']); continue
   r.raise_for_status(); out=bytearray()
   for chunk in r.iter_content(65536):
    out.extend(chunk)
    if len(out)>limit: raise ValueError('Asset exceeds limit')
   return bytes(out),url
 raise ValueError('Too many redirects')
def norm(s): return re.sub(r'[^a-z0-9]','',str(s).lower())
def safe_svg(raw):
 if len(raw)>160000 or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper(): raise ValueError('Unsafe SVG')
 root=etree.fromstring(raw,parser=etree.XMLParser(resolve_entities=False,no_network=True,load_dtd=False,remove_comments=True,remove_pis=True))
 tags={'svg','g','path','rect','circle','ellipse','line','polyline','polygon','defs','linearGradient','radialGradient','stop','clipPath','mask','title','desc'}
 for e in root.iter():
  if not isinstance(e.tag,str) or etree.QName(e).namespace!='http://www.w3.org/2000/svg' or etree.QName(e).localname not in tags: raise ValueError('Unsupported SVG element')
  for k,v in e.attrib.items():
   name=etree.QName(k).localname.lower()
   if name.startswith('on') or name in {'href','src','style'} or ('url(' in v.lower() and not re.fullmatch(r'url\(#[\w.-]+\)',v)): raise ValueError('Unsafe SVG attribute')
 return 'data:image/svg+xml;base64,'+base64.b64encode(etree.tostring(root)).decode()

SOURCES={
 'azure':('https://learn.microsoft.com/en-us/azure/architecture/icons/',),
 'aws':('https://aws.amazon.com/architecture/icons/',),
 'gcp':('https://cloud.google.com/icons',),
}
def provider(s):
 k=norm(s)
 return {'microsoftazure':'azure','amazonwebservices':'aws','googlecloud':'gcp','googlecloudplatform':'gcp'}.get(k,k)
def assetkey(name):
 name=re.sub(r'^\d+-icon-service-|^Arch_|^Res_', '', name,flags=re.I)
 name=re.sub(r'[_-](16|24|32|48|64|128|256|512)$','',name)
 return norm(name)
def catalog_for(v):
 page=SOURCES[v][0]; cache=store.ROOT/(v+'-official-icons-v2.json')
 with LOCK:
  if cache.exists():
   try:
    data=json.loads(cache.read_text())
    if time.time()-data['time']<604800:return data
   except Exception:pass
  html,_=fetch(page,4000000); parser=Links();parser.feed(html.decode('utf-8','replace'))
  links=[urljoin(page,x) for x in parser.links if ('.zip' in x.lower() or ('aka.ms/' in x.lower() and 'icon' in x.lower())) and 'legacy' not in x.lower()]
  entries={}
  for link in list(dict.fromkeys(links))[:12]:
   try:
    raw,url=fetch(link,180000000)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
     for f in z.infolist():
      if not f.filename.lower().endswith('.svg') or f.file_size>160000:continue
      key=assetkey(f.filename.rsplit('/',1)[-1][:-4])
      if not key:continue
      try:entries[key]={'uri':safe_svg(z.read(f)), 'source':page,'asset':f.filename,'library_url':url,'verified_at':time.time()}
      except Exception:continue
   except Exception:continue
  if not entries:
   if cache.exists():return json.loads(cache.read_text())
   raise RuntimeError('Official SVG library unavailable: '+v)
  data={'time':time.time(),'entries':entries};tmp=cache.with_suffix('.tmp');tmp.write_text(json.dumps(data));tmp.replace(cache);return data

def attach(spec):
 bank={}; catalogs={}
 for n in spec.get('nodes',[]):
  if not isinstance(n,dict):continue
  p=str(n.get('provider',''));v=provider(p)
  if v not in SOURCES:continue
  if v not in catalogs:
   try:catalogs[v]=catalog_for(v)['entries']
   except Exception:catalogs[v]={}
  entries=catalogs[v]
  for name in [n.get('technology',''),n.get('label','')]+list(n.get('controls') or []):
   if not isinstance(name,str):continue
   for part in re.split(r'[,;]',name):
    k=norm(part); keys=[k,re.sub(r'^(microsoftazure|azure|microsoft|amazon|aws|googlecloud|google|gcp)','',k)]
    hit=next((entries[x] for x in keys if x in entries),None)
    if hit:bank[(p+'|'+part.strip()).lower()]=hit
 spec['official_icons']=bank
 if isinstance(spec.get('ring'),dict):spec['ring']['official_icons']=bank


# Azure-only discovery and diagnostic adapter.
HOSTS.update({'www.microsoft.com','microsoft.com','go.microsoft.com','download.microsoft.com'})
_original_catalog_for=catalog_for
_original_safe_svg=safe_svg

def azure_svg(raw):
 # Convert simple inline presentation styles to SVG attributes; never execute CSS.
 root=etree.fromstring(raw,parser=etree.XMLParser(resolve_entities=False,no_network=True,load_dtd=False,remove_comments=True,remove_pis=True))
 if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():raise ValueError('DTD prohibited')
 allowed={'fill','stroke','stroke-width','fill-opacity','stroke-opacity','opacity','fill-rule','clip-rule','stroke-linecap','stroke-linejoin','stroke-miterlimit','stop-color','stop-opacity'}
 for e in root.iter():
  style=e.attrib.pop('style',None)
  if style:
   for item in style.split(';'):
    if not item.strip():continue
    k,sep,v=item.partition(':');k=k.strip();v=v.strip()
    if not sep or k not in allowed:raise ValueError('Unsupported style')
    if 'url(' in v.lower() and not re.fullmatch(r'url\(#[\w.-]+\)',v):raise ValueError('External style reference')
    e.set(k,v)
 return _original_safe_svg(etree.tostring(root))

def catalog_for(v):
 if v!='azure':return _original_catalog_for(v)
 from collections import Counter
 page=SOURCES[v][0];cache=store.ROOT/(v+'-official-icons-v2.json')
 with LOCK:
  if cache.exists():
   data=json.loads(cache.read_text())
   if time.time()-data['time']<604800:return data
  html,_=fetch(page,4000000);parser=Links();parser.feed(html.decode('utf-8','replace'))
  links=[urljoin(page,x) for x in parser.links if 'icon' in x.lower() and ('.zip' in x.lower() or 'aka.ms/' in x.lower() or 'download.microsoft.com' in x.lower())]
  links+=['https://aka.ms/AzureIcons','https://aka.ms/azure-architecture-icons']
  errors=Counter();entries={}
  for link in list(dict.fromkeys(links))[:15]:
   try:
    raw,url=fetch(link,180000000)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
     for f in z.infolist():
      if not f.filename.lower().endswith('.svg') or f.file_size>160000:continue
      try:
       key=assetkey(f.filename.rsplit('/',1)[-1][:-4]);uri=azure_svg(z.read(f))
       if key:entries[key]={'uri':uri,'source':page,'asset':f.filename,'library_url':url,'verified_at':time.time()}
      except Exception as e:errors['svg:'+type(e).__name__+':'+str(e)[:100]]+=1
   except Exception as e:errors['download:'+type(e).__name__+':'+str(e)[:100]]+=1
   if entries:break
  print('[AZURE DIAGNOSTICS]',dict(errors),flush=True)
  if not entries:raise RuntimeError('Azure official library not retrieved')
  data={'time':time.time(),'entries':entries};tmp=cache.with_suffix('.tmp');tmp.write_text(json.dumps(data));tmp.replace(cache);return data

# B9 accepted seed fallback: retain verified assets even if online refresh fails.
from pathlib import Path as _Path
import shutil as _shutil
_seed_catalog_for = catalog_for
HOSTS.add('arch-center.azureedge.net')
def catalog_for(v):
    seed=_Path(__file__).resolve().parent/'icon_seeds'/(v+'-official-icons-v2.json')
    cache=store.ROOT/(v+'-official-icons-v2.json')
    if seed.exists() and not cache.exists():
        cache.parent.mkdir(parents=True,exist_ok=True)
        _shutil.copyfile(seed,cache)
    try:
        return _seed_catalog_for(v)
    except Exception:
        if cache.exists(): return json.loads(cache.read_text())
        raise
