import io, math, struct, zlib, base64, tempfile, subprocess, pathlib, threading, uuid, re
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.section import WD_SECTION_START, WD_ORIENT

PDF_SLOT=threading.BoundedSemaphore(1)
def watermark_png():
    n=640; pixels=bytearray(n*n*4)
    def dot(x,y):
        for dy in range(-3,4):
            for dx in range(-3,4):
                if dx*dx+dy*dy<=9 and 0<=x+dx<n and 0<=y+dy<n:
                    k=((y+dy)*n+x+dx)*4; pixels[k:k+4]=bytes((100,155,165,35))
    def line(a,b):
        for i in range(1000):
            t=i/999; dot(round(a[0]+(b[0]-a[0])*t),round(a[1]+(b[1]-a[1])*t))
    pts=[(320+280*math.sin(i*math.pi/3),320+280*math.cos(i*math.pi/3)) for i in range(6)]
    for i in range(6):
        line(pts[i],pts[(i+1)%6])
        if i%2==0: line(tuple(320+(v-320)*.89 for v in pts[i]),tuple(320+(v-320)*.89 for v in pts[(i+1)%6]))
    def chunk(t,d): return struct.pack('>I',len(d))+t+d+struct.pack('>I',zlib.crc32(t+d)&0xffffffff)
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',n,n,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(b''.join(b'\0'+pixels[y*n*4:(y+1)*n*4] for y in range(n))))+chunk(b'IEND',b'')

def watermark(header):
    p=header.paragraphs[0]; shape=p.add_run().add_picture(io.BytesIO(watermark_png()),width=Inches(5.3)); inline=shape._inline
    anchor=OxmlElement('wp:anchor')
    for k,v in {'distT':'0','distB':'0','distL':'0','distR':'0','simplePos':'0','relativeHeight':'0','behindDoc':'1','locked':'0','layoutInCell':'1','allowOverlap':'1'}.items(): anchor.set(k,v)
    sp=OxmlElement('wp:simplePos');sp.set('x','0');sp.set('y','0');anchor.append(sp)
    for axis in ('H','V'):
        pos=OxmlElement('wp:position'+axis);pos.set('relativeFrom','page');align=OxmlElement('wp:align');align.text='center';pos.append(align);anchor.append(pos)
    for tag in ('extent','effectExtent'):
        child=inline.find(qn('wp:'+tag))
        if child is not None: anchor.append(child)
    anchor.append(OxmlElement('wp:wrapNone'))
    for tag in ('docPr','cNvGraphicFramePr','graphic'):
        child=inline.find(qn(('a:' if tag=='graphic' else 'wp:')+tag))
        if child is not None: anchor.append(child)
    inline.getparent().replace(inline,anchor)

def image_bytes(s):
    raw=base64.b64decode(s,validate=True)
    if len(raw)>4500000 or raw[:8]!=b'\x89PNG\r\n\x1a\n' or raw[12:16]!=b'IHDR': raise ValueError('Invalid PNG')
    w,h=struct.unpack('>II',raw[16:24]);
    if not (0<w<=2400 and 0<h<=6000 and w*h<=12000000): raise ValueError('Image dimensions')
    return raw,w,h

def enhance(original,q):
    doc=Document(original); sec=doc.sections[0]; sec.page_width=Inches(8.27);sec.page_height=Inches(11.69)
    sec.header_distance=Inches(.3);sec.footer_distance=Inches(.3)
    sec.header.paragraphs[0].alignment=WD_ALIGN_PARAGRAPH.RIGHT
    watermark(sec.header)
    ref='BRS-'+uuid.uuid4().hex[:10].upper()
    footer=sec.footer.paragraphs[0];footer.clear();footer.add_run(ref+'  |  Advisory design  |  Page ');f=OxmlElement('w:fldSimple');f.set(qn('w:instr'),'PAGE');footer._p.append(f)
    for p in [sec.header.paragraphs[0],footer]:
        for r in p.runs:r.font.size=Pt(8);r.font.color.rgb=RGBColor.from_string('486578')
    doc.styles['Normal'].font.name='Liberation Sans';doc.styles['Normal'].font.size=Pt(10)
    doc.paragraphs[0].insert_paragraph_before('CUSTOMER SECURITY DESIGN  /  '+ref)
    for t in doc.tables:
        t.autofit=False;t.alignment=WD_TABLE_ALIGNMENT.CENTER
        count=len(t.columns);width=6.6/count
        for col in t.columns:col.width=Inches(width)
        for i,row in enumerate(t.rows):
            for cell in row.cells:
                cell.width=Inches(width);cell.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
                sh=OxmlElement('w:shd');sh.set(qn('w:fill'),'173E56' if i==0 else ('F0F5F7' if i%2==0 else 'FFFFFF'));cell._tc.get_or_add_tcPr().append(sh)
                for p in cell.paragraphs:
                    p.paragraph_format.space_after=Pt(4);p.paragraph_format.space_before=Pt(4)
                    for r in p.runs:r.font.size=Pt(9 if count<=5 else 8);r.bold=i==0;r.font.color.rgb=RGBColor.from_string('FFFFFF' if i==0 else '173E56')
            if i==0 and row._tr.get_or_add_trPr().find(qn('w:tblHeader')) is None:row._tr.get_or_add_trPr().append(OxmlElement('w:tblHeader'))
    if q.ring_pngs:
        doc.add_heading('Dynamic Benzene Ring',1);doc.paragraphs[-1].paragraph_format.page_break_before=True;doc.add_paragraph('Static snapshots of proposed security profiles. Motion and configuration changes are simulated in the application.')
        for i,s in enumerate(q.ring_pngs):
            raw,w,h=image_bytes(s);doc.add_picture(io.BytesIO(raw),width=Inches(min(6.6,8*w/h)));doc.add_paragraph(f'Figure {i+2}. Customer-specific Benzene Ring simulation.',style='Caption')
    out=io.BytesIO();doc.save(out);out.seek(0);return out

def pdf_from_word(word):
    if not PDF_SLOT.acquire(blocking=False):raise RuntimeError('PDF conversion busy')
    try:
        with tempfile.TemporaryDirectory(prefix='brs-report-') as tmp:
            p=pathlib.Path(tmp);(p/'report.docx').write_bytes(word.getvalue())
            subprocess.run(['libreoffice','-env:UserInstallation='+ (p/'profile').as_uri(),'--headless','--convert-to','pdf','--outdir',tmp,str(p/'report.docx')],check=True,timeout=90,capture_output=True)
            raw=(p/'report.pdf').read_bytes();assert raw.startswith(b'%PDF-');return io.BytesIO(raw)
    finally:PDF_SLOT.release()
