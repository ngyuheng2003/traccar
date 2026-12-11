"""Render real transcript excerpts in a headless browser; draw a labelled diagram.

Images 01/02/03/05 are browser screenshots, not terminal or IDE screenshots.
Requires Pillow 13.0.0; accepts --browser for an installed Chromium executable.
"""
from pathlib import Path
import argparse, html, subprocess, tempfile, math
from PIL import Image, ImageDraw, ImageFont

p = argparse.ArgumentParser()
p.add_argument('--browser', default='C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe')
args = p.parse_args()
root = Path(__file__).resolve().parent

source = (root/'01_source_extracts.txt').read_text(encoding='utf-8')
static = (root/'02_static_analysis.txt').read_text(encoding='utf-8')
history = (root/'03_git_history.txt').read_text(encoding='utf-8')

def chunk(text, token):
    return next(s for s in text.split('\n$ ') if token in s)

def screen(name, title, text, height):
    content = ('<!doctype html><meta charset="utf-8"><style>'
       'body{margin:28px;color:#172338;background:#f5f7fa;font:16px Arial}'
       'h1{font-size:24px}p{font-size:14px}pre{background:white;border:1px solid #bbc5d2;'
       'padding:18px;font:14px/1.45 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}'
       '</style><h1>'+html.escape(title)+'</h1><p>Actual browser capture of saved tool-output excerpts. '
       'Not an IDE or terminal screenshot. Baseline c007359c8dd181930d9b4a19b41a140cf52e4131.</p><pre>'
       +html.escape(text.strip())+'</pre>')
    # Temporary rendering inputs are not part of the repository submission.
    with tempfile.TemporaryDirectory(prefix='impact-evidence-') as temp:
        page=Path(temp)/'output.html'
        page.write_text(content,encoding='utf-8')
        command=[args.browser,'--headless','--disable-gpu','--hide-scrollbars',
                 '--no-first-run','--user-data-dir='+str(Path(temp)/'profile'),
                 '--screenshot='+str(root/name),'--window-size=1550,'+str(height),page.as_uri()]
        proc=subprocess.run(command,capture_output=True,timeout=45)
        if proc.returncode or not (root/name).exists():
            raise RuntimeError(proc.stderr.decode('utf-8',errors='replace'))
    print(name, Image.open(root/name).size)

screen('01_existing_failed_login.png','Existing failed-login behaviour: numbered baseline source',
       chunk(source,'LogAction.java  [lines 108-119]')+'\n\n'+chunk(source,'SessionResource.java'),1050)
screen('02_static_analysis.png','Tool 1: Tree-sitter Java AST analysis — focused output',
       static.split('METHOD DECLARATIONS')[0],1000)
stats=history[history.index('$ git show --stat 394f8fd32'):]
screen('03_git_history.png','Tool 2: Git history — actual co-change evidence',stats,1800)
screen('05_manual_dependency_trace.png','Manual verification: SIS → Level 1 → Level 2 (reverse calls)',
       'Actual calls run opposite to ripple arrows:\nOpenIdProvider.handleCallback -> SessionHelper.userLogin -> LogAction.login\n\n'+
       chunk(source,'SessionHelper.java')+'\n\n'+
       '\n'.join(line for line in chunk(source,'OpenIdProvider.java').splitlines() if line.startswith(('208:','209:','210:','211:','212:','213:','214:')))+
       '\n\nOpenIdProvider location: src/main/java/org/traccar/database/OpenIdProvider.java:208-214\n'+
       'LogAction.login is in the changed SIS class, but its interface is proposed to remain unchanged.\n'+
       'This path establishes conservative regression candidates, not proved changed OpenID behaviour.',1050)

image = Image.new('RGB',(1800,1080),'#f6f8fb')
d=ImageDraw.Draw(image)
fontpath=Path('C:/Windows/Fonts/arial.ttf')
font=ImageFont.truetype(str(fontpath),24)
small=ImageFont.truetype(str(fontpath),20)
title=ImageFont.truetype(str(fontpath),34)
d.text((50,30),'Security Audit & Alerting — ripple effect graph',fill='#182b45',font=title)
d.text((50,83),'Baseline c007359c8 | solid: reverse calls | dashed: audit data influence',fill='#43546c',font=font)

def box(rect,text,color):
    d.rounded_rectangle(rect,radius=16,fill=color,outline='#526b8b',width=2)
    d.multiline_text((rect[0]+20,rect[1]+19),text,font=font,fill='#10243d',spacing=10)

def arrow(points,label,labelxy,dashed=False):
    for a,b in zip(points,points[1:]):
        if dashed:
            length=math.dist(a,b)
            for i in range(0,int(length),20):
                t=i/length; u=min(i+11,length)/length
                d.line((a[0]+(b[0]-a[0])*t,a[1]+(b[1]-a[1])*t,
                        a[0]+(b[0]-a[0])*u,a[1]+(b[1]-a[1])*u),fill='#59758f',width=3)
        else:
            d.line((a,b),fill='#375d8a',width=4)
    a,b=points[-2:]; angle=math.atan2(b[1]-a[1],b[0]-a[0])
    tip=[b,(b[0]-15*math.cos(angle-.4),b[1]-15*math.sin(angle-.4)),
           (b[0]-15*math.cos(angle+.4),b[1]-15*math.sin(angle+.4))]
    d.polygon(tip,fill='#375d8a')
    d.multiline_text(labelxy,label,font=small,fill='#314c6b',spacing=5)

box((55,320,500,465),'Level 0 SIS: LogAction\nfailedLogin + constructor\nMODIFY','#dceafd')
box((650,150,1110,285),'Level 0 SIS: SessionResource.add\nMODIFY','#dceafd')
box((650,370,1110,505),'Level 1: SessionHelper.userLogin\nRETEST ONLY','#e4f2ea')
box((1250,370,1750,505),'Level 2: OpenIdProvider.handleCallback\nRETEST ONLY; likely FPIS','#e4f2ea')
box((650,650,1110,785),'Level 1: AuditResource.get\nRETEST ONLY','#fff0d9')
box((1250,650,1750,785),'Level 2: StreamWriter.writeTo\nRETEST ONLY','#fff0d9')
arrow([(500,350),(565,350),(565,220),(650,220)],'add calls failedLogin\nSessionResource:147',(600,300))
arrow([(500,425),(650,425)],'userLogin calls login\nSessionHelper:53',(580,540))
arrow([(1110,425),(1250,425)],'callback calls userLogin\nOpenIdProvider:211',(1115,300))
arrow([(500,450),(555,450),(555,710),(650,710)],'stored Action records\nstorage collapsed',(315,610),True)
arrow([(1110,710),(1250,710)],'Stream<Action>\nregistered serializer',(1120,805),True)
d.multiline_text((55,900),
    'Levels use a method-call projection: constructor type references are not method-call shortcuts.\n'
    'The OpenID path calls unchanged login(), not failedLogin(); impact is a conservative estimate.\n'
    'Dashed path: persisted audit output -> query consumer -> configured stream serializer (not runtime tested).\n'
    'Proposed new SecurityFailureMonitor has no baseline edge. Source links and limits are in REPORT.md.',
    font=font,fill='#31465f',spacing=9)
image.save(root/'04_ripple_effect_graph.png')
print('04_ripple_effect_graph.png', image.size)
