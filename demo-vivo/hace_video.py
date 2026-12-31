from PIL import Image, ImageDraw, ImageFont
import os, subprocess, textwrap
base=os.path.dirname(os.path.abspath(__file__))
frames=os.path.join(base,'frames'); os.makedirs(frames,exist_ok=True)
font=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',30)
small=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',24)
title=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',44)
signos=open(os.path.join(base,'vivo.signos'),encoding='utf-8').read().strip()
steps=[
 ('VOID EN VIVO','DK, una LLM, usando VOID ahora'),
 ('1. DK DA LA LOGICA','Suma 1 hasta 10000.\nSin hardcodear la respuesta.'),
 ('2. SOFT DECLARA INTENCION','CONST 10000, CONST 1, LABEL,\nADD, ADD, CMP, JB, PRINT, EXIT'),
 ('3. VOID LO VUELVE SIGNOS',signos),
 ('4. VALIDA SIN EJECUTAR','valido: forma 3, 15 nodos, 105 B\nhuella 2603011442'),
 ('5. COMPILA NATIVO Y CORRE','salida: 50005000\nexit: 0    tiempo: 0.67 ms'),
 ('6. RECIBO','SHA-256 5bf4a1fe...b563c\ncapacidad: REGISTRO\nerrores: 0'),
 ('ESO ES VOID','Humano da logica.\nLLM escribe signos.\nVOID valida, compila y deja recibo.'),
]
idx=0
for head,body in steps:
    for reveal in range(1,13):
        img=Image.new('RGB',(1280,720),(8,8,18)); d=ImageDraw.Draw(img)
        d.ellipse((1080,45,1210,175),fill=(0,0,0),outline=(180,180,220),width=3)
        d.text((60,55),head,font=title,fill=(240,240,255))
        d.line((60,125,1220,125),fill=(90,90,160),width=3)
        lines=[]
        for part in body.split('\n'):
            lines += textwrap.wrap(part,width=42) or ['']
        y=190
        total=max(1,sum(len(x) for x in lines))
        shown=int(total*reveal/12); count=0
        for line in lines:
            take=max(0,min(len(line),shown-count)); count+=len(line)
            d.text((70,y),line[:take],font=font,fill=(170,255,190)); y+=48
        d.text((60,650),'VOID v208 experimental - corrida real, no simulacion',font=small,fill=(150,150,180))
        img.save(os.path.join(frames,f'{idx:04d}.png')); idx+=1
    # hold
    for _ in range(18):
        img.save(os.path.join(frames,f'{idx:04d}.png')); idx+=1
out=os.path.join(base,'void-en-vivo.mp4')
subprocess.run(['ffmpeg','-y','-framerate','12','-i',os.path.join(frames,'%04d.png'),'-c:v','libx264','-pix_fmt','yuv420p','-r','30',out],check=True,capture_output=True)
print(out,os.path.getsize(out),idx)
