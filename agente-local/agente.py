import csv, json, subprocess, sys, hashlib, os, datetime
base=os.path.dirname(os.path.abspath(__file__)); void=os.path.dirname(base)
def load(p,d):
    try: return json.load(open(os.path.join(base,p),encoding='utf-8'))
    except FileNotFoundError: return d
def save(p,x): json.dump(x,open(os.path.join(base,p),'w',encoding='utf-8'),ensure_ascii=False,indent=1)
rows=list(csv.DictReader(open(os.path.join(base,'datos.csv'),encoding='utf-8')))
tasks=load('tareas.json',[]); mem=[]
mp=os.path.join(base,'memoria.jsonl')
if os.path.exists(mp): mem=[json.loads(x) for x in open(mp,encoding='utf-8') if x.strip()]
done={x['tarea'] for x in mem}
for t in tasks:
    if t['id'] in done:
        t['estado']='hecha en memoria'; continue
    vals=[int(r[t['columna']]) for r in rows]
    ops=[["CONST",0,0]]
    for v in vals: ops += [["CONST",1,v],["ADD",0,1]]
    ops += [["PRINT"],["CONST",0,0],["EXIT"]]
    json.dump(ops,open(os.path.join(base,'entrada.json'),'w'))
    subprocess.run([sys.executable,os.path.join(void,'ia/void_ia.py'),'autor',os.path.join(base,'entrada.json'),os.path.join(base,t['id']+'.signos'),'--json'],check=True,capture_output=True,text=True)
    out=subprocess.run([sys.executable,os.path.join(void,'ia/void_ia.py'),'corre','--json',os.path.join(base,t['id']+'.signos')],check=True,capture_output=True,text=True)
    rec=json.loads(out.stdout); total=int(rec['salida'].strip())
    assert total==sum(vals), (total,vals)
    item={'tarea':t['id'],'texto':t['texto'],'filas':len(vals),'total':total,'ms':rec['ms'],'huella':rec['huella'],'nube':False,'fecha':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    mem.append(item); done.add(t['id']); t['estado']='hecha'
    with open(mp,'a',encoding='utf-8') as f: f.write(json.dumps(item,ensure_ascii=False)+'\n')
save('tareas.json',tasks)
print(json.dumps({'agente':'VOID local','nube':False,'tareas':tasks,'memoria':mem},ensure_ascii=False,indent=1))
