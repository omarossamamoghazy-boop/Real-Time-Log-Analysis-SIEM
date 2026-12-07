import json,collections,sys
c=collections.Counter(); desc={}; lvl={}
for line in open(sys.argv[1],encoding="utf-8",errors="ignore"):
    line=line.strip()
    if not line: continue
    try: a=json.loads(line)
    except: continue
    r=a.get("rule",{}); rid=r.get("id")
    if not rid: continue
    c[rid]+=1; desc[rid]=r.get("description","")[:52]; lvl[rid]=r.get("level")
rows=sys.argv[2:] if len(sys.argv)>2 else sorted(c)
if rows==["ALL"]: rows=sorted(c,key=lambda x:-c[x])
print(f"{'RULE':<8}{'LVL':<5}{'HITS':<6}DESCRIPTION")
print("-"*74)
for rid in rows:
    if rid in c:
        print(f"{rid:<8}{lvl[rid]:<5}{c[rid]:<6}{desc[rid]}")
