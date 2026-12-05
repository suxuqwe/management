import os, sqlite3, secrets, hmac, threading, time, base64, json
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field
from app.core import build_config, make_links, allocate_ports, generate_ss_password, SS_METHODS

DB=os.getenv("DATABASE","/data/nodemanager.db")
ADMIN=os.getenv("ADMIN_USER","admin")
PASSWORD=os.getenv("ADMIN_PASSWORD","")
BASE=os.getenv("PUBLIC_BASE_URL","").rstrip("/")
HOST=os.getenv("NODE_HOST","").strip() or (BASE.split("://")[-1].split(":")[0] if BASE else "YOUR_SERVER_IP")
app=FastAPI(title="NodeManager",version="0.3.0")
_last_info={}

def conn():
    os.makedirs(os.path.dirname(DB),exist_ok=True)
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,token TEXT UNIQUE NOT NULL,
      expires_at TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,
      uuid TEXT,ss_password TEXT,email TEXT,ports_json TEXT)""")
    cols={r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
    for col,typ in [("uuid","TEXT"),("ss_password","TEXT"),("email","TEXT"),("ports_json","TEXT"),("ss_method","TEXT")]:
        if col not in cols: c.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
    c.commit(); return c

def auth(req):
    a=req.headers.get("authorization","")
    if not a.startswith("Basic "): raise HTTPException(401,"需要登录",headers={"WWW-Authenticate":"Basic"})
    try: u,p=base64.b64decode(a[6:]).decode().split(":",1)
    except Exception: raise HTTPException(401,"认证失败")
    if not (hmac.compare_digest(u,ADMIN) and hmac.compare_digest(p,PASSWORD)): raise HTTPException(401,"用户名或密码错误")

def rows():
    c=conn(); r=[dict(x) for x in c.execute("SELECT * FROM users ORDER BY id DESC").fetchall()]; c.close(); return r

def ensure_legacy_ports():
    c=conn()
    existing=[dict(x) for x in c.execute("SELECT id,ports_json FROM users").fetchall()]
    used=set()
    for x in existing:
        if x["ports_json"]:
            try: used.update(int(v) for v in json.loads(x["ports_json"]).values())
            except Exception: pass
    for x in existing:
        if not x["ports_json"]:
            p=allocate_ports(used=used); used.update(p.values())
            c.execute("UPDATE users SET ports_json=? WHERE id=?",(json.dumps(p),x["id"]))
    c.commit(); c.close()

def rebuild():
    global _last_info
    ensure_legacy_ports()
    _last_info=build_config(rows())

def expiry_worker():
    while True:
        try:
            c=conn(); expired=[]
            for r in c.execute("SELECT id,expires_at FROM users").fetchall():
                if datetime.fromisoformat(r["expires_at"]) <= datetime.now(timezone.utc): expired.append(r["id"])
            if expired:
                c.executemany("DELETE FROM users WHERE id=?",[(i,) for i in expired]); c.commit()
            c.close(); rebuild()
        except Exception as e: print("Xray config refresh failed:",e,flush=True)
        time.sleep(30)

@app.on_event("startup")
def startup():
    rebuild()
    threading.Thread(target=expiry_worker,daemon=True).start()

class UserIn(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    expires_at:str
    port_mode:str="random"
    ports:dict[str,int]|None=None
    ss_method:str="aes-128-gcm"

@app.get("/",response_class=HTMLResponse)
def home(req:Request):
    auth(req)
    return HTMLResponse("""<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NodeManager</title><style>body{font:16px system-ui;max-width:1050px;margin:30px auto;padding:0 16px;background:#f5f6f8}section{background:white;padding:20px;border-radius:12px;margin:15px 0}input,button,select{padding:10px;margin:5px;border:1px solid #ccc;border-radius:6px}button{cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #ddd;text-align:left}small{color:#666}.ports{display:none}</style><h2>NodeManager 节点用户管理</h2><section><h3>创建用户</h3><input id="name" placeholder="用户名"><input id="date" type="datetime-local"><p>端口分配：<select id="mode" onchange="togglePorts()"><option value="random">随机分配端口（10000-65535）</option><option value="custom">自定义端口（1-65535）</option></select></p><div id="custom" class="ports"><input id="pv" type="number" min="1" max="65535" placeholder="VLESS 端口"><input id="pm" type="number" min="1" max="65535" placeholder="VMess 端口"><input id="ps" type="number" min="1" max="65535" placeholder="Shadowsocks 端口"></div><p>Shadowsocks 加密：<select id="ss_method"><option>chacha20-poly1305</option><option selected>aes-128-gcm</option><option>aes-256-gcm</option><option>2022-blake3-aes-128-gcm</option><option>2022-blake3-aes-256-gcm</option><option>2022-blake3-chacha20-poly1305</option></select></p><button onclick="add()">创建用户</button><p id="msg"></p><small>每个用户独立端口；随机分配会检查端口占用。自定义端口支持 1-65535，三种协议端口不能重复。</small></section><section><h3>用户列表</h3><button onclick="load()">刷新</button><div id="list"></div></section><script>async function api(p,o={}){let r=await fetch(p,{...o,headers:{'Content-Type':'application/json',...(o.headers||{})}});let j=await r.json();if(!r.ok)throw Error(j.detail||'请求失败');return j}function togglePorts(){document.getElementById('custom').style.display=document.getElementById('mode').value==='custom'?'block':'none'}async function load(){let a=await api('/api/users');document.getElementById('list').innerHTML='<table><tr><th>ID</th><th>用户</th><th>到期</th><th>端口</th><th>SS 加密</th><th>状态</th><th>订阅</th><th>操作</th></tr>'+a.map(x=>'<tr><td>'+x.id+'</td><td>'+x.name+'</td><td>'+x.expires_at+'</td><td>VLESS '+x.ports.vless+'<br>VMess '+x.ports.vmess+'<br>SS '+x.ports.ss+'</td><td>'+x.ss_method+'</td><td>'+(x.enabled?'启用':'已到期/禁用')+'</td><td><a target="_blank" href="'+x.subscription+'">订阅</a></td><td><button onclick="del('+x.id+')">删除</button></td></tr>').join('')+'</table>'}async function add(){try{let d=new Date(document.getElementById('date').value),n=document.getElementById('name').value,mode=document.getElementById('mode').value;if(!n||isNaN(d))throw Error('请填写用户名和到期时间');let body={name:n,expires_at:d.toISOString(),port_mode:mode,ss_method:document.getElementById('ss_method').value};if(mode==='custom')body.ports={vless:Number(pv.value),vmess:Number(pm.value),ss:Number(ps.value)};let x=await api('/api/users',{method:'POST',body:JSON.stringify(body)});document.getElementById('msg').innerHTML='创建成功。端口：VLESS '+x.ports.vless+' / VMess '+x.ports.vmess+' / SS '+x.ports.ss+'<br>订阅地址：<a target="_blank" href="'+x.subscription+'">'+x.subscription+'</a><br><textarea rows="5" style="width:95%">'+x.links.join(String.fromCharCode(10))+'</textarea>';load()}catch(e){document.getElementById('msg').textContent=e.message}}async function del(id){if(confirm('确定删除用户并立即从节点移除？')){await api('/api/users/'+id,{method:'DELETE'});load()}}load();</script></html>""")

@app.get("/health")
def health(): return {"ok":True,"version":"0.3.0","xray_config":os.path.exists("/shared/xray/config.json")}

@app.get("/api/users")
def list_users(req:Request):
    auth(req); now=datetime.now(timezone.utc); result=[]
    for r in rows():
        result.append(dict(id=r["id"],name=r["name"],expires_at=r["expires_at"],enabled=bool(r["enabled"]) and datetime.fromisoformat(r["expires_at"])>now,ports=json.loads(r["ports_json"] or "{}"),ss_method=r.get("ss_method") or "aes-128-gcm",subscription=(BASE+"/sub/"+r["token"] if BASE else "/sub/"+r["token"])))
    return result

@app.post("/api/users")
def add_user(data:UserIn,req:Request):
    auth(req)
    try: exp=datetime.fromisoformat(data.expires_at.replace("Z","+00:00"))
    except Exception: raise HTTPException(400,"到期时间必须为 ISO 日期时间")
    if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
    if exp<=datetime.now(timezone.utc): raise HTTPException(400,"到期时间必须在未来")
    if data.port_mode not in ("random","custom"): raise HTTPException(400,"端口模式无效")
    if data.ss_method not in SS_METHODS: raise HTTPException(400,"不支持的 Shadowsocks 加密方式")
    used=set()
    for r in rows():
        try: used.update(int(v) for v in json.loads(r.get("ports_json") or "{}").values())
        except Exception: pass
    try:
        ports=allocate_ports(used=used,custom=data.ports if data.port_mode=="custom" else None)
    except (ValueError,RuntimeError) as e: raise HTTPException(400,str(e))
    token=secrets.token_urlsafe(32); uid=str(__import__("uuid").uuid4()); ss=generate_ss_password(data.ss_method); email=secrets.token_hex(4)+"@nodemanager"
    c=conn()
    try:
        cur=c.execute("INSERT INTO users(name,token,expires_at,created_at,uuid,ss_password,email,ports_json,ss_method) VALUES(?,?,?,?,?,?,?,?,?)",(data.name,token,exp.isoformat(),datetime.now(timezone.utc).isoformat(),uid,ss,email,json.dumps(ports),data.ss_method))
        c.commit(); new_id=cur.lastrowid
    finally: c.close()
    rebuild(); user=next(x for x in rows() if x["id"]==new_id)
    links=make_links(user,HOST,_last_info)
    return {"id":new_id,"name":data.name,"token":token,"expires_at":exp.isoformat(),"ports":ports,"ss_method":data.ss_method,"subscription":(BASE+"/sub/"+token if BASE else "/sub/"+token),"links":links}

@app.delete("/api/users/{uid}")
def delete_user(uid:int,req:Request):
    auth(req); c=conn(); cur=c.execute("DELETE FROM users WHERE id=?",(uid,)); c.commit(); c.close()
    if not cur.rowcount: raise HTTPException(404,"用户不存在")
    rebuild(); return {"ok":True}

@app.get("/sub/{token}",response_class=PlainTextResponse)
def subscription(token:str):
    user=next((r for r in rows() if r["token"]==token),None)
    if not user or not user["enabled"] or datetime.fromisoformat(user["expires_at"])<=datetime.now(timezone.utc): raise HTTPException(404,"订阅不存在或已到期")
    if not _last_info: rebuild()
    links=make_links(user,HOST,_last_info)
    return PlainTextResponse(base64.b64encode("\n".join(links).encode()).decode(),media_type="text/plain")
