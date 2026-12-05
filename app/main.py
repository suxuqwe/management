import os, sqlite3, secrets, hmac, threading, time, base64, json, re, hashlib
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field
from app.core import build_config, make_links, allocate_protocol_ports, generate_ss_password, SS_METHODS, ALL_PROTOCOLS, reality_keys, rotate_reality_keys
from app.protocols import generate_protocol_credentials, PROTOCOLS

DB=os.getenv("DATABASE","/data/nodemanager.db")
ADMIN=os.getenv("ADMIN_USER","admin")
PASSWORD=os.getenv("ADMIN_PASSWORD","")
BASE=os.getenv("PUBLIC_BASE_URL","").rstrip("/")
HOST=os.getenv("NODE_HOST","").strip() or (BASE.split("://")[-1].split(":")[0] if BASE else "YOUR_SERVER_IP")
DEFAULT_PROTOCOLS=["vless","vmess","shadowsocks"]
app=FastAPI(title="NodeManager",version="0.4.0")
_last_info={}

def conn():
    os.makedirs(os.path.dirname(DB) or ".",exist_ok=True)
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,token TEXT UNIQUE NOT NULL,
      expires_at TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL,
      uuid TEXT,ss_password TEXT,email TEXT,ports_json TEXT)""")
    cols={r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
    additions=[("uuid","TEXT"),("ss_password","TEXT"),("email","TEXT"),("ports_json","TEXT"),("ss_method","TEXT"),
      ("protocols_json","TEXT"),("trojan_password","TEXT"),("hysteria2_password","TEXT"),("tuic_password","TEXT"),
      ("anytls_password","TEXT"),("naive_username","TEXT"),("naive_password","TEXT"),("shadowtls_password","TEXT")]
    for col,typ in additions:
        if col not in cols: c.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
    for col,typ in [("traffic_limit_bytes","INTEGER NOT NULL DEFAULT 0"),("traffic_used_bytes","INTEGER NOT NULL DEFAULT 0"),("password_hash","TEXT")]:
        if col not in cols: c.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
    c.execute("CREATE TABLE IF NOT EXISTS portal_sessions (token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    c.execute("""CREATE TABLE IF NOT EXISTS renewal_codes(
      id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL,
      days INTEGER NOT NULL, traffic_bytes INTEGER NOT NULL,
      created_at TEXT NOT NULL, used_at TEXT, used_by INTEGER,
      revoked INTEGER NOT NULL DEFAULT 0)""")
    c.commit(); return c

def password_hash(password):
    salt=secrets.token_hex(16)
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),240000).hex()
    return salt+"$"+digest

def password_verify(password, stored):
    try:
        salt,digest=stored.split("$",1)
        actual=hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),240000).hex()
        return hmac.compare_digest(actual,digest)
    except Exception: return False

def portal_user(req):
    token=req.cookies.get("nm_portal")
    if not token: raise HTTPException(401,"请先登录")
    c=conn()
    row=c.execute("SELECT u.* FROM portal_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",(hashlib.sha256(token.encode()).hexdigest(),datetime.now(timezone.utc).isoformat())).fetchone()
    c.close()
    if not row: raise HTTPException(401,"登录已过期，请重新登录")
    return dict(row)

def auth(req):
    a=req.headers.get("authorization","")
    if not a.startswith("Basic "): raise HTTPException(401,"需要登录",headers={"WWW-Authenticate":"Basic"})
    try: u,p=base64.b64decode(a[6:]).decode().split(":",1)
    except Exception: raise HTTPException(401,"认证失败")
    if not (hmac.compare_digest(u,ADMIN) and hmac.compare_digest(p,PASSWORD)): raise HTTPException(401,"用户名或密码错误")

def rows():
    c=conn(); r=[dict(x) for x in c.execute("SELECT * FROM users ORDER BY id DESC").fetchall()]; c.close(); return r

def get_settings():
    c=conn(); d={x["key"]:x["value"] for x in c.execute("SELECT key,value FROM settings").fetchall()}; c.close()
    reality={"server_name":d.get("reality_server_name") or os.getenv("REALITY_SERVER_NAME","www.microsoft.com"),
      "dest":d.get("reality_dest") or os.getenv("REALITY_DEST","www.microsoft.com:443"),
      "short_id":d.get("reality_short_id") or reality_keys()[2],"ws_path":d.get("reality_ws_path") or "/nmws"}
    tls={"server_name":d.get("tls_server_name") or reality["server_name"],"cert_file":d.get("tls_cert_file",""),"key_file":d.get("tls_key_file","")}
    return reality,tls

def save_settings(values):
    c=conn()
    for k,v in values.items(): c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,str(v)))
    c.commit(); c.close()

def rebuild():
    global _last_info
    reality,tls=get_settings()
    _last_info=build_config(rows(),reality,tls)

def migrate_legacy():
    c=conn()
    for r in c.execute("SELECT * FROM users").fetchall():
        d=dict(r); updates={}
        if not d.get("protocols_json"): updates["protocols_json"]=json.dumps(DEFAULT_PROTOCOLS)
        if not d.get("trojan_password") or not d.get("hysteria2_password"):
            updates.update({k:v for k,v in generate_protocol_credentials().items() if not d.get(k)})
        if not d.get("email"): updates["email"]=secrets.token_hex(4)+"@nodemanager"
        if updates:
            c.execute("UPDATE users SET "+",".join(k+"=?" for k in updates)+" WHERE id=?",(*updates.values(),d["id"]))
    c.commit(); c.close()

def expiry_worker():
    while True:
        try:
            c=conn(); expired=[]
            for r in c.execute("SELECT id,expires_at FROM users").fetchall():
                if datetime.fromisoformat(r["expires_at"]) <= datetime.now(timezone.utc): expired.append(r["id"])
            if expired:
                c.executemany("UPDATE users SET enabled=0 WHERE id=?",[(i,) for i in expired]); c.commit()
            c.close(); rebuild()
        except Exception as e: print("Core config refresh failed:",e,flush=True)
        time.sleep(30)

@app.on_event("startup")
def startup():
    migrate_legacy()
    rebuild()
    threading.Thread(target=expiry_worker,daemon=True).start()

class UserIn(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    expires_at:str
    protocols:list[str]=Field(default_factory=lambda:DEFAULT_PROTOCOLS)
    port_mode:str="random"
    ports:dict[str,int]|None=None
    ss_method:str="aes-128-gcm"
    traffic_limit_gb:float=Field(default=500,ge=0,le=1000000)
    portal_password:str=Field(default="",max_length=128)

class PortalLoginIn(BaseModel):
    username:str=Field(min_length=1,max_length=80)
    password:str=Field(min_length=1,max_length=128)

class RedeemIn(BaseModel):
    code:str=Field(min_length=4,max_length=100)

class QuotaIn(BaseModel):
    traffic_limit_gb:float=Field(ge=0,le=1000000)

class RenewalBatchIn(BaseModel):
    count:int=Field(default=1,ge=1,le=500)
    days:int=Field(ge=1,le=3650)
    traffic_gb:float=Field(ge=0,le=1000000)

class RealityIn(BaseModel):
    server_name:str=Field(min_length=1,max_length=253)
    dest:str=Field(min_length=3,max_length=300)
    short_id:str=Field(min_length=2,max_length=16)
    ws_path:str=Field(default="/nmws",max_length=100)

class RealityRandomIn(BaseModel):
    sni_list:list[str]=Field(min_length=1,max_length=100)
    ws_path:str=Field(default="/nmws",max_length=100)

class TLSIn(BaseModel):
    server_name:str=Field(min_length=1,max_length=253)
    cert_file:str=Field(min_length=1,max_length=500)
    key_file:str=Field(min_length=1,max_length=500)

@app.get("/",response_class=HTMLResponse)
def home(req:Request):
    auth(req)
    protocol_html="".join(f'<label class="proto"><input type="checkbox" class="proto-check" value="{k}" {"checked" if k in DEFAULT_PROTOCOLS else ""} onchange="renderPorts()"> {v["label"]} <small>{v["core"]}</small></label>' for k,v in PROTOCOLS.items())
    return HTMLResponse("""<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NodeManager</title>
<style>
body{font:15px system-ui;max-width:1150px;margin:25px auto;padding:0 14px;background:#f3f5f8;color:#20242a}section{background:white;padding:18px;border-radius:12px;margin:14px 0}
input,button,select{padding:9px;margin:4px;border:1px solid #cbd0d7;border-radius:6px}button{cursor:pointer;background:#f7f8fa}
.proto{display:inline-block;padding:8px;margin:4px;background:#f5f7fa;border-radius:7px}.proto small{color:#697386}
#ports{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:5px}.port{display:flex;align-items:center}.port input{width:100px}
table{width:100%;border-collapse:collapse;display:block;overflow:auto}td,th{padding:8px;border-bottom:1px solid #e5e7eb;text-align:left;white-space:nowrap}
textarea{width:98%;min-height:100px}.muted{color:#667085}.qr{width:130px;height:130px}
</style>
<h2>NodeManager 节点用户管理</h2><p><a href="/portal" target="_blank">打开用户中心</a></p>
<section><h3>创建用户</h3>
<input id="name" placeholder="用户中心登录用户名"><input id="portal_password" type="text" placeholder="登录密码（留空自动生成）"><input id="date" type="datetime-local">
<h4>选择协议（可多选）</h4><div>__PROTOCOLS__</div>
<p>端口分配：<select id="mode" onchange="renderPorts()"><option value="random">随机分配</option><option value="custom">自定义端口</option></select></p>
<div id="ports"></div>
<p>用户初始流量额度（GB）：<input id="traffic_limit_gb" type="number" min="0" value="500"></p>
<p>Shadowsocks 加密：<select id="ss_method"><option>chacha20-poly1305</option><option selected>aes-128-gcm</option><option>aes-256-gcm</option><option>2022-blake3-aes-128-gcm</option><option>2022-blake3-aes-256-gcm</option><option>2022-blake3-chacha20-poly1305</option></select></p>
<button onclick="add()">创建用户</button><p id="msg"></p>
</section>
<section><h3>Reality 可视化配置</h3>
<p><input id="r_sni" placeholder="SNI / Server Name"><input id="r_dest" placeholder="目标地址 host:port"><input id="r_sid" placeholder="Short ID（十六进制）"></p>
<p><label>Public Key：<input id="r_pub" readonly style="width:360px"></label></p>
<p>可随机选择的 SNI 域名（每行一个，填写可用且支持 TLS 的目标域名）：</p><textarea id="r_sni_list" placeholder="www.microsoft.com&#10;www.apple.com&#10;www.cloudflare.com"></textarea>
<p>VMess WebSocket Path（可留空；Reality TCP 不使用 Path）：<input id="r_ws" placeholder="留空或填写 /path"></p>
<button onclick="randomReality()">随机生成密钥、Short ID 和 SNI</button><button onclick="saveReality()">保存当前设置</button><span id="r_msg" class="muted"></span>
</section>
<section><h3>TLS 证书配置（Trojan / Hysteria2 / TUIC / AnyTLS / NaiveProxy）</h3>
<input id="t_sni" placeholder="证书域名"><input id="t_cert" placeholder="证书路径，例如 /etc/letsencrypt/live/example.com/fullchain.pem" style="width:420px">
<input id="t_key" placeholder="私钥路径，例如 /etc/letsencrypt/live/example.com/privkey.pem" style="width:420px">
<p><button onclick="saveTLS()">保存 TLS 配置</button> <span id="t_msg" class="muted"></span></p>
<small>证书路径必须是容器内可读取的路径；当前 Compose 已只读挂载 /etc/letsencrypt。</small>
</section>
<section><h3>续费码管理</h3>
<p>生成数量 <input id="rc_count" type="number" min="1" max="500" value="1"> 有效天数 <input id="rc_days" type="number" min="1" max="3650" value="30"> 增加流量（GB） <input id="rc_traffic" type="number" min="0" value="500"></p>
<button onclick="createCodes()">生成续费码</button><button onclick="loadCodes()">刷新续费码</button><div id="codes"></div>
</section>
<section><h3>用户列表</h3><button onclick="load()">刷新</button><div id="list"></div></section>
<script>
const protocols=__PROTOCOL_KEYS__;
async function api(p,o={}){let r=await fetch(p,{...o,headers:{'Content-Type':'application/json',...(o.headers||{})}});let j=await r.json();if(!r.ok)throw Error(j.detail||'请求失败');return j}
function selected(){return [...document.querySelectorAll('.proto-check:checked')].map(x=>x.value)}
function renderPorts(){let s=selected();document.getElementById('ports').innerHTML=document.getElementById('mode').value==='custom'?s.map(p=>'<label class="port">'+p+' <input type="number" min="1" max="65535" id="port_'+p+'" placeholder="端口"></label>').join(''):'随机分配所选协议的独立端口'}
async function add(){try{let d=new Date(document.getElementById('date').value),n=document.getElementById('name').value,ps=selected(),mode=document.getElementById('mode').value;if(!n||isNaN(d))throw Error('请填写用户名和到期时间');if(!ps.length)throw Error('至少选择一个协议');let body={name:n,portal_password:document.getElementById('portal_password').value,expires_at:d.toISOString(),protocols:ps,port_mode:mode,ss_method:document.getElementById('ss_method').value,traffic_limit_gb:Number(document.getElementById('traffic_limit_gb').value)};if(mode==='custom'){body.ports={};for(let p of ps)body.ports[p]=Number(document.getElementById('port_'+p).value)}let x=await api('/api/users',{method:'POST',body:JSON.stringify(body)});document.getElementById('msg').innerHTML='创建成功，端口：'+JSON.stringify(x.ports)+'<br>订阅：<a target="_blank" href="'+x.subscription+'">'+x.subscription+'</a><br>'+x.links.join('<br>');load()}catch(e){document.getElementById('msg').textContent=e.message}}
async function load(){let a=await api('/api/users');document.getElementById('list').innerHTML='<table><tr><th>ID</th><th>用户</th><th>协议</th><th>端口</th><th>到期</th><th>订阅</th><th>操作</th></tr>'+a.map(x=>'<tr><td>'+x.id+'</td><td>'+x.name+'</td><td>'+x.protocols.join(', ')+'</td><td>'+JSON.stringify(x.ports)+'</td><td>'+x.expires_at+'</td><td><a target="_blank" href="'+x.subscription+'">订阅</a><br>'+x.protocols.map(p=>'<a target="_blank" href="/api/users/'+x.id+'/qr/'+p+'">'+p+' QR</a>').join(' ')+'</td><td><button onclick="del('+x.id+')">删除</button></td></tr>').join('')+'</table>'}
async function del(id){if(confirm('确定删除用户并立即从两个核心移除？')){await api('/api/users/'+id,{method:'DELETE'});load()}}
async function createCodes(){try{let x=await api('/api/renewal-codes',{method:'POST',body:JSON.stringify({count:Number(rc_count.value),days:Number(rc_days.value),traffic_gb:Number(rc_traffic.value)})});alert('已生成 '+x.created+' 个续费码：\\n'+x.codes.map(c=>c.code).join('\\n'));loadCodes()}catch(e){alert(e.message)}}
async function loadCodes(){try{let a=await api('/api/renewal-codes');codes.innerHTML='<table><tr><th>续费码</th><th>天数</th><th>流量GB</th><th>状态</th><th>操作</th></tr>'+a.map(x=>'<tr><td>'+x.code+'</td><td>'+x.days+'</td><td>'+x.traffic_gb+'</td><td>'+(x.revoked?'已撤销':x.used_at?'已使用':'未使用')+'</td><td>'+(x.revoked||x.used_at?'—':'<button onclick="revokeCode('+x.id+')">撤销</button>')+'</td></tr>').join('')+'</table>'}catch(e){codes.textContent=e.message}}
async function revokeCode(id){if(confirm('确定撤销这个未使用的续费码？')){await api('/api/renewal-codes/'+id,{method:'DELETE'});loadCodes()}}
async function saveReality(){try{let x=await api('/api/reality',{method:'PUT',body:JSON.stringify({server_name:r_sni.value,dest:r_dest.value,short_id:r_sid.value,ws_path:r_ws.value})});r_msg.textContent='已保存';r_pub.value=x.public_key}catch(e){r_msg.textContent=e.message}}
async function randomReality(){try{let list=r_sni_list.value.split(/\\r?\\n/).map(x=>x.trim()).filter(Boolean);let x=await api('/api/reality/random',{method:'POST',body:JSON.stringify({sni_list:list,ws_path:r_ws.value})});r_sni.value=x.server_name;r_dest.value=x.dest;r_sid.value=x.short_id;r_pub.value=x.public_key;r_msg.textContent='已随机生成并应用；旧 Reality 配置需要重新导入'}catch(e){r_msg.textContent=e.message}}
async function saveTLS(){try{await api('/api/tls',{method:'PUT',body:JSON.stringify({server_name:t_sni.value,cert_file:t_cert.value,key_file:t_key.value})});t_msg.textContent='已保存'}catch(e){t_msg.textContent=e.message}}
async function init(){renderPorts();loadCodes();let r=await api('/api/reality');r_sni.value=r.server_name;r_dest.value=r.dest;r_sid.value=r.short_id;r_ws.value=r.ws_path;r_pub.value=r.public_key;let t=await api('/api/tls');t_sni.value=t.server_name;t_cert.value=t.cert_file;t_key.value=t.key_file;load()}init();
</script></html>""".replace("__PROTOCOLS__",protocol_html).replace("__PROTOCOL_KEYS__",json.dumps(list(PROTOCOLS))))

@app.get("/health")
def health():
    return {"ok":True,"version":"0.4.0","xray_config":os.path.exists("/shared/xray/config.json"),"singbox_config":os.path.exists("/shared/sing-box/config.json")}

@app.get("/api/reality")
def get_reality(req:Request):
    auth(req); reality,_=get_settings(); _,pub,_=reality_keys()
    return {**reality,"public_key":pub}

@app.put("/api/reality")
def put_reality(data:RealityIn,req:Request):
    auth(req)
    if not re.fullmatch(r"[0-9a-fA-F]{2,16}",data.short_id) or len(data.short_id)%2: raise HTTPException(400,"Short ID 必须是偶数位十六进制字符，长度 2-16 位")
    if data.ws_path and (not data.ws_path.startswith("/") or not re.fullmatch(r"/[A-Za-z0-9._~!@app.put("/api/reality")
def put_reality(data:RealityIn,req:Request):
    auth(req)
    if not re.fullmatch(r"[0-9a-fA-F]{2,16}",data.short_id): raise HTTPException(400,"Short ID 必须为 2-16 位十六进制字符")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+",data.ws_path) or not data.ws_path.startswith("/"): raise HTTPException(400,"WS 路径格式无效")
    save_settings({"reality_server_name":data.server_name,"reality_dest":data.dest,"reality_short_id":data.short_id.lower(),"reality_ws_path":data.ws_path})
    rebuild(); _,pub,_=reality_keys(); return {"ok":True,"public_key":pub}'()*+,;=:@%/-]*",data.ws_path)): raise HTTPException(400,"Path 格式无效")
    if not re.fullmatch(r"[A-Za-z0-9.-]+",data.server_name) or ":" in data.server_name: raise HTTPException(400,"SNI 域名格式无效")
    if not re.fullmatch(r"[A-Za-z0-9.-]+:[0-9]{1,5}",data.dest): raise HTTPException(400,"目标地址格式应为 域名:端口")
    save_settings({"reality_server_name":data.server_name.lower(),"reality_dest":data.dest.lower(),"reality_short_id":data.short_id.lower(),"reality_ws_path":data.ws_path})
    rebuild(); _,pub,_=reality_keys(); return {"ok":True,"public_key":pub}

@app.post("/api/reality/random")
def random_reality(data:RealityRandomIn,req:Request):
    auth(req)
    candidates=list(dict.fromkeys(x.strip().lower() for x in data.sni_list if x.strip()))
    if not candidates or any(not re.fullmatch(r"[A-Za-z0-9.-]+",x) or "." not in x for x in candidates):
        raise HTTPException(400,"SNI 列表必须是有效域名，每行一个")
    if data.ws_path and (not data.ws_path.startswith("/") or not re.fullmatch(r"/[A-Za-z0-9._~!@app.put("/api/reality")
def put_reality(data:RealityIn,req:Request):
    auth(req)
    if not re.fullmatch(r"[0-9a-fA-F]{2,16}",data.short_id): raise HTTPException(400,"Short ID 必须为 2-16 位十六进制字符")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+",data.ws_path) or not data.ws_path.startswith("/"): raise HTTPException(400,"WS 路径格式无效")
    save_settings({"reality_server_name":data.server_name,"reality_dest":data.dest,"reality_short_id":data.short_id.lower(),"reality_ws_path":data.ws_path})
    rebuild(); _,pub,_=reality_keys(); return {"ok":True,"public_key":pub}'()*+,;=:@%/-]*",data.ws_path)):
        raise HTTPException(400,"Path 格式无效")
    sni=secrets.choice(candidates)
    private,pub,sid=rotate_reality_keys()
    save_settings({"reality_server_name":sni,"reality_dest":sni+":443","reality_short_id":sid,"reality_ws_path":data.ws_path})
    try: rebuild()
    except Exception as e: raise HTTPException(400,"新 Reality 配置应用失败："+str(e))
    return {"ok":True,"server_name":sni,"dest":sni+":443","short_id":sid,"public_key":pub,"ws_path":data.ws_path}

@app.get("/api/tls")
def get_tls(req:Request):
    auth(req); _,tls=get_settings(); return tls

@app.put("/api/tls")
def put_tls(data:TLSIn,req:Request):
    auth(req)
    if not os.path.isfile(data.cert_file) or not os.path.isfile(data.key_file): raise HTTPException(400,"证书或私钥文件不存在（请填写容器内路径）")
    save_settings({"tls_server_name":data.server_name,"tls_cert_file":data.cert_file,"tls_key_file":data.key_file})
    rebuild(); return {"ok":True}

@app.get("/api/users")
def list_users(req:Request):
    auth(req); now=datetime.now(timezone.utc); result=[]
    for r in rows():
        selected=json.loads(r.get("protocols_json") or json.dumps(DEFAULT_PROTOCOLS))
        result.append({"id":r["id"],"name":r["name"],"expires_at":r["expires_at"],"enabled":bool(r["enabled"]) and datetime.fromisoformat(r["expires_at"])>now,
          "protocols":selected,"ports":json.loads(r["ports_json"] or "{}"),"ss_method":r.get("ss_method") or "aes-128-gcm",
          "subscription":(BASE+"/sub/"+r["token"] if BASE else "/sub/"+r["token"])})
    return result

@app.post("/api/users")
def add_user(data:UserIn,req:Request):
    auth(req)
    try: exp=datetime.fromisoformat(data.expires_at.replace("Z","+00:00"))
    except Exception: raise HTTPException(400,"到期时间必须为 ISO 日期时间")
    if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
    if exp<=datetime.now(timezone.utc): raise HTTPException(400,"到期时间必须在未来")
    selected=list(dict.fromkeys(data.protocols))
    if not selected or any(p not in ALL_PROTOCOLS for p in selected): raise HTTPException(400,"协议选择无效")
    if data.port_mode not in ("random","custom"): raise HTTPException(400,"端口模式无效")
    if data.ss_method not in SS_METHODS: raise HTTPException(400,"不支持的 Shadowsocks 加密方式")
    _,tls=get_settings()
    if any(p in ("trojan","hysteria2","tuic","anytls","naive") for p in selected):
        if not tls.get("cert_file") or not tls.get("key_file") or not os.path.isfile(tls["cert_file"]) or not os.path.isfile(tls["key_file"]):
            raise HTTPException(400,"所选协议需要先配置有效 TLS 证书和私钥")
    used=set()
    for r in rows():
        try: used.update(int(v) for v in json.loads(r.get("ports_json") or "{}").values())
        except Exception: pass
    try: ports=allocate_protocol_ports(selected,used,data.ports if data.port_mode=="custom" else None)
    except (ValueError,RuntimeError) as e: raise HTTPException(400,str(e))
    if any(r["name"].casefold()==data.name.casefold() for r in rows()): raise HTTPException(400,"用户中心用户名已存在")
    portal_password=data.portal_password or secrets.token_urlsafe(9)
    if len(portal_password)<8: raise HTTPException(400,"用户中心密码至少 8 位")
    token=secrets.token_urlsafe(32); uid=str(__import__("uuid").uuid4()); email=secrets.token_hex(4)+"@nodemanager"
    credentials=generate_protocol_credentials(); ss=generate_ss_password(data.ss_method)
    c=conn()
    try:
        fields=["name","token","expires_at","created_at","uuid","ss_password","email","ports_json","ss_method","protocols_json","traffic_limit_bytes","traffic_used_bytes","password_hash"]+list(credentials)
        values=[data.name,token,exp.isoformat(),datetime.now(timezone.utc).isoformat(),uid,ss,email,json.dumps(ports),data.ss_method,json.dumps(selected),int(data.traffic_limit_gb*1024**3),0,password_hash(portal_password)]+list(credentials.values())
        cur=c.execute("INSERT INTO users("+",".join(fields)+") VALUES("+",".join("?" for _ in fields)+")",values)
        c.commit(); new_id=cur.lastrowid
    finally: c.close()
    try: rebuild()
    except Exception as e:
        c=conn(); c.execute("DELETE FROM users WHERE id=?",(new_id,)); c.commit(); c.close(); rebuild()
        raise HTTPException(400,"核心配置生成失败："+str(e))
    user=next(x for x in rows() if x["id"]==new_id); info=_last_info
    links=make_links(user,HOST,info,tls)
    return {"id":new_id,"name":data.name,"token":token,"expires_at":exp.isoformat(),"protocols":selected,"ports":ports,
      "subscription":(BASE+"/sub/"+token if BASE else "/sub/"+token),"links":links,"username":data.name,"portal_password":portal_password}

@app.delete("/api/users/{uid}")
def delete_user(uid:int,req:Request):
    auth(req); c=conn(); cur=c.execute("DELETE FROM users WHERE id=?",(uid,)); c.commit(); c.close()
    if not cur.rowcount: raise HTTPException(404,"用户不存在")
    rebuild(); return {"ok":True}

@app.get("/api/users/{uid}/qr/{proto}")
def user_qr(uid:int,proto:str,req:Request):
    auth(req)
    user=next((r for r in rows() if r["id"]==uid),None)
    if not user: raise HTTPException(404,"用户不存在")
    selected=json.loads(user.get("protocols_json") or json.dumps(DEFAULT_PROTOCOLS))
    if proto not in selected: raise HTTPException(404,"用户未启用此协议")
    _,tls=get_settings(); links=make_links(user,HOST,_last_info or rebuild() or {},tls)
    names={"vless":0,"vmess":1,"shadowsocks":2,"trojan":3,"hysteria2":4,"tuic":5,"anytls":6,"naive":7,"shadowtls":8}
    # Filter links by their protocol URI scheme, not by positional assumptions.
    prefixes={"vless":"vless://","vmess":"vmess://","shadowsocks":"ss://","trojan":"trojan://","hysteria2":"hy2://","tuic":"tuic://","anytls":"anytls://","naive":"https://","shadowtls":"shadowtls://"}
    link=next((x for x in links if x.startswith(prefixes[proto])),None)
    if not link: raise HTTPException(400,"未能生成该协议链接")
    import qrcode
    from qrcode.image.svg import SvgPathImage
    img=qrcode.make(link,image_factory=SvgPathImage)
    from io import BytesIO
    out=BytesIO(); img.save(out)
    return Response(out.getvalue(),media_type="image/svg+xml")

@app.get("/sub/{token}",response_class=PlainTextResponse)
def subscription(token:str):
    user=next((r for r in rows() if r["token"]==token),None)
    if not user or not user["enabled"] or datetime.fromisoformat(user["expires_at"])<=datetime.now(timezone.utc): raise HTTPException(404,"订阅不存在或已到期")
    if not _last_info: rebuild()
    _,tls=get_settings(); links=make_links(user,HOST,_last_info,tls)
    return PlainTextResponse(base64.b64encode("\n".join(links).encode()).decode(),media_type="text/plain")


@app.put("/api/users/{uid}/quota")
def set_user_quota(uid:int,data:QuotaIn,req:Request):
    auth(req)
    c=conn()
    cur=c.execute("UPDATE users SET traffic_limit_bytes=? WHERE id=?",(int(data.traffic_limit_gb*1024**3),uid))
    c.commit(); c.close()
    if not cur.rowcount: raise HTTPException(404,"用户不存在")
    return {"ok":True,"user_id":uid,"traffic_limit_gb":data.traffic_limit_gb}

@app.get("/api/renewal-codes")
def list_renewal_codes(req:Request):
    auth(req)
    c=conn()
    result=[dict(r) for r in c.execute("SELECT id,code,days,traffic_bytes,created_at,used_at,used_by,revoked FROM renewal_codes ORDER BY id DESC").fetchall()]
    c.close()
    for r in result: r["traffic_gb"]=round(r.pop("traffic_bytes")/1024**3,3)
    return result

@app.post("/api/renewal-codes")
def create_renewal_codes(data:RenewalBatchIn,req:Request):
    auth(req)
    now=datetime.now(timezone.utc).isoformat()
    traffic=int(data.traffic_gb*1024**3)
    created=[]
    c=conn()
    try:
        for _ in range(data.count):
            code=secrets.token_urlsafe(12).replace("-","").replace("_","").upper()
            c.execute("INSERT INTO renewal_codes(code,days,traffic_bytes,created_at) VALUES(?,?,?,?)",(code,data.days,traffic,now))
            created.append({"code":code,"days":data.days,"traffic_gb":data.traffic_gb})
        c.commit()
    finally: c.close()
    return {"created":len(created),"codes":created}

@app.delete("/api/renewal-codes/{code_id}")
def revoke_renewal_code(code_id:int,req:Request):
    auth(req)
    c=conn()
    cur=c.execute("UPDATE renewal_codes SET revoked=1 WHERE id=? AND used_at IS NULL",(code_id,))
    c.commit(); c.close()
    if not cur.rowcount: raise HTTPException(404,"续费码不存在或已使用")
    return {"ok":True}


@app.get("/portal",response_class=HTMLResponse)
def portal_page():
    return HTMLResponse("""<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>用户中心</title>
<style>body{font:15px system-ui;max-width:650px;margin:35px auto;padding:0 15px;background:#f3f5f8;color:#20242a}section{background:white;padding:20px;border-radius:12px;margin:14px 0}input,button{padding:11px;margin:5px 0;border:1px solid #ccd2da;border-radius:7px;box-sizing:border-box}input{width:100%}button{cursor:pointer}a{word-break:break-all}</style>
<h2>NodeManager 用户中心</h2><section id="login"><h3>账号登录</h3><input id="username" placeholder="用户名"><input id="password" type="password" placeholder="密码"><button onclick="login()">登录</button><p id="loginmsg"></p></section>
<section id="dashboard" hidden><h3 id="welcome">账户信息</h3><p id="info"></p><p>订阅地址：<a id="sub"></a></p><h3>兑换续费码</h3><input id="code" placeholder="输入续费码"><button onclick="redeem()">立即兑换</button><p id="redeemmsg"></p><button onclick="logout()">退出登录</button></section>
<script>
async function api(p,o={}){let r=await fetch(p,{...o,headers:{'Content-Type':'application/json',...(o.headers||{})}});let j=await r.json();if(!r.ok)throw Error(j.detail||'请求失败');return j}
async function login(){try{await api('/api/portal/login',{method:'POST',body:JSON.stringify({username:username.value,password:password.value})});await load()}catch(e){loginmsg.textContent=e.message}}
async function load(){try{let x=await api('/api/portal/me');login.hidden=true;dashboard.hidden=false;welcome.textContent='你好，'+x.username;info.textContent='到期时间：'+x.expires_at+'；流量：'+x.used_gb+' GB / '+(x.limit_gb===0?'不限':x.limit_gb+' GB');sub.href=x.subscription;sub.textContent=x.subscription}catch(e){login.hidden=false;dashboard.hidden=true}}
async function redeem(){try{let x=await api('/api/portal/redeem',{method:'POST',body:JSON.stringify({code:code.value.trim()})});redeemmsg.textContent='兑换成功！新的到期时间：'+x.expires_at+'；流量额度：'+x.limit_gb+' GB';code.value='';await load()}catch(e){redeemmsg.textContent=e.message}}
async function logout(){await fetch('/api/portal/logout',{method:'POST'});load()}load();
</script></html>""")

@app.post("/api/portal/login")
def portal_login(data:PortalLoginIn,req:Request):
    c=conn()
    matches=c.execute("SELECT * FROM users WHERE name=? COLLATE NOCASE",(data.username,)).fetchall()
    if len(matches)!=1 or not matches[0]["password_hash"] or not password_verify(data.password,matches[0]["password_hash"]):
        c.close(); raise HTTPException(401,"用户名或密码错误")
    user=matches[0]
    token=secrets.token_urlsafe(32); digest=hashlib.sha256(token.encode()).hexdigest()
    expiry=(datetime.now(timezone.utc)+__import__("datetime").timedelta(days=30)).isoformat()
    c.execute("INSERT INTO portal_sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",(digest,user["id"],expiry)); c.commit(); c.close()
    out=Response(content='{"ok":true}',media_type="application/json")
    out.set_cookie("nm_portal",token,max_age=30*86400,httponly=True,secure=req.url.scheme=="https",samesite="lax",path="/")
    return out

@app.post("/api/portal/logout")
def portal_logout(req:Request):
    token=req.cookies.get("nm_portal")
    if token:
        c=conn(); c.execute("DELETE FROM portal_sessions WHERE token_hash=?",(hashlib.sha256(token.encode()).hexdigest(),)); c.commit(); c.close()
    out=Response(content='{"ok":true}',media_type="application/json"); out.delete_cookie("nm_portal",path="/"); return out

@app.get("/api/portal/me")
def portal_me(req:Request):
    u=portal_user(req); now=datetime.now(timezone.utc)
    limit=int(u.get("traffic_limit_bytes") or 0); used=int(u.get("traffic_used_bytes") or 0)
    return {"username":u["name"],"expires_at":u["expires_at"],"enabled":bool(u["enabled"]) and datetime.fromisoformat(u["expires_at"])>now,
      "limit_gb":round(limit/1024**3,3),"used_gb":round(used/1024**3,3),
      "subscription":(BASE+"/sub/"+u["token"] if BASE else "/sub/"+u["token"])}

@app.post("/api/portal/redeem")
def portal_redeem(data:RedeemIn,req:Request):
    u=portal_user(req); code=data.code.strip().upper(); now=datetime.now(timezone.utc)
    c=conn()
    try:
        c.execute("BEGIN IMMEDIATE")
        item=c.execute("SELECT * FROM renewal_codes WHERE code=?",(code,)).fetchone()
        if not item or item["revoked"] or item["used_at"]: raise HTTPException(400,"续费码无效、已使用或已撤销")
        current=datetime.fromisoformat(u["expires_at"])
        start=current if current>now else now
        new_expiry=(start+__import__("datetime").timedelta(days=int(item["days"]))).isoformat()
        new_limit=int(u.get("traffic_limit_bytes") or 0)+int(item["traffic_bytes"])
        c.execute("UPDATE users SET expires_at=?,enabled=1,traffic_limit_bytes=? WHERE id=?",(new_expiry,new_limit,u["id"]))
        cur=c.execute("UPDATE renewal_codes SET used_at=?,used_by=? WHERE id=? AND used_at IS NULL AND revoked=0",(now.isoformat(),u["id"],item["id"]))
        if cur.rowcount!=1: raise HTTPException(400,"续费码已被使用")
        c.commit()
    except Exception:
        c.rollback(); raise
    finally: c.close()
    rebuild()
    return {"ok":True,"expires_at":new_expiry,"limit_gb":round(new_limit/1024**3,3)}
