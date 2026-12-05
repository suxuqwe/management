import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

DB=os.getenv("DATABASE","/data/nodemanager.db")
ADMIN=os.getenv("ADMIN_USER","admin")
PASSWORD=os.getenv("ADMIN_PASSWORD","")
BASE=os.getenv("PUBLIC_BASE_URL","").rstrip("/")
app=FastAPI(title="NodeManager",version="0.1.0")

def conn():
    os.makedirs(os.path.dirname(DB),exist_ok=True)
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,token TEXT UNIQUE NOT NULL,expires_at TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL)""")
    c.commit(); return c

def auth(req):
    a=req.headers.get("authorization","")
    if not a.startswith("Basic "): raise HTTPException(401,"需要登录",headers={"WWW-Authenticate":"Basic"})
    import base64
    try: u,p=base64.b64decode(a[6:]).decode().split(":",1)
    except Exception: raise HTTPException(401,"认证失败")
    if not (hmac.compare_digest(u,ADMIN) and hmac.compare_digest(p,PASSWORD)): raise HTTPException(401,"用户名或密码错误")

class UserIn(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    expires_at:str

@app.get("/",response_class=HTMLResponse)
def home(req:Request):
    auth(req)
    return HTMLResponse("""<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NodeManager</title><style>body{font:16px system-ui;max-width:900px;margin:35px auto;padding:0 16px;background:#f5f6f8}section{background:white;padding:20px;border-radius:12px;margin:15px 0}input,button{padding:10px;margin:5px;border:1px solid #ccc;border-radius:6px}button{cursor:pointer}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #ddd;text-align:left}</style><h2>NodeManager 节点用户管理</h2><section><h3>创建用户</h3><input id="name" placeholder="用户名"><input id="date" type="datetime-local"><button onclick="add()">创建</button><p id="msg"></p></section><section><h3>用户列表</h3><button onclick="load()">刷新</button><div id="list"></div></section><script>async function api(p,o={}){let r=await fetch(p,{...o,headers:{'Content-Type':'application/json',...(o.headers||{})}});let j=await r.json();if(!r.ok)throw Error(j.detail||'请求失败');return j}async function load(){let a=await api('/api/users');document.getElementById('list').innerHTML='<table><tr><th>ID</th><th>用户</th><th>到期</th><th>状态</th><th>订阅</th><th>操作</th></tr>'+a.map(x=>'<tr><td>'+x.id+'</td><td>'+x.name+'</td><td>'+x.expires_at+'</td><td>'+(x.enabled?'启用':'禁用')+'</td><td><a target="_blank" href="'+x.subscription+'">查看</a></td><td><button onclick="del('+x.id+')">删除</button></td></tr>').join('')+'</table>'}async function add(){try{let d=new Date(document.getElementById('date').value);let n=document.getElementById('name').value;if(!n||isNaN(d))throw Error('请填写用户名和到期时间');let x=await api('/api/users',{method:'POST',body:JSON.stringify({name:n,expires_at:d.toISOString()})});document.getElementById('msg').textContent='创建成功，订阅令牌：'+x.token;load()}catch(e){document.getElementById('msg').textContent=e.message}}async function del(id){if(confirm('确定删除？')){await api('/api/users/'+id,{method:'DELETE'});load()}}load();</script></html>""")

@app.get("/health")
def health(): return {"ok":True,"version":"0.1.0"}

@app.get("/api/users")
def users(req:Request):
    auth(req); c=conn(); rows=c.execute("SELECT * FROM users ORDER BY id DESC").fetchall(); c.close()
    return [dict(id=r["id"],name=r["name"],expires_at=r["expires_at"],enabled=bool(r["enabled"]),subscription=(BASE+"/sub/"+r["token"] if BASE else "/sub/"+r["token"])) for r in rows]

@app.post("/api/users")
def add_user(data:UserIn,req:Request):
    auth(req)
    try: exp=datetime.fromisoformat(data.expires_at.replace("Z","+00:00"))
    except Exception: raise HTTPException(400,"expires_at 必须是 ISO 日期时间")
    if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
    if exp<=datetime.now(timezone.utc): raise HTTPException(400,"到期时间必须在未来")
    token=secrets.token_urlsafe(32); c=conn()
    try: cur=c.execute("INSERT INTO users(name,token,expires_at,created_at) VALUES(?,?,?,?)",(data.name,token,exp.isoformat(),datetime.now(timezone.utc).isoformat())); c.commit(); uid=cur.lastrowid
    finally: c.close()
    return {"id":uid,"name":data.name,"token":token,"expires_at":exp.isoformat(),"subscription":(BASE+"/sub/"+token if BASE else "/sub/"+token)}

@app.delete("/api/users/{uid}")
def delete_user(uid:int,req:Request):
    auth(req); c=conn(); cur=c.execute("DELETE FROM users WHERE id=?",(uid,)); c.commit(); c.close()
    if not cur.rowcount: raise HTTPException(404,"用户不存在")
    return {"ok":True}

@app.get("/sub/{token}",response_class=PlainTextResponse)
def subscription(token:str):
    c=conn(); r=c.execute("SELECT * FROM users WHERE token=?",(token,)).fetchone(); c.close()
    if not r or not r["enabled"] or datetime.fromisoformat(r["expires_at"])<=datetime.now(timezone.utc): raise HTTPException(404,"订阅不存在或已到期")
    return PlainTextResponse("# NodeManager MVP：尚未接入 Xray/sing-box 节点配置，当前不是可用代理订阅\n",media_type="text/plain")
