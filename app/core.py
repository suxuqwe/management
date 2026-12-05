import os, json, uuid, secrets, base64, hashlib, time
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

SHARED=Path(os.getenv("XRAY_SHARED","/shared/xray"))
DATA=Path(os.getenv("DATABASE","/data/nodemanager.db")).parent
HOST=os.getenv("NODE_HOST","YOUR_SERVER_IP")
SNI=os.getenv("REALITY_SERVER_NAME","www.microsoft.com")
DEST=os.getenv("REALITY_DEST","www.microsoft.com:443")
PORT=int(os.getenv("VLESS_REALITY_PORT","443"))
VMESS_PORT=int(os.getenv("VMESS_WS_PORT","8080"))
SS_PORT=int(os.getenv("SHADOWSOCKS_PORT","8388"))
WS_PATH=os.getenv("VMESS_WS_PATH","/nmws")
METHOD=os.getenv("SHADOWSOCKS_METHOD","aes-128-gcm")

def reality_keys():
    p=DATA/"reality.json"
    if p.exists():
        d=json.loads(p.read_text()); return d["private_key"],d["public_key"],d["short_id"]
    key=X25519PrivateKey.generate()
    prv=key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
    pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    enc=lambda b:base64.urlsafe_b64encode(b).decode().rstrip("=")
    d={"private_key":enc(prv),"public_key":enc(pub),"short_id":secrets.token_hex(8)}
    p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps(d)); p.chmod(0o600)
    return d["private_key"],d["public_key"],d["short_id"]

def build_config(users):
    private,public,short_id=reality_keys()
    vless=[]; vmess=[]; ss=[]
    for u in users:
        if not u["enabled"] or datetime.fromisoformat(u["expires_at"])<=datetime.now(timezone.utc): continue
        vless.append({"id":u["uuid"],"email":u["email"],"flow":""})
        vmess.append({"id":u["uuid"],"alterId":0,"email":u["email"]})
        ss.append({"email":u["email"],"method":METHOD,"password":u["ss_password"]})
    config={
      "log":{"loglevel":"warning"},
      "stats":{},
      "policy":{"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}}},
      "inbounds":[
        {"tag":"vless-reality","listen":"0.0.0.0","port":PORT,"protocol":"vless",
         "settings":{"clients":vless,"decryption":"none"},
         "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":False,"dest":DEST,"xver":0,"serverNames":[SNI],"privateKey":private,"shortIds":[short_id]}}},
        {"tag":"vmess-ws","listen":"0.0.0.0","port":VMESS_PORT,"protocol":"vmess",
         "settings":{"clients":vmess},
         "streamSettings":{"network":"ws","security":"none","wsSettings":{"path":WS_PATH}}},
        {"tag":"shadowsocks","listen":"0.0.0.0","port":SS_PORT,"protocol":"shadowsocks",
         "settings":{"clients":ss,"network":"tcp,udp"}}
      ],
      "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}]
    }
    SHARED.mkdir(parents=True,exist_ok=True)
    tmp=SHARED/"config.json.tmp"; tmp.write_text(json.dumps(config,ensure_ascii=False,indent=2)); tmp.replace(SHARED/"config.json")
    return {"public_key":public,"short_id":short_id,"sni":SNI,"dest":DEST,"vless_port":PORT,"vmess_port":VMESS_PORT,"ss_port":SS_PORT,"ws_path":WS_PATH,"method":METHOD}

def make_links(u,host,info):
    name=u["name"].replace(" ","_")
    v=f'vless://{u["uuid"]}@{host}:{info["vless_port"]}?encryption=none&security=reality&sni={info["sni"]}&fp=chrome&pbk={info["public_key"]}&sid={info["short_id"]}&type=tcp#{name}-VLESS-Reality'
    vm={"v":"2","ps":name+"-VMess-WS","add":host,"port":str(info["vmess_port"]),"id":u["uuid"],"aid":"0","scy":"auto","net":"ws","type":"none","host":"","path":info["ws_path"],"tls":""}
    vmess="vmess://"+base64.b64encode(json.dumps(vm,separators=(",",":")).encode()).decode()
    raw=base64.b64encode(f'{info["method"]}:{u["ss_password"]}'.encode()).decode()
    ss=f'ss://{raw}@{host}:{info["ss_port"]}#{name}-SS'
    return [v,vmess,ss]
