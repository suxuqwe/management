import os, json, uuid, secrets, base64, socket, random
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

SHARED=Path(os.getenv("XRAY_SHARED","/shared/xray"))
DATA=Path(os.getenv("DATABASE","/data/nodemanager.db")).parent
HOST=os.getenv("NODE_HOST","YOUR_SERVER_IP")
SNI=os.getenv("REALITY_SERVER_NAME","www.microsoft.com")
DEST=os.getenv("REALITY_DEST","www.microsoft.com:443")
WS_PATH=os.getenv("VMESS_WS_PATH","/nmws")
METHOD=os.getenv("SHADOWSOCKS_METHOD","aes-128-gcm")
SS_METHODS=("chacha20-poly1305","aes-128-gcm","aes-256-gcm","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305")

def generate_ss_password(method):
    if method not in SS_METHODS: raise ValueError("不支持的 Shadowsocks 加密方式")
    if method=="2022-blake3-aes-128-gcm": size=16
    elif method in ("2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"): size=32
    else: return secrets.token_urlsafe(32)
    return base64.b64encode(secrets.token_bytes(size)).decode()
PORT_MIN=int(os.getenv("RANDOM_PORT_MIN","10000"))
PORT_MAX=int(os.getenv("RANDOM_PORT_MAX","65535"))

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

def port_available(port):
    for family, address in ((socket.AF_INET,("0.0.0.0",port)),(socket.AF_INET6,("::",port))):
        for socktype in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            s=socket.socket(family,socktype)
            try:
                s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                s.bind(address)
            except OSError:
                if family==socket.AF_INET: return False
            finally: s.close()
    return True

def allocate_ports(used=None, custom=None):
    used=set(used or [])
    if custom is not None:
        result={k:int(v) for k,v in custom.items()}
        if set(result)!={"vless","vmess","ss"}: raise ValueError("必须填写 VLESS、VMess、Shadowsocks 三个端口")
        if any(p<1 or p>65535 for p in result.values()): raise ValueError("端口范围必须是 1-65535")
        if len(set(result.values()))!=3: raise ValueError("三种协议不能使用相同端口")
        for p in result.values():
            if p in used or not port_available(p): raise ValueError(f"端口 {p} 已被占用")
        return result
    result={}
    for proto in ("vless","vmess","ss"):
        for _ in range(5000):
            p=random.randint(PORT_MIN,PORT_MAX)
            if p not in used and p not in result.values() and port_available(p):
                result[proto]=p; break
        else: raise RuntimeError("无法分配可用端口，请调整 RANDOM_PORT_MIN/RANDOM_PORT_MAX")
    return result

def build_config(users):
    private,public,short_id=reality_keys()
    inbounds=[]
    now=datetime.now(timezone.utc)
    for u in users:
        if not u["enabled"] or datetime.fromisoformat(u["expires_at"])<=now: continue
        ports=json.loads(u.get("ports_json") or "{}")
        if set(ports)!={"vless","vmess","ss"}: continue
        uid=u["uuid"]; email=u["email"]
        inbounds.extend([
          {"tag":f"user-{u['id']}-vless","listen":"0.0.0.0","port":int(ports["vless"]),"protocol":"vless",
           "settings":{"clients":[{"id":uid,"email":email}],"decryption":"none"},
           "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":False,"dest":DEST,"xver":0,"serverNames":[SNI],"privateKey":private,"shortIds":[short_id]}}},
          {"tag":f"user-{u['id']}-vmess","listen":"0.0.0.0","port":int(ports["vmess"]),"protocol":"vmess",
           "settings":{"clients":[{"id":uid,"alterId":0,"email":email}]},
           "streamSettings":{"network":"ws","security":"none","wsSettings":{"path":WS_PATH}}},
          {"tag":f"user-{u['id']}-ss","listen":"0.0.0.0","port":int(ports["ss"]),"protocol":"shadowsocks",
           "settings":{"network":"tcp,udp","method":u.get("ss_method") or METHOD,"password":u["ss_password"],"email":email}}
        ])
    config={"log":{"loglevel":"warning"},"stats":{},"policy":{"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}}},"inbounds":inbounds,"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}]}
    SHARED.mkdir(parents=True,exist_ok=True)
    tmp=SHARED/"config.json.tmp"; tmp.write_text(json.dumps(config,ensure_ascii=False,indent=2)); tmp.replace(SHARED/"config.json")
    return {"public_key":public,"short_id":short_id,"sni":SNI,"dest":DEST,"ws_path":WS_PATH,"method":METHOD}

def make_links(u,host,info):
    name=u["name"].replace(" ","_")
    ports=json.loads(u["ports_json"])
    v=f'vless://{u["uuid"]}@{host}:{ports["vless"]}?encryption=none&security=reality&sni={info["sni"]}&fp=chrome&pbk={info["public_key"]}&sid={info["short_id"]}&type=tcp#{name}-VLESS-Reality'
    vm={"v":"2","ps":name+"-VMess-WS","add":host,"port":str(ports["vmess"]),"id":u["uuid"],"aid":"0","scy":"auto","net":"ws","type":"none","host":"","path":info["ws_path"],"tls":""}
    vmess="vmess://"+base64.b64encode(json.dumps(vm,separators=(",",":")).encode()).decode()
    raw=base64.urlsafe_b64encode(f'{u.get("ss_method") or info["method"]}:{u["ss_password"]}'.encode()).decode().rstrip("=")
    ss=f'ss://{raw}@{host}:{ports["ss"]}#{name}-SS'
    return [v,vmess,ss]
