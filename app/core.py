import os, json, secrets, base64, socket, random
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

SHARED=Path(os.getenv("XRAY_SHARED","/shared/xray"))
SINGBOX_SHARED=Path(os.getenv("SINGBOX_SHARED","/shared/sing-box"))
DATA=Path(os.getenv("DATABASE","/data/nodemanager.db")).parent
SNI=os.getenv("REALITY_SERVER_NAME","www.microsoft.com")
DEST=os.getenv("REALITY_DEST","www.microsoft.com:443")
WS_PATH=os.getenv("VMESS_WS_PATH","/nmws")
METHOD=os.getenv("SHADOWSOCKS_METHOD","aes-128-gcm")
SS_METHODS=("chacha20-poly1305","aes-128-gcm","aes-256-gcm","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305")
XRAY_PROTOCOLS=("vless","vmess","shadowsocks","trojan")
SINGBOX_PROTOCOLS=("hysteria2","tuic","anytls","naive","shadowtls")
ALL_PROTOCOLS=XRAY_PROTOCOLS+SINGBOX_PROTOCOLS
PORT_MIN=int(os.getenv("RANDOM_PORT_MIN","10000"))
PORT_MAX=int(os.getenv("RANDOM_PORT_MAX","65535"))

def generate_ss_password(method):
    if method not in SS_METHODS: raise ValueError("不支持的 Shadowsocks 加密方式")
    size={"2022-blake3-aes-128-gcm":16,"2022-blake3-aes-256-gcm":32,"2022-blake3-chacha20-poly1305":32}.get(method)
    return base64.b64encode(secrets.token_bytes(size)).decode() if size else secrets.token_urlsafe(32)

def reality_keys():
    p=DATA/"reality.json"
    if p.exists():
        d=json.loads(p.read_text()); return d["private_key"],d["public_key"],d["short_id"]
    return rotate_reality_keys()

def rotate_reality_keys():
    key=X25519PrivateKey.generate()
    prv=key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
    pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    enc=lambda value:base64.urlsafe_b64encode(value).decode().rstrip("=")
    d={"private_key":enc(prv),"public_key":enc(pub),"short_id":secrets.token_hex(8)}
    p=DATA/"reality.json"
    p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_suffix(".json.tmp"); tmp.write_text(json.dumps(d)); tmp.chmod(0o600); tmp.replace(p); p.chmod(0o600)
    return d["private_key"],d["public_key"],d["short_id"]

def port_available(port):
    for family,address in ((socket.AF_INET,("0.0.0.0",port)),(socket.AF_INET6,("::",port))):
        for socktype in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            s=socket.socket(family,socktype)
            try: s.bind(address)
            except OSError:
                if family==socket.AF_INET: return False
            finally: s.close()
    return True

def allocate_protocol_ports(protocols,used=None,custom=None):
    used=set(int(x) for x in (used or []))
    protocols=list(dict.fromkeys(protocols))
    if not protocols or any(p not in ALL_PROTOCOLS for p in protocols):
        raise ValueError("请选择至少一个有效协议")
    if custom is not None and set(custom)!=set(protocols):
        raise ValueError("自定义端口必须与所选协议一一对应")
    result={}
    for proto in protocols:
        if custom is not None:
            p=int(custom[proto])
            if p<1 or p>65535: raise ValueError(f"{proto} 端口范围必须是 1-65535")
            if p in used or not port_available(p): raise ValueError(f"端口 {p} 已被占用")
        else:
            for _ in range(5000):
                p=random.randint(PORT_MIN,PORT_MAX)
                if p not in used and port_available(p): break
            else: raise RuntimeError("无法分配可用端口，请调整端口范围")
        result[proto]=p; used.add(p)
    return result

# Backward-compatible helper retained for existing tests and old callers.
def allocate_ports(used=None,custom=None):
    if custom is not None:
        old={"vless":"vless","vmess":"vmess","ss":"shadowsocks"}
        mapped={old.get(k,k):v for k,v in custom.items()}
        p=allocate_protocol_ports(["vless","vmess","shadowsocks"],used,mapped)
        return {"vless":p["vless"],"vmess":p["vmess"],"ss":p["shadowsocks"]}
    p=allocate_protocol_ports(["vless","vmess","shadowsocks"],used)
    return {"vless":p["vless"],"vmess":p["vmess"],"ss":p["shadowsocks"]}

def _active(u):
    return bool(u.get("enabled",1)) and datetime.fromisoformat(u["expires_at"])>datetime.now(timezone.utc)

def _selected(u):
    selected=json.loads(u.get("protocols_json") or '["vless","vmess","shadowsocks"]')
    return selected

def _ports(u):
    p=json.loads(u.get("ports_json") or "{}")
    if "ss" in p and "shadowsocks" not in p: p["shadowsocks"]=p["ss"]
    return p

def build_xray_config(users,reality=None,tls=None):
    private,public,short_id=reality_keys()
    reality=reality or {}
    sni=reality.get("server_name") or SNI
    dest=reality.get("dest") or DEST
    sid=reality.get("short_id") or short_id
    if not reality.get("short_id"): sid=short_id
    ws_path=reality.get("ws_path",WS_PATH)
    tls=tls or {}
    inbounds=[]
    for u in users:
        if not _active(u): continue
        ports=_ports(u); selected=_selected(u); uid=u["uuid"]; email=u["email"]
        if "vless" in selected:
            inbounds.append({"tag":f"user-{u['id']}-vless","listen":"0.0.0.0","port":int(ports["vless"]),"protocol":"vless","settings":{"clients":[{"id":uid,"email":email}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":False,"dest":dest,"xver":0,"serverNames":[sni],"privateKey":private,"shortIds":[sid]}}})
        if "vmess" in selected:
            inbounds.append({"tag":f"user-{u['id']}-vmess","listen":"0.0.0.0","port":int(ports["vmess"]),"protocol":"vmess","settings":{"clients":[{"id":uid,"alterId":0,"email":email}]},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":ws_path}}})
        if "shadowsocks" in selected:
            inbounds.append({"tag":f"user-{u['id']}-ss","listen":"0.0.0.0","port":int(ports["shadowsocks"]),"protocol":"shadowsocks","settings":{"network":"tcp,udp","method":u.get("ss_method") or METHOD,"password":u["ss_password"],"email":email}})
        if "trojan" in selected:
            if not tls.get("cert_file") or not tls.get("key_file"): raise ValueError("Trojan 需要先在 TLS 设置中配置证书和私钥")
            inbounds.append({"tag":f"user-{u['id']}-trojan","listen":"0.0.0.0","port":int(ports["trojan"]),"protocol":"trojan","settings":{"clients":[{"password":u["trojan_password"],"email":email}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":tls.get("server_name") or sni,"certificates":[{"certificateFile":tls["cert_file"],"keyFile":tls["key_file"]}]}}})
    cfg={"log":{"loglevel":"warning"},"stats":{},"policy":{"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}}},"inbounds":inbounds,"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}]}
    SHARED.mkdir(parents=True,exist_ok=True); tmp=SHARED/"config.json.tmp"; tmp.write_text(json.dumps(cfg,indent=2)); tmp.replace(SHARED/"config.json")
    return {"public_key":public,"private_key":private,"short_id":sid,"sni":sni,"dest":dest,"ws_path":ws_path,"method":METHOD}

def build_singbox_config(users,tls=None):
    from app.protocols import build_singbox_inbounds
    tls=tls or {}
    inbounds=build_singbox_inbounds(users,tls.get("cert_file"),tls.get("key_file"),tls.get("server_name") or SNI)
    cfg={"log":{"level":"warn"},"inbounds":inbounds,"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"}],"route":{"final":"direct"}}
    SINGBOX_SHARED.mkdir(parents=True,exist_ok=True); tmp=SINGBOX_SHARED/"config.json.tmp"; tmp.write_text(json.dumps(cfg,indent=2)); tmp.replace(SINGBOX_SHARED/"config.json")
    return cfg

def build_config(users,reality=None,tls=None):
    info=build_xray_config(users,reality,tls)
    build_singbox_config(users,tls)
    return info

def make_links(u,host,info,tls=None):
    from urllib.parse import quote
    name=quote(u["name"].replace(" ","_"))
    ports=_ports(u); selected=_selected(u); links=[]
    if "vless" in selected:
        links.append(f'vless://{u["uuid"]}@{host}:{ports["vless"]}?encryption=none&security=reality&sni={info["sni"]}&fp=chrome&pbk={info["public_key"]}&sid={info["short_id"]}&type=tcp#{name}-VLESS-Reality')
    if "vmess" in selected:
        vm={"v":"2","ps":u["name"]+"-VMess-WS","add":host,"port":str(ports["vmess"]),"id":u["uuid"],"aid":"0","scy":"auto","net":"ws","type":"none","host":"","path":info["ws_path"],"tls":""}
        links.append("vmess://"+base64.b64encode(json.dumps(vm,separators=(",",":")).encode()).decode())
    if "shadowsocks" in selected:
        raw=base64.urlsafe_b64encode(f'{u.get("ss_method") or info["method"]}:{u["ss_password"]}'.encode()).decode().rstrip("=")
        links.append(f'ss://{raw}@{host}:{ports["shadowsocks"]}#{name}-SS')
    if "trojan" in selected:
        links.append(f'trojan://{u["trojan_password"]}@{host}:{ports["trojan"]}?security=tls&sni={(tls or {}).get("server_name") or info["sni"]}#{name}-Trojan')
    # Sing-box protocols are emitted in their standard URI forms where widely supported.
    if "hysteria2" in selected: links.append(f'hy2://{u["hysteria2_password"]}@{host}:{ports["hysteria2"]}/?sni={(tls or {}).get("server_name") or info["sni"]}#{name}-Hysteria2')
    if "tuic" in selected: links.append(f'tuic://{u["uuid"]}:{u["tuic_password"]}@{host}:{ports["tuic"]}?congestion_control=bbr&udp_relay_mode=native& sni={(tls or {}).get("server_name") or info["sni"]}#{name}-TUIC'.replace(" ",""))
    if "anytls" in selected: links.append(f'anytls://{u["anytls_password"]}@{host}:{ports["anytls"]}?sni={(tls or {}).get("server_name") or info["sni"]}#{name}-AnyTLS')
    if "naive" in selected: links.append(f'https://{u["naive_username"]}:{u["naive_password"]}@{host}:{ports["naive"]}#{name}-Naive')
    if "shadowtls" in selected: links.append(f'shadowtls://{u["shadowtls_password"]}@{host}:{ports["shadowtls"]}?version=3&host={(tls or {}).get("server_name") or info["sni"]}#{name}-ShadowTLS')
    return links
