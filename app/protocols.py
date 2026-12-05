"""Protocol catalog and sing-box inbound configuration generation."""
import secrets
from datetime import datetime, timezone
import json

XRAY_PROTOCOLS = {
    "vless": {"label":"VLESS + REALITY","core":"xray","transport":"tcp","tls":"reality"},
    "vmess": {"label":"VMess + WebSocket","core":"xray","transport":"ws","tls":"none"},
    "shadowsocks": {"label":"Shadowsocks","core":"xray","transport":"tcp+udp","tls":"none"},
    "trojan": {"label":"Trojan + TLS","core":"xray","transport":"tcp","tls":"tls"},
}
SINGBOX_PROTOCOLS = {
    "hysteria2":{"label":"Hysteria2","core":"sing-box","transport":"udp","tls":"tls"},
    "tuic":{"label":"TUIC","core":"sing-box","transport":"udp","tls":"tls"},
    "anytls":{"label":"AnyTLS","core":"sing-box","transport":"tcp","tls":"tls"},
    "naive":{"label":"NaiveProxy","core":"sing-box","transport":"tcp","tls":"tls"},
    "shadowtls":{"label":"ShadowTLS","core":"sing-box","transport":"tcp","tls":"shadowtls"},
}
PROTOCOLS={**XRAY_PROTOCOLS,**SINGBOX_PROTOCOLS}


def generate_protocol_credentials():
    return {
        "trojan_password":secrets.token_urlsafe(24),
        "hysteria2_password":secrets.token_urlsafe(24),
        "tuic_password":secrets.token_urlsafe(24),
        "anytls_password":secrets.token_urlsafe(24),
        "naive_username":secrets.token_hex(8),
        "naive_password":secrets.token_urlsafe(24),
        "shadowtls_password":secrets.token_urlsafe(24),
    }


def build_singbox_inbounds(users,cert_file,key_file,server_name):
    inbounds=[]
    now=datetime.now(timezone.utc)
    for user in users:
        if not user.get("enabled",1) or datetime.fromisoformat(user["expires_at"])<=now:
            continue
        selected=json.loads(user.get("protocols_json") or '["vless","vmess","shadowsocks"]')
        ports=json.loads(user.get("ports_json") or "{}")
        for proto in selected:
            if proto not in SINGBOX_PROTOCOLS: continue
            if proto not in ports: raise ValueError(f"用户 {user['name']} 缺少 {proto} 端口")
            port=int(ports[proto]); tag=f"user-{user['id']}-{proto}"
            if proto!="shadowtls" and (not cert_file or not key_file):
                raise ValueError(f"{proto} 需要先配置 TLS 证书和私钥")
            tls={"enabled":True,"server_name":server_name,"certificate_path":cert_file,"key_path":key_file} if proto!="shadowtls" else None
            if proto=="hysteria2":
                inbound={"type":"hysteria2","tag":tag,"listen":"::","listen_port":port,"users":[{"name":user["email"],"password":user["hysteria2_password"]}],"tls":tls}
            elif proto=="tuic":
                inbound={"type":"tuic","tag":tag,"listen":"::","listen_port":port,"users":[{"name":user["email"],"uuid":user["uuid"],"password":user["tuic_password"]}],"congestion_control":"bbr","tls":tls}
            elif proto=="anytls":
                inbound={"type":"anytls","tag":tag,"listen":"::","listen_port":port,"users":[{"name":user["email"],"password":user["anytls_password"]}],"tls":tls}
            elif proto=="naive":
                inbound={"type":"naive","tag":tag,"listen":"::","listen_port":port,"users":[{"username":user["naive_username"],"password":user["naive_password"]}],"tls":tls}
            else:
                inbound={"type":"shadowtls","tag":tag,"listen":"::","listen_port":port,"version":3,"users":[{"name":user["email"],"password":user["shadowtls_password"]}],"handshake":{"server":server_name,"server_port":443},"strict":True}
            inbounds.append(inbound)
    return inbounds
