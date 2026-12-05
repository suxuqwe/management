"""Protocol metadata and sing-box inbound generation.

This module is deliberately independent from persistence/UI so protocol configs can
be validated in isolation before they are wired into user lifecycle management.
"""
import secrets

XRAY_PROTOCOLS = {
    "vless": {"label": "VLESS + REALITY", "core": "xray", "transport": "tcp", "tls": "reality"},
    "vmess": {"label": "VMess + WebSocket", "core": "xray", "transport": "ws", "tls": "none"},
    "shadowsocks": {"label": "Shadowsocks", "core": "xray", "transport": "tcp+udp", "tls": "none"},
    "trojan": {"label": "Trojan + TLS", "core": "xray", "transport": "tcp", "tls": "tls"},
}
SINGBOX_PROTOCOLS = {
    "hysteria2": {"label": "Hysteria2", "core": "sing-box", "transport": "udp", "tls": "tls"},
    "tuic": {"label": "TUIC", "core": "sing-box", "transport": "udp", "tls": "tls"},
    "anytls": {"label": "AnyTLS", "core": "sing-box", "transport": "tcp", "tls": "tls"},
    "naive": {"label": "NaiveProxy", "core": "sing-box", "transport": "tcp", "tls": "tls"},
    "shadowtls": {"label": "ShadowTLS", "core": "sing-box", "transport": "tcp", "tls": "shadowtls"},
}
PROTOCOLS = {**XRAY_PROTOCOLS, **SINGBOX_PROTOCOLS}


def _tls(cert_file, key_file, server_name):
    if not cert_file or not key_file:
        raise ValueError("此协议需要先配置 TLS 证书和私钥")
    return {"enabled": True, "server_name": server_name, "certificate_path": cert_file, "key_path": key_file}


def build_singbox_inbounds(users, host, cert_file, key_file, server_name):
    """Build one sing-box inbound per enabled user protocol.

    User dictionaries must contain id, name, enabled, expires_at, protocols_json,
    ports_json and protocol-specific credential fields. Missing credentials fail
    closed instead of silently producing unusable inbounds.
    """
    from datetime import datetime, timezone
    import json

    result = []
    now = datetime.now(timezone.utc)
    for user in users:
        if not user.get("enabled") or datetime.fromisoformat(user["expires_at"]) <= now:
            continue
        selected = json.loads(user.get("protocols_json") or "[]")
        ports = json.loads(user.get("ports_json") or "{}")
        for proto in selected:
            if proto not in SINGBOX_PROTOCOLS:
                continue
            if proto not in ports:
                raise ValueError(f"用户 {user['name']} 缺少 {proto} 端口")
            port = int(ports[proto])
            tag = f"user-{user['id']}-{proto}"
            tls = _tls(cert_file, key_file, server_name)
            if proto == "hysteria2":
                inbound = {"type": "hysteria2", "tag": tag, "listen": "::", "listen_port": port,
                           "users": [{"name": user['email'], "password": user['hysteria2_password']}], "tls": tls}
            elif proto == "tuic":
                inbound = {"type": "tuic", "tag": tag, "listen": "::", "listen_port": port,
                           "users": [{"name": user['email'], "uuid": user['uuid'], "password": user['tuic_password']}],
                           "congestion_control": "bbr", "tls": tls}
            elif proto == "anytls":
                inbound = {"type": "anytls", "tag": tag, "listen": "::", "listen_port": port,
                           "users": [{"name": user['email'], "password": user['anytls_password']}], "tls": tls}
            elif proto == "naive":
                inbound = {"type": "naive", "tag": tag, "listen": "::", "listen_port": port,
                           "users": [{"username": user['naive_username'], "password": user['naive_password']}], "tls": tls}
            else:
                inbound = {"type": "shadowtls", "tag": tag, "listen": "::", "listen_port": port,
                           "version": 3, "users": [{"name": user['email'], "password": user['shadowtls_password']}],
                           "handshake": {"server": server_name, "server_port": 443}, "strict": True}
            result.append(inbound)
    return result


def generate_protocol_credentials():
    """Generate independent credentials for sing-box protocol accounts."""
    return {
        "hysteria2_password": secrets.token_urlsafe(24),
        "tuic_password": secrets.token_urlsafe(24),
        "anytls_password": secrets.token_urlsafe(24),
        "naive_username": secrets.token_hex(8),
        "naive_password": secrets.token_urlsafe(24),
        "shadowtls_password": secrets.token_urlsafe(24),
    }
