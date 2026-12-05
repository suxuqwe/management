# Xray 接入测试

本版本新增真实 Xray Core 容器，支持 VLESS + REALITY、VMess + WebSocket（明文 WS）、Shadowsocks TCP/UDP。

## 安装
使用 README 的一键脚本。安装后查看：
```bash
cd /opt/nodemanager
docker compose ps
docker compose logs --tail=100 nodemanager xray
```

## 节点参数
- VLESS Reality：TCP 443；SNI 默认 www.microsoft.com；REALITY 公钥由面板自动生成；订阅链接含公钥。
- VMess WS：TCP 8080；路径 /nmws；当前为明文 WebSocket，建议放在可信反代之后。
- Shadowsocks：TCP/UDP 8388；aes-128-gcm。

在面板创建用户后，用户列表中的订阅地址返回 VLESS Reality、VMess WS 和 Shadowsocks URI。服务器防火墙和云安全组需要放行对应 TCP/UDP 端口。

## 限制
本版尚未实现 Trojan、自动 TLS 证书签发/续期、流量统计 UI、在线人数 UI、自动过期删除策略和 sing-box。到期用户会从 Xray 生成配置和订阅中排除；数据库记录保留，需手动删除。请先用测试服务器验证，勿直接用于生产。
