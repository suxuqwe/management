# NodeManager

Docker 部署的中文节点用户管理面板，支持 Xray 与 sing-box 双核心，按用户勾选协议并独立分配端口和账号。

## 一键安装

Debian 11/12、Ubuntu 22.04/24.04，使用 root 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/suxuqwe/management/main/install.sh)
```

安装脚本会安装 Docker（如缺失）、克隆项目、生成随机后台密码并构建管理端、Xray 和 sing-box。后台端口 3000。

## 当前协议目录

**Xray**
- VLESS + TCP + REALITY
- VMess + WebSocket（明文 WS）
- Shadowsocks TCP/UDP（六种加密方式）
- Trojan + TLS

**sing-box**
- Hysteria2
- TUIC
- AnyTLS
- NaiveProxy
- ShadowTLS

创建用户时可多选协议；每个所选协议独立分配端口及账号凭据。删除用户、到期清理会重新生成两套核心配置。后台提供协议分享链接、二维码、Reality 参数配置，以及 TLS 证书/私钥路径配置。

## 端口与证书

- 随机端口默认从 10000-65535 分配，并检查 TCP/UDP 端口占用。
- 自定义端口可按已选协议逐个填写 1-65535 端口。
- Docker 使用 host 网络，需在 VPS 防火墙和云安全组放行实际分配的 TCP/UDP 端口。
- TLS 协议需先准备证书。Compose 将宿主机 `/etc/letsencrypt` 只读挂载到容器相同路径；在后台填写容器内证书和私钥路径。
- Reality 的 SNI、目标地址、Short ID、WS 路径可在后台配置；密钥对自动持久化。

## 部署更新

```bash
cd /opt/nodemanager
git pull
docker compose up -d --build
```

更新前请保留 `.env`，不要删除 Docker volumes；用户数据在持久化数据库卷中。

## 测试状态与限制

CI 会执行 Python 单元测试、Compose 校验、构建三个容器镜像，并检查 Xray/sing-box 运行时工具。CI 通过不代表已完成真实客户端互通测试。请先在测试 VPS 验证各协议客户端连接、证书链、UDP 可达性和订阅导入。

目前没有自动申请/续签 TLS 证书，也没有流量统计/在线人数面板；二维码提供协议分享链接编码，不等同于所有客户端都能直接扫码识别。管理端口 3000 建议限制来源 IP，并在反向代理后启用 HTTPS。
