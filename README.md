# NodeManager

Docker 部署的中文节点用户管理面板。当前版本接入 Xray Core，支持每个用户独立分配节点端口。

## 一键安装

Debian 11/12、Ubuntu 22.04/24.04，使用 root 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/suxuqwe/management/main/install.sh)
```

安装脚本会安装依赖和 Docker（如缺失）、克隆项目、生成随机后台密码、构建并启动管理面板及 Xray Core。后台端口 3000。

## 已接入协议

- VLESS + TCP + REALITY
- VMess + WebSocket（当前明文 WS）
- Shadowsocks（TCP/UDP），支持六种加密方式：`chacha20-poly1305`、`aes-128-gcm`、`aes-256-gcm`、`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`。创建用户时可单独选择加密方式，SS 2022 自动生成对应长度的预共享密钥。

每个用户创建时，三种协议分别获得独立端口。订阅自动生成三种协议客户端链接；删除用户或到期后，对应端口和客户端配置会从 Xray 配置中移除。

## 端口分配

创建用户时可选择：
- 随机端口：默认从 10000-65535 中分配，自动检查端口是否已占用。
- 自定义端口：每种协议可单独填写 1-65535 范围内的端口；端口不能重复或被占用。

Xray 和管理端使用 Docker host 网络模式，端口直接监听宿主机，不再依赖逐个写 Docker ports 映射。服务器防火墙及云平台安全组仍需放行实际分配的 TCP/UDP 端口。随机端口范围可在 .env 设置 RANDOM_PORT_MIN、RANDOM_PORT_MAX；自定义端口范围为 1-65535。

管理面板 TCP 3000 建议只允许自己的管理 IP 访问。

## 修改节点域名

编辑 /opt/nodemanager/.env，设置：
```env
PUBLIC_BASE_URL=https://你的域名
NODE_HOST=你的节点域名
REALITY_SERVER_NAME=www.microsoft.com
REALITY_DEST=www.microsoft.com:443
```
然后执行 `cd /opt/nodemanager && docker compose up -d --build`。

## 当前尚未完成

- sing-box 核心及 Hysteria2、TUIC、AnyTLS、NaiveProxy、ShadowTLS 等协议管理适配
- Trojan TLS、证书自动申请/续签
- 流量统计及在线人数的后台展示（尚未接入 Xray Stats API）
- 二维码、完整 Reality 可视化向导
- 自动化客户端互通测试

此版本适合先在测试 VPS 上验证 Xray 进程、端口监听、客户端连接和订阅导入。不是完整生产版本。管理端口 3000 建议限制来源 IP，并在反向代理后启用 HTTPS。
