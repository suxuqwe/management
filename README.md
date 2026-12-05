# NodeManager

Docker 部署的中文节点用户管理面板。当前版本接入 Xray Core，可用于基础真实节点联调测试。

## 一键安装

Debian 11/12、Ubuntu 22.04/24.04，使用 root 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/suxuqwe/management/main/install.sh)
```

安装脚本会安装依赖和 Docker（如缺失）、克隆项目、生成随机后台密码、构建并启动管理面板及 Xray Core。后台端口 3000。

## 已接入协议

- VLESS + TCP + REALITY：默认 TCP 443，自动生成 X25519 密钥对和 shortId。
- VMess + WebSocket：默认 TCP 8080，路径 /nmws（当前明文 WS）。
- Shadowsocks：默认 TCP/UDP 8388，aes-128-gcm。

创建用户时自动生成各协议客户端参数和订阅链接。订阅内容为 base64 编码的多协议 URI。用户删除后会从 Xray 配置移除；到期后台轮询后自动删除数据库记录并从节点移除（最长约 30 秒）。

## 端口

需要在服务器防火墙和云平台安全组放行：
- TCP 3000：管理面板（建议只允许自己的管理 IP 访问）
- TCP 443：VLESS Reality
- TCP 8080：VMess WS
- TCP/UDP 8388：Shadowsocks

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

- sing-box 核心及 sing-box 管理适配
- Trojan TLS、证书自动申请/续签
- 流量统计及在线人数的后台展示（Xray 配置已开启用户流量统计计数策略，但尚未接入 Stats API 展示）
- 二维码、完整 Reality 可视化向导
- 自动化客户端互通测试

此版本适合先在测试 VPS 上验证 Xray 进程、端口监听、客户端连接和订阅导入。不是完整生产版本。建议管理端口 3000 限制来源 IP，并在反向代理后启用 HTTPS。
