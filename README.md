# NodeManager

Docker 部署的中文节点用户管理面板（当前 0.1.0 MVP）。

## 一键安装

Debian 11/12、Ubuntu 22.04/24.04，使用 root 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/suxuqwe/management/main/install.sh)
```

安装脚本会安装 Docker（如缺失）、拉取项目、生成随机后台密码并启动容器。后台端口：3000。

## 当前已实现

- HTTP Basic 后台认证
- SQLite 用户记录
- 创建、查看、删除用户
- 用户到期后订阅端点拒绝访问
- Docker Compose 部署及持久化数据卷

## 尚未实现（请注意）

当前版本**不是完整代理节点管理系统**。尚未接入 Xray/sing-box，不会真正创建或禁用 VMess/VLESS/Trojan/Shadowsocks 等客户端；订阅端点只是占位说明，不可导入客户端使用。流量统计、在线人数、二维码、自动 TLS/Reality 向导、真实互通测试尚未实现。请勿用于生产或承载真实用户。

升级：`cd /opt/nodemanager && docker compose pull && docker compose up -d --build`（本仓库暂未发布镜像，更新代码后执行即可）。
