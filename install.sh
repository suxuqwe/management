#!/usr/bin/env bash
set -euo pipefail
REPO="https://github.com/suxuqwe/management.git"
DIR="/opt/nodemanager"
if [ "$(id -u)" -ne 0 ]; then echo "请使用 root 执行"; exit 1; fi
if ! command -v apt-get >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1 && ! command -v yum >/dev/null 2>&1; then
  echo "暂不支持此系统的自动安装依赖"; exit 1
fi
if ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -y && apt-get install -y git curl openssl
  elif command -v dnf >/dev/null 2>&1; then dnf install -y git curl openssl
  else yum install -y git curl openssl; fi
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "未检测到 Docker，开始安装..."
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker
if [ -d "$DIR/.git" ]; then
  git -C "$DIR" pull --ff-only
else
  if [ -e "$DIR" ]; then mv "$DIR" "${DIR}.bak.$(date +%s)"; fi
  git clone "$REPO" "$DIR"
fi
cd "$DIR"
if [ ! -f .env ]; then
  ADMIN_PASS="$(openssl rand -hex 16)"
  PUBLIC_IP="$(curl -4fsS https://api.ipify.org 2>/dev/null || echo YOUR_SERVER_IP)"
  cat > .env <<EOF
ADMIN_USER=admin
ADMIN_PASSWORD=$ADMIN_PASS
PUBLIC_BASE_URL=http://$PUBLIC_IP:3000
NODE_HOST=$PUBLIC_IP
EOF
  chmod 600 .env
  echo
  echo "后台账号：admin"
  echo "后台密码：$ADMIN_PASS"
  echo "请立即保存密码！"
fi
PUBLIC_IP="$(curl -4fsS https://api.ipify.org 2>/dev/null || echo YOUR_SERVER_IP)"
if ! grep -q '^NODE_HOST=' .env; then echo "NODE_HOST=$PUBLIC_IP" >> .env; fi
install -m 755 "$DIR/update.sh" /usr/local/bin/nodemanager-update
install -m 755 "$DIR/uninstall.sh" /usr/local/bin/nodemanager-uninstall
echo "更新命令：nodemanager-update"
echo "卸载命令：nodemanager-uninstall"
docker compose up -d --build
echo
echo "安装完成： http://$PUBLIC_IP:3000"
echo "节点端口：由后台创建用户时按所选协议自动分配，请在防火墙/安全组放行对应 TCP/UDP 端口。"
echo "已启用 Xray 与 sing-box 双核心；TLS 协议请先在后台填写证书路径。"
echo "查看日志：cd $DIR && docker compose logs -f"
