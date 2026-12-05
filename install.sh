#!/usr/bin/env bash
set -euo pipefail
REPO="https://github.com/suxuqwe/management.git"
DIR="/opt/nodemanager"
if ! command -v docker >/dev/null 2>&1; then
  echo "未检测到 Docker，开始安装 Docker..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
fi
if [ -d "$DIR/.git" ]; then
  git -C "$DIR" pull --ff-only
else
  if [ -e "$DIR" ]; then mv "$DIR" "${DIR}.bak.$(date +%s)"; fi
  git clone "$REPO" "$DIR"
fi
cd "$DIR"
if [ ! -f .env ]; then
  ADMIN_PASS="$(openssl rand -hex 16)"
  cat > .env <<EOF
ADMIN_USER=admin
ADMIN_PASSWORD=$ADMIN_PASS
PUBLIC_BASE_URL=http://$(curl -4fsS https://api.ipify.org 2>/dev/null || echo YOUR_SERVER_IP):3000
EOF
  chmod 600 .env
  echo
  echo "后台账号：admin"
  echo "后台密码：$ADMIN_PASS"
  echo "请保存密码！"
fi
docker compose up -d --build
echo
echo "安装完成： http://服务器IP:3000"
echo "查看日志：cd $DIR && docker compose logs -f"
