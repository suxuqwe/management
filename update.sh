#!/usr/bin/env bash
set -Eeuo pipefail

DIR="/opt/nodemanager"
BRANCH="main"
COMMAND="/usr/local/bin/nodemanager-update"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 执行：$COMMAND"
  exit 1
fi

if [ ! -d "$DIR/.git" ]; then
  echo "错误：未找到项目 Git 目录：$DIR"
  exit 1
fi

cd "$DIR"

CURRENT_BRANCH="$(git branch --show-current)"
if [ "$CURRENT_BRANCH" != "$BRANCH" ]; then
  echo "错误：当前分支是 $CURRENT_BRANCH，预期分支是 $BRANCH。"
  exit 1
fi

if [ -n "$(git status --porcelain)" ]; then
  echo "检测到本地文件有未提交修改，为避免覆盖你的配置，已停止更新。"
  echo
  git status --short
  echo
  echo "请先处理以上修改，再执行：$COMMAND"
  exit 1
fi

echo "===== 获取 GitHub 最新版本 ====="
git fetch origin "$BRANCH"
git pull --ff-only origin "$BRANCH"

echo
echo "===== 检查 Docker Compose 配置 ====="
docker compose config -q

echo
echo "===== 构建并更新面板及核心 ====="
docker compose up -d --build

echo
echo "===== 更新命令 ====="
install -m 755 "$DIR/update.sh" "$COMMAND"
install -m 755 "$DIR/uninstall.sh" /usr/local/bin/nodemanager-uninstall
echo "卸载命令：nodemanager-uninstall"

echo
echo "===== 容器状态 ====="
docker compose ps

echo
echo "更新完成。数据库和 .env 配置会保留。"
