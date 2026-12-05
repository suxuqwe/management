#!/usr/bin/env bash
set -Eeuo pipefail

DIR="/opt/nodemanager"
UNINSTALL_COMMAND="/usr/local/bin/nodemanager-uninstall"
UPDATE_COMMAND="/usr/local/bin/nodemanager-update"

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 执行：$UNINSTALL_COMMAND"
  exit 1
fi

if [ ! -f "$DIR/docker-compose.yml" ]; then
  echo "未找到项目文件：$DIR/docker-compose.yml"
  exit 1
fi

echo "即将卸载 NodeManager："
echo "  - 停止并删除面板、Xray、sing-box 容器"
echo "  - 删除本地构建的项目镜像"
echo "  - 删除项目目录和全局管理命令"
echo "  - 默认保留 Docker 数据卷（用户数据库等数据）"
echo
read -r -p "确认继续卸载？请输入 yes：" answer
if [ "$answer" != "yes" ]; then
  echo "已取消卸载。"
  exit 0
fi

cd "$DIR"

echo
echo "===== 停止并删除容器 ====="
docker compose down --remove-orphans --rmi local

echo
read -r -p "是否同时删除所有 NodeManager 数据卷（用户、数据库、核心配置将永久删除）？请输入 DELETE 确认：" delete_data
if [ "$delete_data" = "DELETE" ]; then
  echo "===== 删除数据卷 ====="
  docker compose down --volumes --remove-orphans
  echo "数据卷已删除。"
else
  echo "已保留数据卷。以后重新安装时可继续使用原数据。"
fi

echo
echo "===== 删除项目文件和管理命令 ====="
rm -f "$UPDATE_COMMAND" "$UNINSTALL_COMMAND"
cd /
rm -rf "$DIR"

echo
echo "NodeManager 卸载完成。"
