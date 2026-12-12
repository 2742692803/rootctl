#!/system/bin/sh
# rootctl 启动脚本（Magisk / KernelSU 通用）
MODDIR=${0%/*}
BIN="$MODDIR/bin/rootctl"

# 数据目录（实际写入 /data/rootctl，模块升级不丢失配置）
DATA=/data/rootctl
mkdir -p "$DATA" 2>/dev/null
chmod 0700 "$DATA" 2>/dev/null

# 复制链接：WebUI 文件通过模块目录提供，避免覆盖系统路径
mkdir -p "$DATA/web" 2>/dev/null
cp -f "$MODDIR/web/"* "$DATA/web/" 2>/dev/null
chmod 0644 "$DATA/web/"* 2>/dev/null

# 确保 adb_keys 存在且权限正确（仅在存在 adbd 时）
if [ -d /data/misc/adb ]; then
    if [ ! -f /data/misc/adb/adb_keys ]; then
        : > /data/misc/adb/adb_keys 2>/dev/null
    fi
    chown system:shell /data/misc/adb/adb_keys 2>/dev/null
    chmod 0640 /data/misc/adb/adb_keys 2>/dev/null
    chcon u:object_r:adb_keys_file:s0 /data/misc/adb/adb_keys 2>/dev/null
fi

# 后台启动守护进程，使用环境变量指定路径
export ROOTCTL_CONF="$DATA/config.json"
export ROOTCTL_LOG="$DATA/rootctl.log"
export ROOTCTL_PID="$DATA/rootctl.pid"
export ROOTCTL_WEBROOT="$DATA/web"
export ROOTCTL_ADB_KEYS="/data/misc/adb/adb_keys"

# 避免重复启动
if [ -f "$DATA/rootctl.pid" ]; then
    oldpid=$(cat "$DATA/rootctl.pid" 2>/dev/null)
    if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
        exit 0
    fi
fi

nohup "$BIN" "$DATA/config.json" >/dev/null 2>&1 &
