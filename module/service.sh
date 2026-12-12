#!/system/bin/sh
# rootctl 启动脚本（Magisk / KernelSU 通用）
MODDIR=${0%/*}
BIN="$MODDIR/bin/rootctl"

# 某些 Magisk/KernelSU 安装器不保留 zip 内的可执行位，这里主动修正
chmod 0755 "$BIN" 2>/dev/null

# 数据目录（实际写入 /data/adb/rootctl，模块升级不丢失配置）
DATA=/data/adb/rootctl
mkdir -p "$DATA" 2>/dev/null
chmod 0700 "$DATA" 2>/dev/null

# 复制链接：WebUI 文件通过模块目录提供，避免覆盖系统路径
mkdir -p "$DATA/web" 2>/dev/null
cp -f "$MODDIR/web/"* "$DATA/web/" 2>/dev/null
chmod 0644 "$DATA/web/"* 2>/dev/null

# 兼容旧版本配置：把 webroot 从旧路径同步到新路径，避免 WebUI 404
if [ -f "$DATA/config.json" ]; then
    sed -i "s#\"webroot\": *\"[^\"]*\"#\"webroot\": \"$DATA/web\"#" "$DATA/config.json" 2>/dev/null
fi

# 确保 adb_keys 存在且权限正确（仅在存在 adbd 时）
if [ -d /data/misc/adb ]; then
    if [ ! -f /data/misc/adb/adb_keys ]; then
        : > /data/misc/adb/adb_keys 2>/dev/null
    fi
    chown system:shell /data/misc/adb/adb_keys 2>/dev/null
    chmod 0640 /data/misc/adb/adb_keys 2>/dev/null
    chcon u:object_r:adb_keys_file:s0 /data/misc/adb/adb_keys 2>/dev/null
fi

# ---- 开机自动启动 ADB TCP 服务（默认端口 5555）----
ADB_PORT=5555
# 如需改端口，写入 /data/adb/rootctl/adb_port 即可（1-65535）
if [ -f "$DATA/adb_port" ]; then
    p=$(cat "$DATA/adb_port" 2>/dev/null)
    case "$p" in
        ''|*[!0-9]*) ;;
        *) if [ "$p" -gt 0 ] && [ "$p" -lt 65536 ]; then ADB_PORT="$p"; fi ;;
    esac
fi
echo "$ADB_PORT" > "$DATA/adb_port" 2>/dev/null

cur_port=$(getprop service.adb.tcp.port 2>/dev/null)
# 确保 adb 总开关打开（USB 调试）
if [ "$(settings get global adb_enabled 2>/dev/null)" != "1" ]; then
    settings put global adb_enabled 1 2>/dev/null
fi
if [ "$cur_port" != "$ADB_PORT" ]; then
    # persist 属性供下次开机 init 自动设置，service 属性供当前会话生效
    setprop persist.adb.tcp.port "$ADB_PORT" 2>/dev/null
    setprop service.adb.tcp.port "$ADB_PORT" 2>/dev/null
fi
# 确保 adbd 正在监听 TCP（幂等：仅在端口变化时重启）
if [ "$cur_port" != "$ADB_PORT" ] || [ "$(getprop init.svc.adbd 2>/dev/null)" != "running" ]; then
    stop adbd 2>/dev/null
    start adbd 2>/dev/null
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
