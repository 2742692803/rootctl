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

# 兼容旧版本配置：把 webroot 指向模块目录（Web 文件只在模块目录，/data/adb/rootctl 只放配置）
if [ -f "$DATA/config.json" ]; then
    sed -i "s#\"webroot\": *\"[^\"]*\"#\"webroot\": \"$MODDIR/webroot\"#" "$DATA/config.json" 2>/dev/null
fi
# 清理旧版本残留的网页副本，确保全模块只保留一份 Web 文件（模块目录 webroot/）
rm -rf "$DATA/web" "$MODDIR/web" "$MODDIR/webroot/app.html" 2>/dev/null

# 确保 adb_keys 存在且权限正确（仅在存在 adbd 时）
if [ -d /data/misc/adb ]; then
    if [ ! -f /data/misc/adb/adb_keys ]; then
        : > /data/misc/adb/adb_keys 2>/dev/null
    fi
    chown system:shell /data/misc/adb/adb_keys 2>/dev/null
    chmod 0640 /data/misc/adb/adb_keys 2>/dev/null
    chcon u:object_r:adb_keys_file:s0 /data/misc/adb/adb_keys 2>/dev/null
fi

# ---- ADB 调试配置（默认关闭 adb，用户可在设置或 WebUI 开启）----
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

# 调试方式：默认 usb（关闭 TCP），可选 tcp
ADB_MODE=usb
if [ -f "$DATA/adb_mode" ] && [ "$(cat "$DATA/adb_mode" 2>/dev/null)" = "tcp" ]; then
    ADB_MODE=tcp
fi
echo "$ADB_MODE" > "$DATA/adb_mode" 2>/dev/null

# ADB 总开关：默认关闭（0）。用户可在系统设置或 WebUI 开启，状态记录在文件里供开机恢复。
ADB_ENABLED=0
if [ -f "$DATA/adb_enabled" ] && [ "$(cat "$DATA/adb_enabled" 2>/dev/null)" = "1" ]; then
    ADB_ENABLED=1
fi
echo "$ADB_ENABLED" > "$DATA/adb_enabled" 2>/dev/null

cur_port=$(getprop service.adb.tcp.port 2>/dev/null)
# 按配置设置 adb 总开关（默认关闭）
settings put global adb_enabled "$ADB_ENABLED" 2>/dev/null
if [ "$ADB_ENABLED" != "1" ]; then
    stop adbd 2>/dev/null
fi

if [ "$ADB_MODE" = "usb" ]; then
    # USB 模式：端口属性设为 0（Android 标准：仅 USB）
    if [ "$cur_port" != "0" ]; then
        setprop service.adb.tcp.port 0 2>/dev/null
        setprop persist.adb.tcp.port 0 2>/dev/null
        stop adbd 2>/dev/null; start adbd 2>/dev/null
    fi
else
    # TCP 模式：设置端口属性
    if [ "$cur_port" != "$ADB_PORT" ]; then
        setprop persist.adb.tcp.port "$ADB_PORT" 2>/dev/null
        setprop service.adb.tcp.port "$ADB_PORT" 2>/dev/null
    fi
    if [ "$cur_port" != "$ADB_PORT" ] || [ "$(getprop init.svc.adbd 2>/dev/null)" != "running" ]; then
        stop adbd 2>/dev/null; start adbd 2>/dev/null
    fi
fi

# 后台启动守护进程，使用环境变量指定路径
export ROOTCTL_CONF="$DATA/config.json"
export ROOTCTL_LOG="$DATA/rootctl.log"
export ROOTCTL_PID="$DATA/rootctl.pid"
export ROOTCTL_WEBROOT="$MODDIR/webroot"
export ROOTCTL_ADB_KEYS="/data/misc/adb/adb_keys"
export ROOTCTL_DEVICES_PATH="$DATA/devices.json"

# 避免重复启动
if [ -f "$DATA/rootctl.pid" ]; then
    oldpid=$(cat "$DATA/rootctl.pid" 2>/dev/null)
    if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
        exit 0
    fi
fi

nohup "$BIN" "$DATA/config.json" >/dev/null 2>&1 &
