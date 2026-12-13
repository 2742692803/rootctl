#!/usr/bin/env bash
# 端到端测试：编译 host 版、启动服务、验证登录/API/密钥导入
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=build/rootctl
TMP="$(pwd)/build/e2e-tmp"
rm -rf "$TMP"; mkdir -p "$TMP"
trap 'kill ${PID:-} 2>/dev/null || true; sleep 0.2; rm -rf "$TMP"' EXIT

mkdir -p "$TMP/webroot" "$TMP/adb" "$TMP/data"
cp src/webroot/* "$TMP/webroot/"

# 生成 RSA 密钥对，并转换成 adb mincrypt 公钥格式
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP/adbkey.pem" 2>/dev/null
export TEST_ADB_PUB="$TMP/adbkey.pub"
python3 tools/gen_adb_pub.py "$TMP/adbkey.pem" test@localhost > "$TEST_ADB_PUB"

# 选一个随机空闲端口，避免与遗留进程冲突
if [ -z "${PORT:-}" ]; then
  PORT=$((20000 + RANDOM % 20000))
  while ss -ltn 2>/dev/null | grep -q ":$PORT "; do PORT=$((20000 + RANDOM % 20000)); done
fi
export ROOTCTL_CONF="$TMP/config.json" ROOTCTL_WEBROOT="$TMP/webroot" \
       ROOTCTL_ADB_KEYS="$TMP/adb/adb_keys" ROOTCTL_LOG="$TMP/log" \
       ROOTCTL_PID="$TMP/pid" ROOTCTL_PORT="$PORT" \
       ROOTCTL_ADB_PORT_FILE="$TMP/adb_port" ROOTCTL_ADB_MODE_FILE="$TMP/adb_mode" \
       ROOTCTL_ADB_ENABLED_FILE="$TMP/adb_enabled" ROOTCTL_DEVICES_PATH="$TMP/devices.json"
: > "$TMP/adb/adb_keys"
echo 5555 > "$TMP/adb_port"

# 模拟 Android 系统命令，让"读取设备实际情况"的 API 在测试环境可用
mkdir -p "$TMP/bin"
cat > "$TMP/bin/getprop" <<EOF
#!/bin/sh
case "\$1" in
  service.adb.tcp.port) cat "$TMP/adb_port" 2>/dev/null || echo 0 ;;
  init.svc.adbd) echo running ;;
  *) echo "" ;;
esac
EOF
cat > "$TMP/bin/setprop" <<EOF
#!/bin/sh
[ "\$1" = "service.adb.tcp.port" ] && echo "\$2" > "$TMP/adb_port"
exit 0
EOF
cat > "$TMP/bin/settings" <<EOF
#!/bin/sh
if [ "\$1" = "get" ]; then cat "$TMP/adb_enabled" 2>/dev/null || echo 1
elif [ "\$1" = "put" ]; then echo "\$4" > "$TMP/adb_enabled"; fi
exit 0
EOF
cat > "$TMP/bin/adbd" <<EOF
#!/bin/sh
exit 0
EOF
# 模拟 abx2xml/xml2abx：测试环境用纯文本 XML 代替 ABX 二进制
cat > "$TMP/bin/abx2xml" <<EOF
#!/bin/sh
# abx2xml input output  -> 直接复制（测试环境 input 本身就是 XML 文本）
cp "\$1" "\$2" 2>/dev/null
exit 0
EOF
cat > "$TMP/bin/xml2abx" <<EOF
#!/bin/sh
# xml2abx -i file -> 原地转换，测试环境保留 XML 不转换
exit 0
EOF
# 注意 adb_temp_keys_sync 调用格式：abx2xml input output（2参数）和 xml2abx -i file
chmod +x "$TMP/bin/"*
# 种子 keystore（测试用纯文本 XML）
cat > "$TMP/temp_keys.xml" <<EOF
<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<keyStore version="1">
</keyStore>
EOF
export ROOTCTL_TEMP_KEYS_PATH="$TMP/temp_keys.xml" ROOTCTL_TK_TMP="$TMP/tk-work.xml"
export PATH="$TMP/bin:$PATH"

${CC:-cc} -O2 -Wall -Wextra -std=gnu11 -o "$BIN" src/sha256.c src/config.c src/server.c
"$BIN" "$ROOTCTL_CONF" & PID=$!
sleep 0.5
PORT="$PORT" TMP="$TMP" ROOTCTL_ADB_ENABLED_FILE="$ROOTCTL_ADB_ENABLED_FILE" ROOTCTL_TEMP_KEYS_PATH="$ROOTCTL_TEMP_KEYS_PATH" python3 tests/e2e_client.py
echo "==> E2E 全部通过"
