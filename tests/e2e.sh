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

${CC:-cc} -O2 -Wall -Wextra -std=gnu11 -o "$BIN" src/sha256.c src/config.c src/server.c
"$BIN" "$ROOTCTL_CONF" & PID=$!
sleep 0.5
PORT="$PORT" TMP="$TMP" ROOTCTL_ADB_ENABLED_FILE="$ROOTCTL_ADB_ENABLED_FILE" python3 tests/e2e_client.py
echo "==> E2E 全部通过"
