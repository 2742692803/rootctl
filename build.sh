#!/usr/bin/env bash
# rootctl 一键构建：编译 arm64 静态二进制 + 打包 Magisk/KernelSU 模块
set -euo pipefail
cd "$(dirname "$0")"

CROSS=${CROSS:-aarch64-linux-gnu-gcc}
command -v "$CROSS" >/dev/null 2>&1 || { echo "缺少交叉编译器 $CROSS" >&2; exit 1; }

VERSION=$(grep -E '^version=' module/module.prop | head -1 | cut -d= -f2 | tr -d '\r')
OUT=${OUT:-"rootctl-${VERSION}.zip"}

echo "==> 编译原生守护进程 ($( "$CROSS" -dumpmachine ))"
mkdir -p module/bin module/webroot
"$CROSS" -O2 -Wall -Wextra -std=gnu11 -static \
    -o module/bin/rootctl \
    src/sha256.c src/config.c src/server.c
chmod 0755 module/bin/rootctl
cp -f src/webroot/* module/webroot/
chmod 0755 module/service.sh

echo "==> 打包模块 $VERSION -> $OUT"
rm -f "$OUT"
( cd module && zip -q -r "../$OUT" . \
    -x '*.DS_Store' -x '.git*' -x '*.md' )
echo "==> 完成: $OUT ($(du -h "$OUT" | cut -f1))"
sha256sum "$OUT"
