#!/usr/bin/env python3
"""从 RSA 私钥(PEM)生成 adbkey.pub 一行内容（依赖 openssl CLI）。

输出：base64(mincrypt struct) [comment]
mincrypt struct (524 bytes):
    u32 n0inv      = -n[0]^-1 mod 2^32（小端）
    u32[64] n      = 模数，小端
    u32[64] rr     = R^2 mod n, R = 2^2048，小端
    u32 e          = 65537，小端
注：前 4 字节 words=64 也包含在内（总长 524）。
"""
import base64
import subprocess
import sys


def der_pubkey(pem_path):
    out = subprocess.check_output(
        ["openssl", "rsa", "-in", pem_path, "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL)
    return out


def read_len(b, i):
    l = b[i]; i += 1
    if l & 0x80:
        k = l & 0x7f
        l = int.from_bytes(b[i:i+k], "big")
        i += k
    return l, i


def parse_spki(der):
    # SubjectPublicKeyInfo ::= SEQ { SEQ { OID, NULL }, BIT STRING }
    i = 1; _, i = read_len(der, i)          # outer SEQ
    assert der[i] == 0x30
    i += 1; ln, i = read_len(der, i)
    inner_end = i + ln
    while i < inner_end:                     # skip OID / params
        tag = der[i]; i += 1
        ll, i = read_len(der, i)
        i += ll
    assert der[i] == 0x03                    # BIT STRING
    i += 1; ll, i = read_len(der, i)
    i += 1                                   # skip unused-bits byte
    assert der[i] == 0x30                    # RSAPublicKey SEQ
    i += 1; ln, i = read_len(der, i)
    end = i + ln
    ints = []
    while i < end:
        assert der[i] == 0x02, f"unexpected tag {der[i]:x}"
        i += 1; ll, i = read_len(der, i)
        ints.append(int.from_bytes(der[i:i+ll], "big"))
        i += ll
    return ints[0], ints[1]                  # n, e


def encode(n, e):
    if n.bit_length() != 2048:
        raise ValueError("仅支持 2048 位 RSA 密钥")
    n_le = n.to_bytes(256, "little")
    n0 = int.from_bytes(n_le[:4], "little")
    inv = n0
    for _ in range(4):
        inv = (inv * (2 - n0 * inv)) & 0xFFFFFFFF
    n0inv = (-inv) & 0xFFFFFFFF
    rr = pow(2, 4096, n).to_bytes(256, "little")
    struct = ((64).to_bytes(4, "little") + n0inv.to_bytes(4, "little")
              + n_le + rr + e.to_bytes(4, "little"))
    assert len(struct) == 524
    return base64.b64encode(struct).decode()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: gen_adb_pub.py <private.pem> [comment]", file=sys.stderr)
        sys.exit(2)
    n, e = parse_spki(der_pubkey(sys.argv[1]))
    line = encode(n, e)
    if len(sys.argv) > 2:
        line += " " + sys.argv[2]
    print(line)
