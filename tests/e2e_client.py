#!/usr/bin/env python3
import http.cookiejar
import json
import os
import urllib.request
import urllib.error

PORT = os.environ.get("PORT", "18080")
BASE = f"http://127.0.0.1:{PORT}"
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def req(path, data=None, method=None, csrf=True):
    h = {"Content-Type": "application/json"}
    if csrf:
        h["X-Requested-With"] = "rootctl"
    body = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with opener.open(r, timeout=5) as f:
            return f.status, json.loads(f.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


# 1. 未登录访问首页返回独立登录页
with urllib.request.urlopen(BASE + "/", timeout=5) as f:
    html = f.read().decode()
    assert "登录" in html and "请输入管理密码" in html, "未登录应返回独立登录页"
print("  [ok] 未登录访问首页 -> 登录页")

# 2. 错误密码
s, j = req("/api/login", {"password": "wrong"})
assert s == 401 and not j["ok"], (s, j)
print("  [ok] 错误密码被拒绝")

# 3. 正确密码登录
s, j = req("/api/login", {"password": "rootctl"})
assert s == 200 and j["ok"], (s, j)
assert any(c.name == "rootctl_sid" for c in cj)
print("  [ok] 默认密码登录成功，获得会话 Cookie")

# 4. 已登录访问首页
with opener.open(BASE + "/", timeout=5) as f:
    assert "管理面板" in f.read().decode()
print("  [ok] 登录后访问管理面板")

# 4b. 已登录后静态资源必须可访问（回归：strstr(path,"\0") 曾导致 403）
with opener.open(BASE + "/style.css", timeout=5) as f:
    css = f.read().decode()
    assert "--bg:" in css, "已登录时 CSS 应正常返回"
print("  [ok] 已登录静态资源 CSS 可访问")

# 5. 状态接口
s, j = req("/api/status")
assert j["ok"] and j["key_count"] == 0 and "adb_port" in j, j
print("  [ok] 状态接口（含 ADB 端口字段）")

# 6. CSRF 校验
s, j = req("/api/config", {"port": 8080}, csrf=False)
assert s == 403, (s, j)
print("  [ok] CSRF 防护生效")

# 6b. 模拟旧版导入的公钥（仅在 adb_keys，无名称记录），应显示为"未命名设备"
legacy_key = open(os.environ["TEST_ADB_PUB"]).read().strip()
legacy_hash = None
import hashlib
# 用另一把测试密钥模拟旧数据
import subprocess, tempfile
lk = tempfile.NamedTemporaryFile(mode='w', suffix='.pem', delete=False)
lk.close()
subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',lk.name],
               capture_output=True)
legacy_pub = subprocess.check_output(['python3','tools/gen_adb_pub.py',lk.name,'legacy'],text=True).strip()
ak = os.environ.get('ROOTCTL_ADB_KEYS')
with open(ak,'a') as f: f.write(legacy_pub+'\n')
s, j = req("/api/devices")
assert any(d['name']=='未命名设备' for d in j), j
legacy_hash = [d['hash'] for d in j if d['name']=='未命名设备'][0]
print("  [ok] 旧版无名公钥自动显示为未命名设备")

# 6c. 命名旧设备
s, j = req("/api/devices/rename", {"hash":legacy_hash,"name":"旧设备"})
assert j["ok"], j
s, j = req("/api/devices")
assert any(d['hash']==legacy_hash and d['name']=='旧设备' for d in j), j
print("  [ok] 未命名设备可命名")
# 删除旧设备，恢复干净状态用于后续测试
req("/api/devices/remove", {"hash":legacy_hash})

# 7. 设备接口：无效密钥
s, j = req("/api/devices/add", {"name": "测试机", "key": "not-a-key"})
assert s == 400, (s, j)
print("  [ok] 无效密钥被拒绝")
s, j = req("/api/devices/add", {"key": "xxx"})
assert s == 400, (s, j)
print("  [ok] 缺少设备名称被拒绝")

# 8. 添加真实设备（带名称）
key = open(os.environ["TEST_ADB_PUB"]).read().strip()
s, j = req("/api/devices/add", {"name": "测试笔记本", "key": key})
assert s == 200 and j["ok"], (s, j)
print("  [ok] 设备添加成功")

s, j = req("/api/devices")
assert j and len(j) == 1 and j[0]["name"] == "测试笔记本" and "key" not in j[0] and "pub" not in j[0], j
dev_hash = j[0]["hash"]
assert len(dev_hash) == 16, j
print("  [ok] 设备列表仅含名称与 ID，公钥不回显")

# 8a2. 公钥同步到 Framework keystore (adb_temp_keys.xml)
tk = os.environ.get("ROOTCTL_TEMP_KEYS_PATH")
if tk:
    kxml = open(tk).read()
    assert "adbKey" in kxml and key[:30] in kxml, "公钥应同步到 adb_temp_keys.xml"
    print("  [ok] 公钥已同步到 adb_temp_keys.xml")

# 8a. 重复添加同一公钥
s, j = req("/api/devices/add", {"name": "另一台", "key": key})
assert s == 400, (s, j)
print("  [ok] 重复公钥被拒绝")

s, j = req("/api/status")
assert j["ok"] and j["key_count"] == 1, j
print("  [ok] 导入后密钥计数正确")

# 8b. ADB 控制接口
s, j = req("/api/adb")
assert j["ok"] and "adb_enabled" in j and "adb_port" in j, j
print("  [ok] ADB 状态接口")
s, j = req("/api/adb", {"adb_port": 5556})
assert j["ok"], j
s, j = req("/api/adb")
assert j["adb_port"] == 5556, j
print("  [ok] ADB 端口设置")
s, j = req("/api/adb", {"adb_port": 70000})
assert s == 400, (s, j)
print("  [ok] 非法 ADB 端口被拒绝")
import os
ef = os.environ.get("ROOTCTL_ADB_ENABLED_FILE")
s, j = req("/api/adb", {"adb_enabled": 1})
assert j["ok"], j
if ef:
    assert open(ef).read().strip() == "1", "adb_enabled 状态应写入文件供开机恢复"
print("  [ok] USB 调试开关接口（状态已持久化）")
s, j = req("/api/adb", {"mode": "usb"})
assert j["ok"], j
s, j = req("/api/adb")
assert j["mode"] == "usb", j
print("  [ok] 调试方式切换到 USB")
s, j = req("/api/adb", {"mode": "tcp"})
assert j["ok"], j
s, j = req("/api/adb")
assert j["mode"] == "tcp", j
print("  [ok] 调试方式切回 TCP")
s, j = req("/api/adb", {"mode": "invalid"})
assert s == 400, (s, j)
print("  [ok] 非法调试方式被拒绝")

# 9. 修改配置
s, j = req("/api/config")
assert "session_timeout" in j and j["session_timeout"] == 3600, j
print("  [ok] 默认会话超时 3600 秒")
s, j = req("/api/config", {"port": 18081, "bind": "127.0.0.1", "session_timeout": 7200})
assert j["ok"], j
s, j = req("/api/config")
assert j["port"] == 18081 and j["bind"] == "127.0.0.1" and j["session_timeout"] == 7200, j
print("  [ok] 配置读写（含会话超时）")

# 10. 修改密码
s, j = req("/api/password", {"new_password": "newpass123"})
assert j["ok"], j
s, j = req("/api/logout", {})
# 新密码登录（新 opener 避免 cookie 干扰）
cj2 = http.cookiejar.CookieJar()
opener2 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj2))
r = urllib.request.Request(BASE + "/api/login", data=json.dumps({"password": "newpass123"}).encode(),
                           headers={"Content-Type": "application/json"})
with opener2.open(r, timeout=5) as f:
    assert json.loads(f.read().decode())["ok"]
print("  [ok] 密码修改后新密码可登录")

# 11. 删除单个设备（用新会话，旧会话已 logout）
def req2(path, data):
    r = urllib.request.Request(BASE + path, data=json.dumps(data).encode(),
                               headers={"Content-Type": "application/json", "X-Requested-With": "rootctl"})
    with opener2.open(r, timeout=5) as f:
        return json.loads(f.read().decode())
j = req2("/api/devices/remove", {"hash": dev_hash})
assert j["ok"], j
r2 = urllib.request.Request(BASE + "/api/devices")
with opener2.open(r2, timeout=5) as f:
    lst = json.loads(f.read().decode())
assert len(lst) == 0, lst
r3 = urllib.request.Request(BASE + "/api/status")
with opener2.open(r3, timeout=5) as f:
    j3 = json.loads(f.read().decode())
assert j3["key_count"] == 0, j3
print("  [ok] 删除设备后公钥同步移除")

# 12. 会话签名密钥不入库：保证重启后所有会话失效
conf = os.environ.get("ROOTCTL_CONF")
if conf:
    raw = open(conf).read()
    assert "session_secret" not in raw, "session_secret 不应写入配置文件，否则重启无法使会话失效"
    assert "session_timeout" in raw, "session_timeout 应持久化到配置"
    print("  [ok] 会话签名密钥不持久化（重启即失效）")
