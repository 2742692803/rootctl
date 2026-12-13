# rootctl

一个用于已 Root 安卓设备（Magisk / KernelSU）的轻量管理模块：

1. **局域网 WebUI 管理模块配置** —— 内置零依赖 HTTP 服务，浏览器访问 `http://手机IP:8080`。
2. **密码保护** —— PBKDF2-HMAC-SHA256 加盐存储口令，会话 Cookie 认证，CSRF 防护。
3. **导入 RSA 公钥实现 ADB 免弹窗授权** —— 把电脑的 `adbkey.pub` 写入 `/data/misc/adb/adb_keys`，之后该电脑 adb 连接不再弹出授权对话框。
4. **ADB 调试方式管理** —— **默认关闭 ADB（USB 调试关、TCP 端口 0）**，不自动开网络端口；用户可在 WebUI 开启 USB 调试、切换 TCP/IP（默认端口 5555）或 USB 模式，配置开机保持。

## 目录结构

```
rootctl/
├── src/                    # 原生 C 源码
│   ├── sha256.[ch]         # SHA-256 / HMAC / PBKDF2
│   ├── config.[ch]         # 配置读写 + adb_keys 管理 + 密钥格式校验
│   ├── server.c            # 嵌入式 HTTP 服务器 / WebUI / API
│   └── webroot/            # 前端页面（app.html 管理页、index.html KSU入口、login.html、style.css）
├── tools/gen_adb_pub.py    # (可选) 用已有 RSA 私钥生成 adbkey.pub
├── module/                 # Magisk/KernelSU 模块模板
│   ├── module.prop
│   ├── service.sh          # 开机自启脚本
│   ├── bin/rootctl         # 编译产物（arm64 静态）
│   ├── webroot/            # Web 文件（KSU WebUI 入口 index.html + 管理页 app.html）
│   └── data/rootctl/
├── tests/                  # 端到端测试
├── build.sh                # 一键编译+打包
├── Makefile
└── rootctl-v1.0.0.zip      # 可安装的模块包
```

## 编译

需要 `aarch64-linux-gnu-gcc`、`zip`、`python3`：

```bash
./build.sh
# 生成 rootctl-v1.0.0.zip
```

二进制是 **静态链接** 的 arm64 ELF，不依赖目标设备上的 libc / OpenSSL。

## 安装

**推荐从 GitHub Releases 下载模块包**：https://github.com/2742692803/rootctl/releases

1. 打开上述发布页面，下载最新版本的 `rootctl-v1.0.0.zip`（可同时核对页面上的 SHA-256 校验和）。
2. Magisk / KernelSU 管理器 → 模块 → 从本地安装 → 选择下载的 `rootctl-v1.0.0.zip`。
3. 重启设备。
4. 浏览器访问 `http://手机IP:8080`，默认密码 `rootctl`，**登录后立即修改**。

> 如果你是自行克隆源码构建，请执行 `./build.sh` 生成模块包；模块包属于构建产物，不在 git 仓库中跟踪。

模块把**配置文件**存放在 `/data/adb/rootctl/`（config.json / devices.json / adb_port 等），升级模块不会丢失；**Web 页面只存在于模块目录**的 `webroot/` 中。

### KernelSU WebUI 入口

在 KernelSU 管理器的「模块」页面，rootctl 卡片会显示 **WebUI** 按钮（由模块目录的 `webroot/index.html` 提供）。点击即可在 KernelSU 内置浏览器中打开管理界面（页面会加载 `http://127.0.0.1:8080`）。

> 如果 KernelSU 内嵌浏览器无法加载本地服务，请使用浏览器访问 `http://手机IP:8080`。

### ADB 调试配置

**默认关闭 ADB**：模块安装后开机不会自动开启 USB 调试，TCP 端口为 0（不监听）。
需要 adb 时，在系统「开发者选项」里开启 USB 调试（插 USB 线用 `adb usb`），
或登录 WebUI 在「运行状态」卡片里打开 USB 调试并切换 TCP/IP 模式。

配置均保存在 `/data/adb/rootctl/`，开机自动恢复上次选择：
- `adb_enabled`：`1`=开、`0`=关（默认 `0`）
- `adb_mode`：`tcp` 或 `usb`（默认 `usb`）
- `adb_port`：TCP 端口（默认 `5555`）

如需改 TCP 端口，写入文件后重启即可：

```bash
su -c 'echo 5556 > /data/adb/rootctl/adb_port'
reboot
```

## ADB 免弹窗授权原理

ADB 授权采用 RSA 公钥：设备端把受信任的公钥存放在 `/data/misc/adb/adb_keys`，每行一条。
电脑连接时，adbd 用其中的公钥验证签名，匹配则直接授权，不再弹窗。

WebUI 的「导入密钥」接受电脑 `~/.android/adbkey.pub` 的完整一行内容
（格式：`base64(mincrypt struct) [user@host]`）。服务端会：

- 校验 base64 解码后为 524 字节、words==64、指数为合法奇数；
- 追加写入 `/data/misc/adb/adb_keys`，保持权限 `0640 system:shell` 与 SELinux
  context `u:object_r:adb_keys_file:s0`。

生成电脑端密钥（如果还没有）：

```bash
adb keygen ~/.android/adbkey     # 已存在则不要重复执行，会改变密钥
cat ~/.android/adbkey.pub        # 复制这一行到 WebUI
```

## WebUI 功能

| 页面/接口 | 说明 |
|---|---|
| 登录页 | 密码认证，错误密码有延时防爆破 |
| 运行状态 | WebUI 端口、ADB 端口、USB 调试开关、TCP/USB 模式切换 |
| ADB 密钥管理 | 导入、查看、清空已授权公钥 |
| 配置 | 监听端口、监听地址、Web 根目录（保存后重启生效） |
| 安全 | 修改管理密码 |

## 安全说明

- 配置目录 `/data/adb/rootctl` 权限 `0700`，`config.json` 权限 `0600`。
- 密码用 PBKDF2-HMAC-SHA256（10000 次迭代）+ 随机盐存储，不以明文保存。
- 会话 token 带 HMAC 签名和 24 小时有效期，Cookie 为 `HttpOnly; SameSite=Lax`。
- 所有 POST API 要求 `X-Requested-With: rootctl` 头，防止跨站请求伪造。
- **注意**：WebUI 绑定 `0.0.0.0`，同一局域网内任何人都能访问登录页。请务必修改默认密码，
  并仅在可信网络使用；如需更严格隔离，可把监听地址改为 `127.0.0.1` 再配合其他隧道工具。

## 测试

```bash
./tests/e2e.sh          # 本机端到端测试（编译 host 版 + 模拟 API 调用）
```

E2E 覆盖：未登录跳转、错误密码、登录、会话、CSRF、密钥校验/导入/列表/清空、
配置读写、密码修改。

## License

MIT
