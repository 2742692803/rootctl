#include "config.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdarg.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#define PID_PATH_DEFAULT "/data/adb/rootctl/rootctl.pid"
#define LOG_PATH_DEFAULT "/data/adb/rootctl/rootctl.log"

static volatile int g_stop = 0;
static Config g_conf;
static const char *g_conf_path = CONF_PATH_DEFAULT;
static char g_cors[1024] = "";  /* 当前请求的 CORS 响应头（回显 Origin，支持 KSU WebUI 跨域） */
static char g_adb_port_file[256] = "/data/adb/rootctl/adb_port";
static char g_adb_mode_file[256] = "/data/adb/rootctl/adb_mode";
static char g_adb_enabled_file[256] = "/data/adb/rootctl/adb_enabled";

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void logmsg(const char *fmt, ...) {
    const char *lp = getenv("ROOTCTL_LOG");
    FILE *f = lp ? fopen(lp, "a") : stderr;
    if (!f) return;
    time_t t = time(NULL);
    struct tm tm; localtime_r(&t, &tm);
    char ts[32]; strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    va_list ap; va_start(ap, fmt);
    fprintf(f, "[%s] ", ts); vfprintf(f, fmt, ap); fputc('\n', f);
    va_end(ap);
    fclose(f);
}

/* ---------------- base64 ---------------- */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64_encode(const uint8_t *in, size_t len, char *out) {
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        out[o++] = B64[in[i]>>2];
        out[o++] = B64[((in[i]&3)<<4)|(in[i+1]>>4)];
        out[o++] = B64[((in[i+1]&15)<<2)|(in[i+2]>>6)];
        out[o++] = B64[in[i+2]&63];
        i += 3;
    }
    if (i < len) {
        out[o++] = B64[in[i]>>2];
        if (i + 1 < len) {
            out[o++] = B64[((in[i]&3)<<4)|(in[i+1]>>4)];
            out[o++] = B64[(in[i+1]&15)<<2];
        } else { out[o++] = B64[(in[i]&3)<<4]; out[o++] = '='; }
        out[o++] = '=';
    }
    out[o] = 0;
}
static size_t b64_decode(const char *in, uint8_t *out, size_t cap) {
    size_t o = 0; int vals[4], vi = 0;
    while (*in) {
        if (*in == '=') break;
        const char *p = strchr(B64, *in);
        if (!p) { in++; continue; }
        vals[vi++] = (int)(p-B64);
        if (vi == 4) {
            if (o+3 > cap) break;
            out[o++] = (vals[0]<<2)|(vals[1]>>4);
            out[o++] = (vals[1]<<4)|(vals[2]>>2);
            out[o++] = (vals[2]<<6)|vals[3];
            vi=0;
        }
        in++;
    }
    if (vi == 2) out[o++] = (vals[0]<<2)|(vals[1]>>4);
    else if (vi == 3) { out[o++]=(vals[0]<<2)|(vals[1]>>4); out[o++]=(vals[1]<<4)|(vals[2]>>2); }
    return o;
}

/* HMAC 用 sha256.c 中的 pbkdf2 内部不可直接调用，这里用简化签名：
   sig = SHA256(secret + payload)，LAN 管理工具足够，且 secret 为 256bit 随机 */
static void sign_payload(const char *payload, char sig[65]) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%s%s", g_conf.session_secret, payload);
    sha256_hex(buf, strlen(buf), sig);
}

/* token = base64(payload).sig，payload = "exp:nonce" */
static char *make_token(void) {
    char payload[128];
    uint8_t rnd[8];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) { read(fd, rnd, 8); close(fd); } else memset(rnd, 0, 8);
    char rhex[17]; static const char hx[]="0123456789abcdef";
    for (int i=0;i<8;i++){ rhex[i*2]=hx[rnd[i]>>4]; rhex[i*2+1]=hx[rnd[i]&15]; }
    rhex[16]=0;
    /* session_timeout=0 表示长期有效（直至重启或手动退出） */
    long ttl = g_conf.session_timeout > 0 ? g_conf.session_timeout : 0;
    long exp = ttl > 0 ? (long)time(NULL) + ttl : 0;   /* exp=0 表示不过期 */
    snprintf(payload, sizeof(payload), "%ld:%s", exp, rhex);
    char b64[256]; b64_encode((const uint8_t*)payload, strlen(payload), b64);
    char sig[65]; sign_payload(payload, sig);
    char *tok = malloc(strlen(b64)+strlen(sig)+2);
    sprintf(tok, "%s.%s", b64, sig);
    return tok;
}

static int verify_token(const char *tok) {
    if (!tok || !*tok) return 0;
    const char *dot = strrchr(tok, '.');
    if (!dot) return 0;
    char payload[256];
    size_t n;
    size_t b64len = (size_t)(dot - tok);
    char *b64 = malloc(b64len+1);
    memcpy(b64, tok, b64len); b64[b64len]=0;
    n = b64_decode(b64, (uint8_t*)payload, sizeof(payload)-1);
    free(b64);
    payload[n] = 0;
    char expected[65]; sign_payload(payload, expected);
    if (!constant_time_eq(expected, dot+1)) return 0;
    long exp = atol(payload);
    if (exp > 0 && exp < (long)time(NULL)) return 0;
    return 1;
}

static const char *get_cookie(const char *headers, const char *name) {
    static char val[512];
    const char *p = headers;
    char pat[64]; snprintf(pat, sizeof(pat), "%s=", name);
    while ((p = strcasestr(p, pat))) {
        p += strlen(pat);
        size_t i=0;
        while (*p && *p != ';' && *p != '\r' && *p != '\n' && i+1<sizeof(val)) val[i++]=*p++;
        val[i]=0;
        return val;
    }
    return NULL;
}

/* 提取请求头（格式 "Name: value"） */
static const char *get_header(const char *headers, const char *name) {
    static char val[512];
    char pat[128]; snprintf(pat, sizeof(pat), "%s:", name);
    const char *p = strcasestr(headers, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p==' ' || *p=='\t') p++;
    size_t i=0;
    while (*p && *p!='\r' && *p!='\n' && i+1<sizeof(val)) val[i++]=*p++;
    val[i]=0; return val;
}

/* ---------------- HTTP 响应 ---------------- */
static void send_resp(int fd, int code, const char *reason, const char *ctype,
                      const char *body, size_t len, const char *extra_headers) {
    char hdr[2048];
    int n = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "%s%s"
        "Connection: close\r\n\r\n",
        code, reason, ctype, len, g_cors, extra_headers ? extra_headers : "");
    if (n > 0) write(fd, hdr, (size_t)n);
    if (body && len) write(fd, body, len);
}

static void send_json(int fd, int code, const char *json, const char *cookie) {
    char extra[512] = "";
    if (cookie) snprintf(extra, sizeof(extra), "Set-Cookie: %s\r\n", cookie);
    send_resp(fd, code, code==200?"OK":(code==401?"Unauthorized":"Bad Request"),
              "application/json; charset=utf-8", json, strlen(json), extra);
}

static void send_file(int fd, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { send_resp(fd,404,"Not Found","text/plain; charset=utf-8","404 Not Found",13,NULL); return; }
    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
    if (sz < 0 || sz > 4*1024*1024) { fclose(f); send_resp(fd,413,"Payload Too Large","text/plain","too large",9,NULL); return; }
    char *buf = malloc((size_t)sz+1);
    size_t r = fread(buf,1,(size_t)sz,f); fclose(f);
    const char *ct = "application/octet-stream";
    if (strstr(path,".html")) ct="text/html; charset=utf-8";
    else if (strstr(path,".css")) ct="text/css; charset=utf-8";
    else if (strstr(path,".js")) ct="application/javascript; charset=utf-8";
    else if (strstr(path,".svg")) ct="image/svg+xml";
    else if (strstr(path,".ico")) ct="image/x-icon";
    send_resp(fd,200,"OK",ct,buf,r,NULL);
    free(buf);
}

/* 从 JSON 中提取整数值 */
static int json_int(const char *json, const char *key, int *out) {
    char pat[128]; snprintf(pat,sizeof(pat),"\"%s\"",key);
    const char *p = strstr(json,pat); if (!p) return 0;
    p = strchr(p,':'); if (!p) return 0;
    p++; while (*p && isspace((unsigned char)*p)) p++;
    if (!isdigit((unsigned char)*p) && *p!='-') return 0;
    *out = atoi(p); return 1;
}

/* 从 JSON 中提取字符串值（简单解析，支持转义） */
static int json_str(const char *json, const char *key, char *out, size_t outsz) {
    char pat[128]; snprintf(pat,sizeof(pat),"\"%s\"",key);
    const char *p = strstr(json,pat); if (!p) return 0;
    p = strchr(p,':'); if (!p) return 0;
    p++; while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '"') return 0;
    p++; size_t i=0;
    while (*p && *p!='"' && i+1<outsz) {
        if (*p=='\\' && p[1]) {
            p++;
            char c = *p;
            if (c=='n') out[i++]='\n';
            else if (c=='r') out[i++]='\r';
            else if (c=='t') out[i++]='\t';
            else if (c=='u' && strlen(p)>=5) {
                /* 解码 \uXXXX 为 UTF-8（含代理对） */
                unsigned int cp = 0;
                for (int k=1;k<=4;k++){ char h=p[k]; cp <<= 4; cp |= (h>='0'&&h<='9')?(h-'0'):((h|32)-'a'+10); }
                p += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && p[1]=='\\' && p[2]=='u') {
                    unsigned int lo = 0;
                    for (int k=3;k<=6;k++){ char h=p[k]; lo <<= 4; lo |= (h>='0'&&h<='9')?(h-'0'):((h|32)-'a'+10); }
                    if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp-0xD800)<<10) + (lo-0xDC00); p += 6; }
                }
                if (cp < 0x80) out[i++] = (char)cp;
                else if (cp < 0x800) { out[i++]=(char)(0xC0|(cp>>6)); out[i++]=(char)(0x80|(cp&0x3F)); }
                else if (cp < 0x10000) { out[i++]=(char)(0xE0|(cp>>12)); out[i++]=(char)(0x80|((cp>>6)&0x3F)); out[i++]=(char)(0x80|(cp&0x3F)); }
                else { out[i++]=(char)(0xF0|(cp>>18)); out[i++]=(char)(0x80|((cp>>12)&0x3F)); out[i++]=(char)(0x80|((cp>>6)&0x3F)); out[i++]=(char)(0x80|(cp&0x3F)); }
            }
            else out[i++]=c;
            p++;
        } else out[i++]=*p++;
    }
    out[i]=0; return 1;
}

/* 读取 adb 调试开关状态：1=开启 0=关闭 */
static int adb_enabled_get(void) {
    FILE *f = popen("settings get global adb_enabled 2>/dev/null", "r");
    if (!f) return -1;
    char buf[32] = {0};
    if (!fgets(buf, sizeof(buf), f)) { pclose(f); return -1; }
    pclose(f);
    int v = atoi(buf);
    return (v == 1) ? 1 : 0;
}

/* 从系统属性读取 adbd 当前 TCP 端口（0/空=USB 模式，未监听 TCP） */
static int adb_prop_port_get(void) {
    FILE *f = popen("getprop service.adb.tcp.port 2>/dev/null", "r");
    if (!f) return 0;
    char buf[32] = {0};
    if (!fgets(buf, sizeof(buf), f)) { pclose(f); return 0; }
    pclose(f);
    int v = atoi(buf);
    return (v > 0 && v < 65536) ? v : 0;
}

/* 调试方式根据设备实际属性判断：端口>0=TCP，否则=USB */
static const char *adb_mode_get(void) {
    return adb_prop_port_get() > 0 ? "tcp" : "usb";
}

/* adbd 是否在运行（读取 init.svc.adbd 实际状态） */
static int adbd_running_get(void) {
    FILE *f = popen("getprop init.svc.adbd 2>/dev/null", "r");
    if (!f) return 0;
    char buf[32] = {0};
    if (!fgets(buf, sizeof(buf), f)) { pclose(f); return 0; }
    pclose(f);
    return strncmp(buf, "running", 7) == 0 ? 1 : 0;
}

/* 处理已认证的 API */
static void handle_api(int fd, const char *method, const char *path, const char *body) {
    if (!strcmp(path, "/api/status")) {
        char js[512];
        snprintf(js, sizeof(js),
            "{\"ok\":true,\"version\":\"1.0.0\",\"port\":%d,\"key_count\":%d,"
            "\"adb_port\":%d,\"adbd_running\":%d}",
            g_conf.port, adb_keys_count(), adb_prop_port_get(), adbd_running_get());
        send_json(fd,200,js,NULL);
    } else if (!strcmp(method,"GET") && !strcmp(path, "/api/adb")) {
        char js[256];
        snprintf(js, sizeof(js),
            "{\"ok\":true,\"adb_enabled\":%d,\"adb_port\":%d,\"mode\":\"%s\",\"adbd_running\":%d}",
            adb_enabled_get(), adb_prop_port_get(), adb_mode_get(), adbd_running_get());
        send_json(fd,200,js,NULL);
    } else if (!strcmp(method,"POST") && !strcmp(path, "/api/adb")) {
        /* 支持分别或同时设置：{"adb_enabled":1}、{"adb_port":5555}、{"mode":"tcp|usb"} */
        int has_en = 0, en = 0, has_port = 0, port = 0;
        char val[64] = {0}, mode[32] = {0};
        int has_mode = 0;
        if (json_int(body, "adb_enabled", &en)) { has_en = 1; }
        else if (json_str(body, "adb_enabled", val, sizeof(val))) {
            has_en = 1; en = (!strcmp(val,"true") || !strcmp(val,"1") || !strcmp(val,"on")) ? 1 : 0;
        }
        if (json_int(body, "adb_port", &port)) { has_port = 1; }
        if (json_str(body, "mode", mode, sizeof(mode))) { has_mode = 1; }
        if (has_port && (port <= 0 || port >= 65536)) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"端口须在 1-65535 之间\"}",NULL);
            return;
        }
        if (has_mode && strcmp(mode,"tcp") && strcmp(mode,"usb")) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"调试方式只能是 tcp 或 usb\"}",NULL);
            return;
        }
        char cmd[512];
        if (has_mode) {
            FILE *mf = fopen(g_adb_mode_file, "w");
            if (mf) { fprintf(mf, "%s\n", mode); fclose(mf); chmod(g_adb_mode_file, 0644); }
            if (!strcmp(mode, "usb")) {
                /* USB 模式：把 TCP 端口属性设为 0（Android 标准：0=仅 USB） */
                system("setprop service.adb.tcp.port 0 2>/dev/null; "
                       "setprop persist.adb.tcp.port 0 2>/dev/null");
                logmsg("ADB 调试方式切换为 USB");
            } else {
                /* TCP 模式：从配置文件读取用户期望的端口（实际属性此时可能是 0） */
                int p = 0;
                FILE *pf = fopen(g_adb_port_file, "r");
                if (pf) { if (fscanf(pf, "%d", &p) != 1) p = 0; fclose(pf); }
                if (p <= 0) p = 5555;
                snprintf(cmd, sizeof(cmd), "setprop service.adb.tcp.port %d 2>/dev/null; "
                         "setprop persist.adb.tcp.port %d 2>/dev/null", p, p);
                system(cmd);
                logmsg("ADB 调试方式切换为 TCP(%d)", p);
            }
            system("stop adbd 2>/dev/null"); system("start adbd 2>/dev/null");
        }
        if (has_en) {
            /* 记录到文件，供开机恢复 */
            FILE *ef = fopen(g_adb_enabled_file, "w");
            if (ef) { fprintf(ef, "%d\n", en?1:0); fclose(ef); chmod(g_adb_enabled_file, 0644); }
            /* 通过 su 以 root 执行（守护进程运行在 root 环境） */
            snprintf(cmd, sizeof(cmd), "settings put global adb_enabled %d 2>/dev/null", en?1:0);
            system(cmd);
            if (en) system("start adbd 2>/dev/null"); else system("stop adbd 2>/dev/null");
            logmsg("USB 调试已%s", en?"开启":"关闭");
        }
        if (has_port) {
            FILE *pf = fopen(g_adb_port_file, "w");
            if (pf) { fprintf(pf, "%d\n", port); fclose(pf); chmod(g_adb_port_file, 0644); }
            snprintf(cmd, sizeof(cmd), "setprop service.adb.tcp.port %d 2>/dev/null; "
                     "setprop persist.adb.tcp.port %d 2>/dev/null", port, port);
            system(cmd);
            system("stop adbd 2>/dev/null"); system("start adbd 2>/dev/null");
            logmsg("ADB TCP 端口已设为 %d", port);
        }
        send_json(fd,200,"{\"ok\":true,\"msg\":\"已应用\"}",NULL);
    } else if (!strcmp(method,"GET") && !strcmp(path, "/api/config")) {
        char js[512];
        snprintf(js, sizeof(js),
            "{\"ok\":true,\"port\":%d,\"bind\":\"%s\",\"max_sessions\":%d,"
            "\"webroot\":\"%s\",\"session_timeout\":%d}",
            g_conf.port, g_conf.bind, g_conf.max_sessions, g_conf.webroot, g_conf.session_timeout);
        send_json(fd,200,js,NULL);
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/config")) {
        int port, to; char bind[64]={0}, webroot[256]={0};
        if (json_int(body,"port",&port) && port>0 && port<65536) g_conf.port = port;
        if (json_int(body,"session_timeout",&to) && to>=0 && to<=30*24*3600) g_conf.session_timeout = to;
        json_str(body,"bind",bind,sizeof(bind));
        json_str(body,"webroot",webroot,sizeof(webroot));
        if (bind[0]) { size_t n=strlen(bind); if(n>=sizeof(g_conf.bind))n=sizeof(g_conf.bind)-1; memcpy(g_conf.bind,bind,n); g_conf.bind[n]=0; }
        if (webroot[0]) { size_t n=strlen(webroot); if(n>=sizeof(g_conf.webroot))n=sizeof(g_conf.webroot)-1; memcpy(g_conf.webroot,webroot,n); g_conf.webroot[n]=0; }
        config_save(&g_conf,g_conf_path);
        send_json(fd,200,"{\"ok\":true,\"msg\":\"配置已保存，重启后生效\"}",NULL);
        logmsg("配置已更新: port=%d bind=%s", g_conf.port, g_conf.bind);
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/password")) {
        char np[256]={0};
        if (!json_str(body,"new_password",np,sizeof(np)) || strlen(np)<6) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"密码至少6位\"}",NULL);
        } else {
            config_set_password(&g_conf,g_conf_path,np);
            send_json(fd,200,"{\"ok\":true,\"msg\":\"密码已修改\"}",NULL);
            logmsg("密码已修改");
        }
    } else if (!strcmp(method,"GET") && !strcmp(path,"/api/devices")) {
        char buf[32768];
        devices_list(buf, sizeof(buf));
        send_json(fd,200,buf,NULL);
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/devices/add")) {
        char key[8192]={0}, name[128]={0};
        if (!json_str(body,"key",key,sizeof(key)) || !json_str(body,"name",name,sizeof(name)) || !name[0]) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"缺少 name 或 key 参数\"}",NULL);
        } else if (!adb_key_line_valid(key)) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"无效的 adbkey.pub 格式（需 mincrypt base64，524字节）\"}",NULL);
        } else {
            int r = devices_add(name, key);
            if (r == -2) send_json(fd,400,"{\"ok\":false,\"msg\":\"该公钥已存在\"}",NULL);
            else if (r == -3) send_json(fd,400,"{\"ok\":false,\"msg\":\"设备数量已达上限\"}",NULL);
            else if (r != 0) send_json(fd,500,"{\"ok\":false,\"msg\":\"写入设备失败\"}",NULL);
            else {
                send_json(fd,200,"{\"ok\":true,\"msg\":\"设备已添加，公钥不回显\"}",NULL);
                logmsg("添加授权设备: %s", name);
            }
        }
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/devices/rename")) {
        char hash[32]={0}, name[128]={0};
        if (!json_str(body,"hash",hash,sizeof(hash)) || !json_str(body,"name",name,sizeof(name)) || !hash[0] || !name[0]) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"缺少 hash 或 name 参数\"}",NULL);
        } else if (devices_rename(hash, name) != 0) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"命名失败\"}",NULL);
        } else {
            send_json(fd,200,"{\"ok\":true,\"msg\":\"设备已命名\"}",NULL);
        }
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/devices/remove")) {
        char hash[32]={0};
        if (!json_str(body,"hash",hash,sizeof(hash)) || !hash[0]) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"缺少 hash 参数\"}",NULL);
        } else if (devices_remove(hash) != 0) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"未找到该设备\"}",NULL);
        } else {
            send_json(fd,200,"{\"ok\":true,\"msg\":\"设备已移除\"}",NULL);
            logmsg("移除授权设备: %s", hash);
        }
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/devices/clear")) {
        if (devices_clear()!=0) send_json(fd,500,"{\"ok\":false,\"msg\":\"清空失败\"}",NULL);
        else { send_json(fd,200,"{\"ok\":true,\"msg\":\"已清空全部授权设备\"}",NULL); logmsg("清空授权设备"); }
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/keys/add")) {
        /* 兼容旧接口：无名称时自动生成 */
        char key[8192]={0};
        if (!json_str(body,"key",key,sizeof(key))) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"缺少 key 参数\"}",NULL);
        } else if (!adb_key_line_valid(key)) {
            send_json(fd,400,"{\"ok\":false,\"msg\":\"无效的 adbkey.pub 格式\"}",NULL);
        } else if (adb_keys_append(key) != 0) {
            send_json(fd,500,"{\"ok\":false,\"msg\":\"写入 adb_keys 失败\"}",NULL);
        } else {
            send_json(fd,200,"{\"ok\":true,\"msg\":\"密钥已导入\"}",NULL);
        }
    } else if (!strcmp(method,"POST") && !strcmp(path,"/api/keys/clear")) {
        if (adb_keys_clear()!=0) send_json(fd,500,"{\"ok\":false,\"msg\":\"清空失败\"}",NULL);
        else send_json(fd,200,"{\"ok\":true,\"msg\":\"已清空全部授权密钥\"}",NULL);
    } else {
        send_json(fd,404,"{\"ok\":false,\"msg\":\"未知接口\"}",NULL);
    }
}

/* 处理一个连接 */
static void handle_conn(int fd) {
    char buf[65536];
    size_t used = 0;
    while (used < sizeof(buf)-1) {
        ssize_t n = recv(fd, buf+used, sizeof(buf)-1-used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        buf[used]=0;
        if (strstr(buf,"\r\n\r\n")) {
            char *hlen = strstr(buf,"Content-Length:");
            if (hlen) {
                long cl = strtol(hlen+15,NULL,10);
                size_t hdrlen = (size_t)(strstr(buf,"\r\n\r\n")-buf)+4;
                if (cl>0 && used < hdrlen+(size_t)cl) continue;
            }
            break;
        }
    }
    if (!used) { close(fd); return; }
    buf[used]=0;
    char *lineend = strstr(buf,"\r\n");
    if (!lineend) { close(fd); return; }
    char request[8192];
    size_t ll = (size_t)(lineend-buf);
    if (ll >= sizeof(request)) ll = sizeof(request)-1;
    memcpy(request,buf,ll); request[ll]=0;
    char method[16]={0}, path[2048]={0};
    sscanf(request,"%15s %2047s",method,path);
    /* 去掉 query */
    char *q = strchr(path,'?'); if (q) *q=0;
    char *headers = lineend+2;
    char *body = strstr(buf,"\r\n\r\n");
    body = body ? body+4 : "";

    /* CORS：回显 Origin（KSU WebUI 的 file:// 页面 Origin 通常为 null），支持凭据 */
    g_cors[0] = 0;
    {
        const char *og = get_header(headers, "Origin");
        if (og && *og) {
            snprintf(g_cors, sizeof(g_cors),
                     "Access-Control-Allow-Origin: %s\r\n"
                     "Access-Control-Allow-Credentials: true\r\n"
                     "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                     "Access-Control-Allow-Headers: Content-Type, X-Requested-With\r\n", og);
        }
    }
    if (!strcmp(method,"OPTIONS")) {
        send_resp(fd,200,"OK","text/plain","",0,NULL);
        close(fd); return;
    }

    int authed = verify_token(get_cookie(headers,"rootctl_sid"));
    char ck[1024]="";

    /* 登录接口 */
    if (!strcmp(method,"POST") && !strcmp(path,"/api/login")) {
        char pass[256]={0};
        if (json_str(body,"password",pass,sizeof(pass)) && config_check_password(&g_conf,pass)) {
            char *tok = make_token();
            /* Cookie Max-Age 与服务端超时一致；0 表示会话 Cookie（浏览器关闭即失效） */
            snprintf(ck,sizeof(ck),"rootctl_sid=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d",
                     tok, g_conf.session_timeout > 0 ? g_conf.session_timeout : 0);
            free(tok);
            send_json(fd,200,"{\"ok\":true}",ck);
        } else {
            usleep(200000); /* 简单爆破延时 */
            send_json(fd,401,"{\"ok\":false,\"msg\":\"密码错误\"}",NULL);
        }
        close(fd); return;
    }
    if (!strcmp(method,"POST") && !strcmp(path,"/api/logout")) {
        snprintf(ck,sizeof(ck),"rootctl_sid=; Path=/; HttpOnly; Max-Age=0");
        send_json(fd,200,"{\"ok\":true}",ck);
        close(fd); return;
    }

    /* 未登录的 API 请求必须返回 JSON 401（不能返回 HTML，否则前端 JSON 解析失败） */
    if (!authed && !strncmp(path,"/api/",5)) {
        send_json(fd,401,"{\"ok\":false,\"msg\":\"未授权\"}",NULL); close(fd); return;
    }
    /* 静态页面：未登录时也返回登录页，已登录返回管理页 */
    if (!authed && !strcmp(method,"GET")) {
        if (!strcmp(path,"/style.css") || !strcmp(path,"/favicon.ico")) {
            const char *leaf = !strcmp(path,"/favicon.ico") ? "favicon.ico" : "style.css";
            char fp[600]; snprintf(fp,sizeof(fp),"%s/%s",g_conf.webroot,leaf);
            send_file(fd,fp);
        } else {
            char fp[512]; snprintf(fp,sizeof(fp),"%s/login.html",g_conf.webroot);
            send_file(fd,fp);
        }
        close(fd); return;
    }
    if (!authed) { send_json(fd,401,"{\"ok\":false,\"msg\":\"未授权\"}",NULL); close(fd); return; }

    /* API 需要简单 CSRF 防护 */
    if (!strcmp(method,"POST") && strstr(path,"/api/") &&
        !strcasestr(headers,"X-Requested-With: rootctl")) {
        send_json(fd,403,"{\"ok\":false,\"msg\":\"CSRF 检查失败\"}",NULL);
        close(fd); return;
    }

    if (!strncmp(path,"/api/",5)) { handle_api(fd,method,path,body); close(fd); return; }

    if (!strcmp(method,"GET")) {
        if (!strcmp(path,"/")||!strcmp(path,"/index.html")) {
            char fp[512]; snprintf(fp,sizeof(fp),"%s/index.html",g_conf.webroot); send_file(fd,fp);
        } else if (!strcmp(path,"/logout")) {
            snprintf(ck,sizeof(ck),"rootctl_sid=; Path=/; HttpOnly; Max-Age=0");
            send_resp(fd,302,"Found","text/plain","",0,ck);
        } else {
            /* 安全静态文件：禁止路径穿越 */
            if (strstr(path,"..") || path[0] != '/') {
                send_resp(fd,403,"Forbidden","text/plain","forbidden",9,NULL);
            } else {
                char fp[512]; snprintf(fp,sizeof(fp),"%s%s",g_conf.webroot,path);
                send_file(fd,fp);
            }
        }
        close(fd); return;
    }
    send_resp(fd,405,"Method Not Allowed","text/plain","method not allowed",18,NULL);
}

int main(int argc, char **argv) {
    const char *dp = getenv("ROOTCTL_DEVICES_PATH");
    if (dp && *dp) setenv("ROOTCTL_DEVICES_PATH", dp, 1);  /* 透传给 config.c（同进程已可见，显式设置便于子进程） */
    const char *conf_path = getenv("ROOTCTL_CONF");
    g_conf_path = conf_path && *conf_path ? conf_path : CONF_PATH_DEFAULT;
    if (argc > 1 && argv[1][0] != '-') g_conf_path = argv[1];
    {
        const char *ap = getenv("ROOTCTL_ADB_PORT_FILE");
        if (ap && *ap) { strncpy(g_adb_port_file, ap, sizeof(g_adb_port_file)-1); g_adb_port_file[sizeof(g_adb_port_file)-1]=0; }
        const char *am = getenv("ROOTCTL_ADB_MODE_FILE");
        if (am && *am) { strncpy(g_adb_mode_file, am, sizeof(g_adb_mode_file)-1); g_adb_mode_file[sizeof(g_adb_mode_file)-1]=0; }
        const char *ae = getenv("ROOTCTL_ADB_ENABLED_FILE");
        if (ae && *ae) { strncpy(g_adb_enabled_file, ae, sizeof(g_adb_enabled_file)-1); g_adb_enabled_file[sizeof(g_adb_enabled_file)-1]=0; }
    }
    if (config_load(&g_conf, g_conf_path) != 0) {
        fprintf(stderr,"无法加载配置: %s\n", g_conf_path); return 1;
    }
    signal(SIGTERM,on_signal); signal(SIGINT,on_signal); signal(SIGPIPE,SIG_IGN);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    int one = 1; setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in addr; memset(&addr,0,sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)g_conf.port);
    addr.sin_addr.s_addr = inet_addr(g_conf.bind);
    if (bind(fd,(struct sockaddr*)&addr,sizeof(addr))<0) { perror("bind"); close(fd); return 1; }
    listen(fd,32);

    const char *pp = getenv("ROOTCTL_PID");
    FILE *pf = fopen(pp&&*pp?pp:PID_PATH_DEFAULT,"w");
    if (pf) { fprintf(pf,"%d\n",getpid()); fclose(pf); }

    logmsg("rootctl 已启动 port=%d bind=%s conf=%s", g_conf.port, g_conf.bind, g_conf_path);
    while (!g_stop) {
        struct sockaddr_in ca; socklen_t cl = sizeof(ca);
        int c = accept(fd,(struct sockaddr*)&ca,&cl);
        if (c < 0) { if (errno==EINTR) continue; break; }
        handle_conn(c);
    }
    close(fd);
    logmsg("rootctl 已停止");
    return 0;
}
