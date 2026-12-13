#include "config.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>

/* 前向声明：同步 Framework keystore（定义在文件末尾） */
int adb_temp_keys_sync(const char *line, int add);
static const char *temp_keys_path(void);

static void random_hex(char out[65]) {
    uint8_t b[32];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, b, 32);
        if (n != 32) memset(b, 0, 32); /* fallback below */
        close(fd);
        if (n == 32) {
            static const char hx[]="0123456789abcdef";
            for (int i=0;i<32;i++){ out[i*2]=hx[b[i]>>4]; out[i*2+1]=hx[b[i]&15]; }
            out[64]=0; return;
        }
    }
    /* 弱回退：时间+pid */
    unsigned int x = (unsigned int)time(NULL) ^ (unsigned int)getpid();
    snprintf(out, 65, "%08x%08x%08x%08x%08x%08x%08x%08x",
             x, x*2654435761u, x*2246822519u, x*3266489917u,
             x*668265263u, x*374761393u, x*1274126177u, x*1103515245u);
    out[64]=0;
}

static void json_get_str(const char *json, const char *key, char *out, size_t outsz) {
    char pat[128]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    out[0] = 0;
    if (!p) return;
    p = strchr(p, ':'); if (!p) return;
    p++; while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '"') return;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < outsz) {
        if (*p == '\\' && p[1]) { p++; }
        out[i++] = *p++;
    }
    out[i] = 0;
}

static int json_get_int(const char *json, const char *key, int def) {
    char pat[128]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return def;
    p = strchr(p, ':'); if (!p) return def;
    p++; while (*p && isspace((unsigned char)*p)) p++;
    return atoi(p);
}

static char *read_file(const char *path, size_t *sz) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n < 0 || n > 1024*1024) { fclose(f); return NULL; }
    char *buf = malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t r = fread(buf, 1, (size_t)n, f); fclose(f);
    buf[r] = 0; if (sz) *sz = r;
    return buf;
}

int config_load(Config *c, const char *path) {
    memset(c, 0, sizeof(*c));
    c->port = 8080; c->pbkdf2_iter = 10000; c->max_sessions = 16;
    c->session_timeout = 3600;
    strncpy(c->bind, "0.0.0.0", sizeof(c->bind)-1);
    {
        const char *wr = getenv("ROOTCTL_WEBROOT");
        strncpy(c->webroot, (wr && *wr) ? wr : WEBROOT_DEFAULT, sizeof(c->webroot)-1);
    }
    {
        const char *rp = getenv("ROOTCTL_PORT");
        if (rp && *rp) { int p = atoi(rp); if (p > 0 && p < 65536) c->port = p; }
    }

    char *json = read_file(path, NULL);
    if (json) {
        char tmp[512];
        json_get_str(json, "bind", c->bind, sizeof(c->bind));
        json_get_str(json, "salt", c->salt_hex, sizeof(c->salt_hex));
        json_get_str(json, "pass_hash", c->pass_hash, sizeof(c->pass_hash));
        /* session_secret 故意不从文件读取：每次启动重新随机生成，重启后旧会话失效 */
        /* Web 文件只在模块目录，webroot 由 service.sh 的环境变量指定；忽略 JSON 中残留的旧路径 */
        (void)tmp;
        int p = json_get_int(json, "port", 8080);
        if (p > 0 && p < 65536) c->port = p;
        int it = json_get_int(json, "pbkdf2_iter", 10000);
        if (it > 0) c->pbkdf2_iter = it;
        int ms = json_get_int(json, "max_sessions", 16);
        if (ms > 0) c->max_sessions = ms;
        int to = json_get_int(json, "session_timeout", 3600);
        if (to >= 0) c->session_timeout = to;
        free(json);
    }
    if (!c->salt_hex[0]) random_hex(c->salt_hex);
    /* 每次启动生成新的会话签名密钥：重启后所有旧 Cookie 自动失效 */
    random_hex(c->session_secret);
    if (!c->pass_hash[0]) {
        uint8_t d[32];
        pbkdf2_sha256("rootctl", c->salt_hex, c->pbkdf2_iter, d);
        static const char hx[]="0123456789abcdef";
        for (int i=0;i<32;i++){ c->pass_hash[i*2]=hx[d[i]>>4]; c->pass_hash[i*2+1]=hx[d[i]&15]; }
        c->pass_hash[64]=0;
    }
    /* 确保目录存在 */
    char dir[512]; strncpy(dir, path, sizeof(dir)-1); dir[sizeof(dir)-1]=0;
    char *slash = strrchr(dir, '/'); if (slash) *slash = 0;
    if (dir[0]) mkdir(dir, 0700);
    return config_save(c, path);
}

int config_save(const Config *c, const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "{\n"
               "  \"port\": %d,\n"
               "  \"bind\": \"%s\",\n"
               "  \"webroot\": \"%s\",\n"
               "  \"salt\": \"%s\",\n"
               "  \"pass_hash\": \"%s\",\n"
               "  \"session_timeout\": %d,\n"
               "  \"pbkdf2_iter\": %d,\n"
               "  \"max_sessions\": %d\n"
               "}\n",
            c->port, c->bind, c->webroot, c->salt_hex, c->pass_hash,
            c->session_timeout, c->pbkdf2_iter, c->max_sessions);
    fclose(f);
    chmod(path, 0600);
    return 0;
}

int config_check_password(const Config *c, const char *pass) {
    uint8_t d[32];
    pbkdf2_sha256(pass, c->salt_hex, c->pbkdf2_iter, d);
    char hex[65];
    static const char hx[]="0123456789abcdef";
    for (int i=0;i<32;i++){ hex[i*2]=hx[d[i]>>4]; hex[i*2+1]=hx[d[i]&15]; }
    hex[64]=0;
    return constant_time_eq(hex, c->pass_hash);
}

int config_set_password(Config *c, const char *path, const char *newpass) {
    random_hex(c->salt_hex);
    uint8_t d[32];
    pbkdf2_sha256(newpass, c->salt_hex, c->pbkdf2_iter, d);
    static const char hx[]="0123456789abcdef";
    for (int i=0;i<32;i++){ c->pass_hash[i*2]=hx[d[i]>>4]; c->pass_hash[i*2+1]=hx[d[i]&15]; }
    c->pass_hash[64]=0;
    return config_save(c, path);
}

/* ---------- adb_keys ---------- */
static const char *keys_path(void) {
    const char *p = getenv("ROOTCTL_ADB_KEYS");
    return p && *p ? p : ADB_KEYS_PATH;
}

int adb_keys_count(void) {
    FILE *f = fopen(keys_path(), "rb");
    if (!f) return 0;
    int n=0; char line[2048];
    while (fgets(line, sizeof(line), f)) n++;
    fclose(f);
    return n;
}

int adb_keys_append(const char *line) {
    FILE *f = fopen(keys_path(), "a");
    if (!f) return -1;
    fprintf(f, "%s\n", line);
    fclose(f);
    /* AOSP 默认 0640 system:shell，保留现有 owner/mode，仅确保 SELinux context */
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "chown system:shell %s 2>/dev/null; chmod 0640 %s 2>/dev/null; "
             "chcon u:object_r:adb_keys_file:s0 %s 2>/dev/null", keys_path(), keys_path(), keys_path());
    int r = system(cmd);
    (void)r;
    return 0;
}

int adb_keys_clear(void) {
    FILE *f = fopen(keys_path(), "w");
    if (!f) return -1;
    fclose(f);
    chmod(keys_path(), 0640);
    return 0;
}

/* 校验 adbkey.pub 行：base64 解码后应为 524 字节，words==64，指数合理 */
int adb_key_line_valid(const char *line) {
    static const char *t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    while (*line == ' ' || *line == '\t') line++;
    const char *p = line;
    int vals[4], vi = 0;
    uint8_t blob[1024]; size_t bl = 0;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        if (*p == '=') break;   /* padding 只出现在末尾 */
        const char *q = strchr(t, *p);
        if (!q) return 0;
        vals[vi++] = (int)(q - t);
        if (vi == 4) {
            if (bl + 3 > sizeof(blob)) return 0;
            blob[bl++] = (uint8_t)((vals[0]<<2)|(vals[1]>>4));
            blob[bl++] = (uint8_t)((vals[1]<<4)|(vals[2]>>2));
            blob[bl++] = (uint8_t)((vals[2]<<6)|vals[3]);
            vi = 0;
        }
        p++;
    }
    if (vi == 2) { blob[bl++] = (uint8_t)((vals[0]<<2)|(vals[1]>>4)); }
    else if (vi == 3) {
        blob[bl++] = (uint8_t)((vals[0]<<2)|(vals[1]>>4));
        blob[bl++] = (uint8_t)((vals[1]<<4)|(vals[2]>>2));
    } else if (vi != 0) return 0;
    if (bl != 524) return 0;                 /* 4+4+256+256+4 */
    uint32_t words = (uint32_t)blob[0]|((uint32_t)blob[1]<<8)|((uint32_t)blob[2]<<16)|((uint32_t)blob[3]<<24);
    if (words != 64) return 0;
    uint32_t exp = (uint32_t)blob[520]|((uint32_t)blob[521]<<8)|((uint32_t)blob[522]<<16)|((uint32_t)blob[523]<<24);
    if (exp < 3 || (exp & 1) == 0) return 0;
    return 1;
}

/* ---------- 设备记录（名称 + 公钥 hash）---------- */
static const char *devices_path(void) {
    const char *p = getenv("ROOTCTL_DEVICES_PATH");
    return p && *p ? p : DEVICES_PATH_DEFAULT;
}

void adb_key_hash(const char *line, char out[17]) {
    static const char hx[] = "0123456789abcdef";
    uint8_t d[32];
    sha256_ctx c; sha256_init(&c);
    /* 只用公钥主体（到空格/换行为止），忽略注释 */
    size_t n = 0;
    for (const char *p = line; *p && *p!=' ' && *p!='\t' && *p!='\r' && *p!='\n'; p++) n++;
    sha256_update(&c, line, n);
    sha256_final(&c, d);
    for (int i = 0; i < 8; i++) { out[i*2]=hx[d[i]>>4]; out[i*2+1]=hx[d[i]&15]; }
    out[16] = 0;
}

/* 读取所有设备记录：每行 "hash|name"，返回条数 */
static int devices_read(char hashes[][17], char names[][128], int max) {
    FILE *f = fopen(devices_path(), "r");
    if (!f) return 0;
    int n = 0;
    char line[512];
    while (fgets(line, sizeof(line), f) && n < max) {
        line[strcspn(line, "\r\n")] = 0;
        char *bar = strchr(line, '|');
        if (!bar) continue;
        size_t hl = (size_t)(bar - line);
        if (hl >= 17 || hl == 0) continue;
        memcpy(hashes[n], line, hl); hashes[n][hl] = 0;
        strncpy(names[n], bar+1, 127); names[n][127] = 0;
        n++;
    }
    fclose(f);
    return n;
}

static int devices_write_all(char hashes[][17], char names[][128], int n) {
    FILE *f = fopen(devices_path(), "w");
    if (!f) return -1;
    for (int i = 0; i < n; i++) fprintf(f, "%s|%s\n", hashes[i], names[i]);
    fclose(f);
    chmod(devices_path(), 0600);
    return 0;
}

int devices_list(char *buf, size_t bufsz) {
    /* 以 adb_keys 为准枚举所有已授权公钥，兼容旧版导入的无名公钥 */
    char rec_h[128][17], rec_n[128][128];
    int nr = devices_read(rec_h, rec_n, 128);
    char all_h[128][17], all_n[128][128];
    int n = 0;
    FILE *f = fopen(keys_path(), "r");
    if (f) {
        char line[2048];
        while (fgets(line, sizeof(line), f) && n < 128) {
            line[strcspn(line, "\r\n")] = 0;
            if (!line[0]) continue;
            adb_key_hash(line, all_h[n]);
            /* 查找已有名称 */
            const char *nm = "未命名设备";
            for (int i = 0; i < nr; i++) if (!strcmp(rec_h[i], all_h[n])) { nm = rec_n[i]; break; }
            strncpy(all_n[n], nm, 127); all_n[n][127] = 0;
            n++;
        }
        fclose(f);
    }
    size_t o = 0;
    if (bufsz < 4) return n;
    o += (size_t)snprintf(buf+o, bufsz-o, "[");
    for (int i = 0; i < n; i++) {
        char esc[512]; size_t e = 0;
        for (const char *p = all_n[i]; *p && e + 2 < sizeof(esc); p++) {
            if (*p=='"' || *p=='\\') { esc[e++]='\\'; esc[e++]=*p; }
            else esc[e++]=*p;
        }
        esc[e] = 0;
        size_t rem = bufsz > o ? bufsz - o : 0;
        int w = snprintf(buf+o, rem, "%s{\"name\":\"%s\",\"hash\":\"%s\"}",
                         i ? "," : "", esc, all_h[i]);
        if (w < 0 || (size_t)w >= rem) break;
        o += (size_t)w;
    }
    snprintf(buf+o, bufsz-o, "]");
    return n;
}

int devices_add(const char *name, const char *key) {
    if (!adb_key_line_valid(key)) return -1;
    char hash[17]; adb_key_hash(key, hash);
    char hashes[128][17], names[128][128];
    int n = devices_read(hashes, names, 128);
    for (int i = 0; i < n; i++) if (!strcmp(hashes[i], hash)) return -2;  /* 已存在 */
    if (n >= 128) return -3;
    /* 先写公钥（追加） */
    if (adb_keys_append(key) != 0) return -4;
    /* 同步到 Framework 的 adb_temp_keys.xml（失败不影响主流程） */
    adb_temp_keys_sync(key, 1);
    memcpy(hashes[n], hash, 16); hashes[n][16] = 0;
    strncpy(names[n], name, 127); names[n][127] = 0;
    n++;
    devices_write_all(hashes, names, n);
    return 0;
}

/* 从 adb_keys 中删除 hash 对应的公钥行 */
static void adb_keys_remove_hash(const char *target_hash) {
    FILE *f = fopen(keys_path(), "r");
    if (!f) return;
    char lines[512][2048]; int nl = 0;
    char buf[2048];
    while (fgets(buf, sizeof(buf), f) && nl < 512) {
        char h[17]; adb_key_hash(buf, h);
        if (!strcmp(h, target_hash)) {
            /* 同步从 Framework keystore 删除该公钥 */
            adb_temp_keys_sync(buf, 0);
            continue;
        }
        { size_t l = strlen(buf); if (l > 2047) l = 2047; memcpy(lines[nl], buf, l); lines[nl][l] = 0; } nl++;
    }
    fclose(f);
    f = fopen(keys_path(), "w");
    if (!f) return;
    for (int i = 0; i < nl; i++) fputs(lines[i], f);
    fclose(f);
    chmod(keys_path(), 0640);
}

int devices_remove(const char *hash) {
    /* 无论是否有名称记录，都按 hash 删除公钥（兼容旧版无名公钥） */
    adb_keys_remove_hash(hash);
    char hashes[128][17], names[128][128];
    int n = devices_read(hashes, names, 128);
    int found = -1;
    for (int i = 0; i < n; i++) if (!strcmp(hashes[i], hash)) { found = i; break; }
    if (found >= 0) {
        for (int i = found; i < n-1; i++) {
            memcpy(hashes[i], hashes[i+1], 17);
            memcpy(names[i], names[i+1], 128);
        }
        devices_write_all(hashes, names, n-1);
    }
    return 0;
}

int devices_rename(const char *hash, const char *name) {
    char hashes[128][17], names[128][128];
    int n = devices_read(hashes, names, 128);
    int found = -1;
    for (int i = 0; i < n; i++) if (!strcmp(hashes[i], hash)) { found = i; break; }
    if (found < 0) {
        if (n >= 128) return -1;
        found = n++;
    }
    memcpy(hashes[found], hash, 16); hashes[found][16] = 0;
    strncpy(names[found], name, 127); names[found][127] = 0;
    return devices_write_all(hashes, names, n);
}

int devices_clear(void) {
    if (adb_keys_clear() != 0) return -1;
    /* 清空 Framework keystore：删除后 Framework 会在下次扫描空 adb_keys 时重建 */
    const char *tk = temp_keys_path();
    unlink(tk);
    FILE *f = fopen(devices_path(), "w");
    if (!f) return -1;
    fclose(f);
    chmod(devices_path(), 0600);
    return 0;
}

/* ---- 同步 Framework 的 adb_temp_keys.xml ----
 * adb_temp_keys.xml 是 ABX 二进制格式，直接用 Android 系统的 abx2xml/xml2abx 工具转换，
 * 避免手工构造 ABX 破坏系统文件。
 */
static const char *temp_keys_path(void) {
    const char *p = getenv("ROOTCTL_TEMP_KEYS_PATH");
    return p && *p ? p : "/data/misc/adb/adb_temp_keys.xml";
}

static void xml_escape(const char *s, char *out, size_t cap) {
    size_t o = 0;
    for (const char *p = s; *p && o + 6 < cap; p++) {
        switch (*p) {
            case '&': memcpy(out+o,"&amp;",5); o+=5; break;
            case '<': memcpy(out+o,"&lt;",4); o+=4; break;
            case '>': memcpy(out+o,"&gt;",4); o+=4; break;
            case '"': memcpy(out+o,"&quot;",6); o+=6; break;
            case '\'': memcpy(out+o,"&apos;",6); o+=6; break;
            default: out[o++]=*p;
        }
    }
    out[o]=0;
}

int adb_temp_keys_sync(const char *line, int add) {
    const char *tk = temp_keys_path();
    /* 文件不存在则跳过（部分设备没有此文件） */
    struct stat st;
    if (stat(tk, &st) != 0) return 0;

    char xpath[256];
    const char *xp = getenv("ROOTCTL_TK_TMP");
    snprintf(xpath, sizeof(xpath), "%s", xp && *xp ? xp : "/data/local/tmp/rootctl_tk.xml");
    char cmd[1024];

    /* ABX -> XML */
    snprintf(cmd, sizeof(cmd), "abx2xml '%s' '%s' 2>/dev/null", tk, xpath);
    if (system(cmd) != 0) return -1;

    /* 读取 XML */
    FILE *f = fopen(xpath, "r");
    if (!f) return -1;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > 1024*1024) { fclose(f); return -1; }
    char *xml = malloc((size_t)sz + 1);
    size_t nread = fread(xml, 1, (size_t)sz, f); fclose(f);
    xml[nread] = 0;

    /* 去掉行尾换行，构造公钥完整行（到换行为止） */
    char keyline[8192] = {0};
    size_t kl = 0;
    for (const char *p = line; *p && *p != '\r' && *p != '\n' && kl < sizeof(keyline)-1; p++)
        keyline[kl++] = *p;
    keyline[kl] = 0;

    char escaped[16384]; xml_escape(keyline, escaped, sizeof(escaped));

    /* 找到 <adbKey ... key="<keyline>" .../> 条目（存在则处理） */
    char needle[16384+64];
    snprintf(needle, sizeof(needle), "key=\"%s\"", escaped);
    char *found = strstr(xml, needle);

    char *out = NULL;
    if (add) {
        if (found) { free(xml); unlink(xpath); return 0; }  /* 已存在 */
        /* 在 </keyStore> 前插入新 adbKey 条目，lastConnection 为当前毫秒时间戳 */
        char entry[16384+128];
        struct timeval tv; gettimeofday(&tv, NULL);
        long long ms = (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
        snprintf(entry, sizeof(entry),
                 "  <adbKey key=\"%s\" lastConnection=\"%lld\"/>\n", escaped, ms);
        char *end = strstr(xml, "</keyStore>");
        if (!end) { free(xml); unlink(xpath); return -1; }
        size_t elen = strlen(entry), xlen = strlen(xml);
        out = malloc(xlen + elen + 1);
        memcpy(out, xml, (size_t)(end - xml));
        memcpy(out + (end - xml), entry, elen);
        memcpy(out + (end - xml) + elen, end, strlen(end) + 1);
    } else {
        if (!found) { free(xml); unlink(xpath); return 0; } /* 不存在 */
        /* 定位包含该 key 的整个 <adbKey .../> 行并删除 */
        char *linestart = found;
        while (linestart > xml && linestart[-1] != '\n') linestart--;
        char *lineend = strchr(found, '\n');
        if (!lineend) lineend = xml + strlen(xml);
        else lineend++;  /* 包含换行 */
        size_t keep = (size_t)(linestart - xml);
        size_t rest_off = (size_t)(lineend - xml);
        size_t rest_len = strlen(xml) - rest_off;
        out = malloc(keep + rest_len + 1);
        memcpy(out, xml, keep);
        memcpy(out + keep, xml + rest_off, rest_len + 1);
    }
    free(xml);

    f = fopen(xpath, "w");
    if (!f) { free(out); unlink(xpath); return -1; }
    fputs(out, f); fclose(f);
    free(out);

    /* XML -> ABX，写回原文件（保留权限/属主） */
    snprintf(cmd, sizeof(cmd), "xml2abx -i '%s' 2>/dev/null; cp '%s' '%s' 2>/dev/null", xpath, xpath, tk);
    int rc = system(cmd);
    unlink(xpath);
    if (rc != 0) return -1;
    /* system:shell (Android UID 1000:2000)，与 adb_keys 保持一致 */
    chown(tk, 1000, 2000);
    chmod(tk, 0600);
    {
        char ccmd[512];
        snprintf(ccmd, sizeof(ccmd), "chcon u:object_r:adb_keys_file:s0 '%s' 2>/dev/null", tk);
        system(ccmd);
    }
    return 0;
}
