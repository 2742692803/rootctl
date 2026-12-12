#ifndef ROOTCTL_CONFIG_H
#define ROOTCTL_CONFIG_H

#include <stdint.h>
#include <stddef.h>

#define CONF_PATH_DEFAULT "/data/adb/rootctl/config.json"
#define ADB_KEYS_PATH     "/data/misc/adb/adb_keys"
#define WEBROOT_DEFAULT   "/data/adb/rootctl/web"

typedef struct {
    int    port;
    char   bind[64];
    char   salt_hex[65];
    char   pass_hash[65];       /* PBKDF2-HMAC-SHA256(pass, salt, 10000) */
    char   session_secret[65];  /* 会话签名密钥：每次启动随机生成，不持久化（重启即失效） */
    int    session_timeout;     /* 会话超时秒数，默认 3600；0 表示不超时 */
    int    pbkdf2_iter;
    int    max_sessions;
    char   webroot[256];
} Config;

/* 加载配置；不存在时创建默认配置（随机 salt，默认密码 rootctl） */
int  config_load(Config *c, const char *path);
int  config_save(const Config *c, const char *path);

/* 校验密码 */
int  config_check_password(const Config *c, const char *pass);

/* 修改密码（生成新 salt 并重算哈希） */
int  config_set_password(Config *c, const char *path, const char *newpass);

/* 读取/追加 adb_keys；返回行数 */
int  adb_keys_append(const char *line);
int  adb_keys_clear(void);
int  adb_keys_count(void);

/* 校验一行 adbkey.pub（mincrypt base64 + 可选注释），成功返回 1 */
int  adb_key_line_valid(const char *line);

#endif
