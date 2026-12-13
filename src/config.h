#ifndef ROOTCTL_CONFIG_H
#define ROOTCTL_CONFIG_H

#include <stdint.h>
#include <stddef.h>

#define CONF_PATH_DEFAULT "/data/adb/rootctl/config.json"
#define ADB_KEYS_PATH     "/data/misc/adb/adb_keys"
#define WEBROOT_DEFAULT   "/data/adb/modules/rootctl/webroot"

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

/* 计算公钥行的 short hash（16 hex 字符），用于设备标识，不回显公钥 */
void adb_key_hash(const char *line, char out[17]);

/* 设备记录管理（名称 + 公钥 hash，存于 devices.json） */
#define DEVICES_PATH_DEFAULT "/data/adb/rootctl/devices.json"
/* 返回 JSON 数组字符串（仅含 name 和 hash，不含公钥），写入 buf */
int  devices_list(char *buf, size_t bufsz);
/* 添加设备：写入公钥到 adb_keys 并记录名称+hash；重复 hash 返回 -2 */
int  devices_add(const char *name, const char *key);
/* 按 hash 删除设备及其公钥行；成功返回 0 */
int  devices_remove(const char *hash);
/* 清空全部设备与公钥 */
int  devices_clear(void);
/* 为已有公钥（含旧版导入的无名公钥）设置名称 */
int  devices_rename(const char *hash, const char *name);

/* 同步公钥到 Framework 的 adb_temp_keys.xml（用系统 abx2xml/xml2abx 工具安全转换）
 * op: 1=添加 (lastConnection 设为当前时间), 0=删除
 * line: adbkey.pub 格式的公钥行（完整一行）
 */
int  adb_temp_keys_sync(const char *line, int add);

#endif
