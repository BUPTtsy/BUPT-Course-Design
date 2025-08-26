#ifndef GLOBAL_H
#define GLOBAL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <process.h>
#include <time.h>

#pragma comment(lib, "ws2_32.lib")


#define DNS_PORT 53                     // DNS标准端口号
#define MAX_DOMAIN_LENGTH 256           // 域名最大长度，符合DNS标准
#define MAX_DOMAINS 10000               // 域名表最大容量，支持大型配置文件
#define MAX_PENDING_QUERIES 1024*2014        // 最大并发查询数，控制内存使用和系统负载
#define BUFFER_SIZE 512                 // DNS数据包缓冲区大小，符合DNS标准
#define DEFAULT_DNS_SERVER "10.3.9.5"   // 默认上游DNS服务器地址
#define DEFAULT_CONFIG_FILE "dnsrelay.txt" // 默认域名配置文件名
#define QUERY_TIMEOUT 10                // DNS查询超时时间(秒)，防止资源泄漏
#define HASH_TABLE_SIZE 1024*512            // ID映射哈希表大小，平衡内存和性能
#define HASH_MASK (HASH_TABLE_SIZE - 1) // ID映射表哈希掩码，用于快速取模运算

#define CACHE_HASH_SIZE 1024*1024            // DNS缓存哈希表大小，提高查找效率
#define CACHE_HASH_MASK (CACHE_HASH_SIZE - 1) // 缓存哈希掩码
#define DEFAULT_CACHE_TTL 300           // 默认缓存生存时间(5分钟)
#define MAX_CACHE_ENTRIES 1024*512         // 最大缓存条目数，防止内存无限增长
#define CACHE_CLEANUP_INTERVAL 45       // 缓存清理间隔(秒)，定期清理过期条目

#define THREAD_POOL_SIZE 8              // 工作线程数量，平衡并发性能和资源消耗
#define TASK_QUEUE_SIZE 4000            // 任务队列大小，缓冲高并发请求

typedef enum
{
    DEBUG_NONE = 0,     // 无调试信息，生产环境使用
    DEBUG_LEVEL1 = 1,   // 基本调试信息，显示关键操作
    DEBUG_LEVEL2 = 2    // 详细调试信息，显示所有操作细节
} debug_level_t;

typedef struct
{
    debug_level_t debug_level;      // 调试输出级别，控制日志详细程度
    char dns_server[16];            // 上游DNS服务器IP地址
    char config_file[MAX_PATH];     // 域名配置文件路径
    int server_mode;                // 服务器运行模式：0=本地查询模式，1=中继模式
} config_t;

// DNS头部结构 - 符合RFC 1035标准
typedef struct
{
    unsigned short id;      // 查询标识符，用于匹配请求和响应
    unsigned short flags;   // 标志位：QR、Opcode、AA、TC、RD、RA、Z、RCODE
    unsigned short qdcount; // 查询问题数量
    unsigned short ancount; // 回答记录数量
    unsigned short nscount; // 权威名称服务器记录数量
    unsigned short arcount; // 附加记录数量
} dns_header_t;

// DNS查询结构 - 问题段格式
typedef struct
{
    char name[MAX_DOMAIN_LENGTH];   // 查询的域名（压缩格式）
    unsigned short type;            // 查询类型：A(1)、AAAA(28)、MX(15)等
    unsigned short class;           // 查询类别：通常为IN(1)
} dns_query_t;

// DNS应答结构 - 资源记录格式
typedef struct
{
    unsigned short name;     // 域名指针（压缩格式）
    unsigned short type;     // 记录类型
    unsigned short class;    // 记录类别
    unsigned int ttl;        // 生存时间（秒）
    unsigned short rdlength; // 资源数据长度
    unsigned int rdata;      // 资源数据（如IP地址）
} dns_answer_t;

// 域名记录结构 - 存储静态域名映射
typedef struct
{
    char domain[MAX_DOMAIN_LENGTH]; // 域名字符串
    char ip[16];                    // 对应的IPv4地址字符串
} domain_record_t;

// 域名表结构 - 管理所有静态域名映射
typedef struct
{
    domain_record_t records[MAX_DOMAINS]; // 域名记录数组
    int count;                            // 当前记录数量
} domain_table_t;

// 待处理查询结构 - 跟踪每个DNS查询的状态
typedef struct
{
    unsigned short original_id;     // 客户端原始查询ID
    unsigned short new_id;          // 服务器分配的新ID，避免ID冲突
    struct sockaddr_in client_addr; // 客户端网络地址，用于响应路由
    time_t timestamp;               // 查询创建时间戳，用于超时检测
    char domain[MAX_DOMAIN_LENGTH]; // 查询的域名，便于调试和日志
    int used;                       // 槽位使用标志：1=使用中，0=空闲
} pending_query_t;

// 哈希表节点结构 - 用于ID映射的快速查找
typedef struct hash_node
{
    pending_query_t query;  // 查询数据
    struct hash_node *next; // 链表指针，解决哈希冲突
} hash_node_t;

// ID映射表结构 - 管理所有活跃的DNS查询
typedef struct
{
    hash_node_t *buckets[HASH_TABLE_SIZE];        // 哈希桶数组，提供O(1)查找
    pending_query_t queries[MAX_PENDING_QUERIES]; // 查询数组，用于内存管理
    int used_slots[MAX_PENDING_QUERIES];          // 槽位使用标记数组
    unsigned short next_id;                       // 下一个可分配的ID
    int active_count;                             // 当前活跃查询数量
} id_mapping_table_t;

// DNS缓存条目结构 - 存储DNS查询结果
typedef struct dns_cache_entry {
    char domain[MAX_DOMAIN_LENGTH];     // 缓存的域名
    unsigned char response[BUFFER_SIZE]; // 完整的DNS响应数据
    int response_len;                   // 响应数据实际长度
    time_t expire_time;                 // 缓存过期时间
    time_t create_time;                 // 缓存创建时间
    unsigned int access_count;          // 访问次数统计
    struct dns_cache_entry* next;       // 哈希链表指针
} dns_cache_entry_t;

// DNS缓存表结构 - 管理整个缓存系统
typedef struct {
    dns_cache_entry_t* buckets[CACHE_HASH_SIZE]; // 缓存哈希桶数组
    int total_entries;                           // 当前缓存条目总数
    unsigned long hit_count;                     // 缓存命中次数统计
    unsigned long miss_count;                    // 缓存未命中次数统计
    time_t last_cleanup;                         // 上次清理时间
    CRITICAL_SECTION lock;                       // 线程安全互斥锁
} dns_cache_t;

// 任务类型枚举 - 定义线程池处理的任务类型
typedef enum {
    TASK_DNS_QUERY,     // DNS查询处理任务
    TASK_DNS_RESPONSE,  // DNS响应处理任务
    TASK_CLEANUP        // 系统清理任务
} task_type_t;

// 任务结构 - 线程池任务的数据载体
typedef struct {
    task_type_t type;                    // 任务类型标识
    unsigned char buffer[BUFFER_SIZE];   // 任务数据缓冲区
    int buffer_len;                      // 数据实际长度
    struct sockaddr_in client_addr;      // 客户端地址（查询任务专用）
    time_t timestamp;                    // 任务创建时间戳
} task_t;

// 线程池结构 - 管理工作线程和任务队列
typedef struct {
    HANDLE threads[THREAD_POOL_SIZE];    // 工作线程句柄数组
    task_t task_queue[TASK_QUEUE_SIZE];  // 环形任务队列
    int queue_front;                     // 队列头指针
    int queue_rear;                      // 队列尾指针
    int queue_count;                     // 队列中任务数量
    CRITICAL_SECTION queue_mutex;        // 队列操作互斥锁
    HANDLE queue_not_empty;              // 队列非空信号量
    HANDLE queue_not_full;               // 队列非满信号量
    volatile int shutdown;               // 线程池关闭标志
} thread_pool_t;

// 线程池全局实例
extern thread_pool_t g_thread_pool;

// DNS缓存全局实例
extern dns_cache_t g_dns_cache;

// 系统配置全局实例
extern config_t g_config;

// 域名表全局实例 - 存储配置文件中的静态映射
extern domain_table_t g_domain_table;

// ID映射表全局实例 - 管理动态查询映射
extern id_mapping_table_t g_id_mapping;

// 服务器监听套接字 - 接收客户端DNS查询
extern SOCKET g_server_socket;

// DNS客户端套接字 - 向上游DNS服务器发送查询
extern SOCKET g_dns_socket;

// 上游DNS服务器地址结构
extern struct sockaddr_in g_dns_server_addr;

// 服务器运行状态标志 - 控制主服务循环
extern volatile int g_server_running;

// 程序运行状态标志 - 控制整个程序生命周期
extern volatile int g_running;

#endif // GLOBAL_H