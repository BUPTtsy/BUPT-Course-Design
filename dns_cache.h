#ifndef DNS_CACHE_H
#define DNS_CACHE_H

#include "global.h"

// 缓存初始化和清理
int init_dns_cache();
void cleanup_dns_cache();

// 缓存操作函数
int cache_dns_response(const char* domain, const unsigned char* response, int response_len, int ttl);
int lookup_dns_cache(const char* domain, unsigned char* response, int* response_len);

// 缓存管理函数
void cleanup_expired_cache();
void clear_all_cache();
void print_cache_stats();

// 哈希函数
unsigned int hash_domain_name(const char* domain);

// 缓存统计
typedef struct {
    unsigned long total_lookups;
    unsigned long cache_hits;
    unsigned long cache_misses;
    double hit_ratio;
} cache_stats_t;

cache_stats_t get_cache_statistics();

#endif // DNS_CACHE_H