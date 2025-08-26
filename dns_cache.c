#include "dns_cache.h"
#include "dns_utils.h"
#include <windows.h>

// 全局缓存变量定义
dns_cache_t g_dns_cache;

// 域名哈希函数 - 使用djb2算法
unsigned int hash_domain_name(const char* domain)
{
    unsigned int hash = 5381;
    int c;
    
    // 转换为小写并计算哈希值
    while ((c = *domain++)) {
        hash = ((hash << 5) + hash) + tolower(c);
    }
    
    return hash & CACHE_HASH_MASK;
}

// 初始化DNS缓存
int init_dns_cache()
{
    memset(&g_dns_cache, 0, sizeof(dns_cache_t));
    
    // 初始化所有哈希桶为NULL
    for (int i = 0; i < CACHE_HASH_SIZE; i++) {
        g_dns_cache.buckets[i] = NULL;
    }
    
    // 初始化临界区
    InitializeCriticalSection(&g_dns_cache.lock);
    
    g_dns_cache.total_entries = 0;
    g_dns_cache.hit_count = 0;
    g_dns_cache.miss_count = 0;
    g_dns_cache.last_cleanup = time(NULL);
    
    print_debug_info(DEBUG_LEVEL1, "DNS cache initialized with %d hash buckets\n", CACHE_HASH_SIZE);
    return 0;
}

// 清理DNS缓存
void cleanup_dns_cache()
{
    EnterCriticalSection(&g_dns_cache.lock);
    
    // 释放所有缓存条目
    for (int i = 0; i < CACHE_HASH_SIZE; i++) {
        dns_cache_entry_t* entry = g_dns_cache.buckets[i];
        while (entry) {
            dns_cache_entry_t* next = entry->next;
            free(entry);
            entry = next;
        }
        g_dns_cache.buckets[i] = NULL;
    }
    
    g_dns_cache.total_entries = 0;
    
    LeaveCriticalSection(&g_dns_cache.lock);
    DeleteCriticalSection(&g_dns_cache.lock);
    
    print_debug_info(DEBUG_LEVEL1, "DNS cache cleaned up\n");
}

// 缓存DNS响应
int cache_dns_response(const char* domain, const unsigned char* response, int response_len, int ttl)
{
    if (!domain || !response || response_len <= 0 || response_len > BUFFER_SIZE) {
        return -1;
    }
    
    unsigned int hash = hash_domain_name(domain);
    time_t current_time = time(NULL);
    
    EnterCriticalSection(&g_dns_cache.lock);
    
    // 检查是否已存在该域名的缓存
    dns_cache_entry_t* existing = g_dns_cache.buckets[hash];
    while (existing) {
        if (strcasecmp(existing->domain, domain) == 0) {
            // 更新现有条目
            memcpy(existing->response, response, response_len);
            existing->response_len = response_len;
            existing->expire_time = current_time + ttl;
            existing->create_time = current_time;
            existing->access_count = 0;
            
            LeaveCriticalSection(&g_dns_cache.lock);
            print_debug_info(DEBUG_LEVEL2, "Updated cache for domain: %s\n", domain);
            return 0;
        }
        existing = existing->next;
    }
    
    // 检查缓存条目数量限制
    if (g_dns_cache.total_entries >= MAX_CACHE_ENTRIES) {
        LeaveCriticalSection(&g_dns_cache.lock);
        // 清理过期条目后重试
        cleanup_expired_cache();
        
        EnterCriticalSection(&g_dns_cache.lock);
        if (g_dns_cache.total_entries >= MAX_CACHE_ENTRIES) {
            LeaveCriticalSection(&g_dns_cache.lock);
            print_debug_info(DEBUG_LEVEL1, "Cache full, cannot add new entry for %s\n", domain);
            return -1;
        }
    }
    
    // 创建新的缓存条目
    dns_cache_entry_t* new_entry = (dns_cache_entry_t*)malloc(sizeof(dns_cache_entry_t));
    if (!new_entry) {
        LeaveCriticalSection(&g_dns_cache.lock);
        return -1;
    }
    
    // 填充缓存条目数据
    strncpy(new_entry->domain, domain, MAX_DOMAIN_LENGTH - 1);
    new_entry->domain[MAX_DOMAIN_LENGTH - 1] = '\0';
    memcpy(new_entry->response, response, response_len);
    new_entry->response_len = response_len;
    new_entry->expire_time = current_time + ttl;
    new_entry->create_time = current_time;
    new_entry->access_count = 0;
    
    // 插入到哈希桶链表头部
    new_entry->next = g_dns_cache.buckets[hash];
    g_dns_cache.buckets[hash] = new_entry;
    
    g_dns_cache.total_entries++;
    
    LeaveCriticalSection(&g_dns_cache.lock);
    
    print_debug_info(DEBUG_LEVEL2, "Cached DNS response for domain: %s (TTL: %d seconds)\n", domain, ttl);
    return 0;
}

// 查找DNS缓存
int lookup_dns_cache(const char* domain, unsigned char* response, int* response_len)
{
    if (!domain || !response || !response_len) {
        return -1;
    }
    
    unsigned int hash = hash_domain_name(domain);
    time_t current_time = time(NULL);
    
    EnterCriticalSection(&g_dns_cache.lock);
    
    dns_cache_entry_t* entry = g_dns_cache.buckets[hash];
    dns_cache_entry_t* prev = NULL;
    
    while (entry) {
        if (strcasecmp(entry->domain, domain) == 0) {
            // 检查是否过期
            if (entry->expire_time <= current_time) {
                // 删除过期条目
                if (prev) {
                    prev->next = entry->next;
                } else {
                    g_dns_cache.buckets[hash] = entry->next;
                }
                
                free(entry);
                g_dns_cache.total_entries--;
                g_dns_cache.miss_count++;
                
                LeaveCriticalSection(&g_dns_cache.lock);
                print_debug_info(DEBUG_LEVEL2, "Cache expired for domain: %s\n", domain);
                return -1;
            }
            
            // 找到有效缓存条目
            memcpy(response, entry->response, entry->response_len);
            *response_len = entry->response_len;
            entry->access_count++;
            g_dns_cache.hit_count++;
            
            LeaveCriticalSection(&g_dns_cache.lock);
            print_debug_info(DEBUG_LEVEL2, "Cache hit for domain: %s\n", domain);
            return 0;
        }
        
        prev = entry;
        entry = entry->next;
    }
    
    // 未找到缓存
    g_dns_cache.miss_count++;
    LeaveCriticalSection(&g_dns_cache.lock);
    
    print_debug_info(DEBUG_LEVEL2, "Cache miss for domain: %s\n", domain);
    return -1;
}

// 清理过期缓存
void cleanup_expired_cache()
{
    time_t current_time = time(NULL);
    
    // 检查是否需要清理
    if (current_time - g_dns_cache.last_cleanup < CACHE_CLEANUP_INTERVAL) {
        return;
    }
    
    EnterCriticalSection(&g_dns_cache.lock);
    
    int removed_count = 0;
    
    for (int i = 0; i < CACHE_HASH_SIZE; i++) {
        dns_cache_entry_t* entry = g_dns_cache.buckets[i];
        dns_cache_entry_t* prev = NULL;
        
        while (entry) {
            if (entry->expire_time <= current_time) {
                // 删除过期条目
                dns_cache_entry_t* to_remove = entry;
                
                if (prev) {
                    prev->next = entry->next;
                } else {
                    g_dns_cache.buckets[i] = entry->next;
                }
                
                entry = entry->next;
                free(to_remove);
                removed_count++;
                g_dns_cache.total_entries--;
            } else {
                prev = entry;
                entry = entry->next;
            }
        }
    }
    
    g_dns_cache.last_cleanup = current_time;
    
    LeaveCriticalSection(&g_dns_cache.lock);
    
    if (removed_count > 0) {
        print_debug_info(DEBUG_LEVEL1, "Cleaned up %d expired cache entries\n", removed_count);
    }
}

// 清空所有缓存
void clear_all_cache()
{
    EnterCriticalSection(&g_dns_cache.lock);
    
    for (int i = 0; i < CACHE_HASH_SIZE; i++) {
        dns_cache_entry_t* entry = g_dns_cache.buckets[i];
        while (entry) {
            dns_cache_entry_t* next = entry->next;
            free(entry);
            entry = next;
        }
        g_dns_cache.buckets[i] = NULL;
    }
    
    g_dns_cache.total_entries = 0;
    
    LeaveCriticalSection(&g_dns_cache.lock);
    
    print_debug_info(DEBUG_LEVEL1, "All cache entries cleared\n");
}

// 获取缓存统计信息
cache_stats_t get_cache_statistics()
{
    cache_stats_t stats;
    
    EnterCriticalSection(&g_dns_cache.lock);
    
    stats.total_lookups = g_dns_cache.hit_count + g_dns_cache.miss_count;
    stats.cache_hits = g_dns_cache.hit_count;
    stats.cache_misses = g_dns_cache.miss_count;
    
    if (stats.total_lookups > 0) {
        stats.hit_ratio = (double)stats.cache_hits / stats.total_lookups * 100.0;
    } else {
        stats.hit_ratio = 0.0;
    }
    
    LeaveCriticalSection(&g_dns_cache.lock);
    
    return stats;
}

// 打印缓存统计信息
void print_cache_stats()
{
    cache_stats_t stats = get_cache_statistics();
    
    printf("\n=== DNS Cache Statistics ===\n");
    printf("Total entries: %d\n", g_dns_cache.total_entries);
    printf("Total lookups: %lu\n", stats.total_lookups);
    printf("Cache hits: %lu\n", stats.cache_hits);
    printf("Cache misses: %lu\n", stats.cache_misses);
    printf("Hit ratio: %.2f%%\n", stats.hit_ratio);
    printf("============================\n\n");
}