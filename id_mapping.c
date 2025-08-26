#include "id_mapping.h"
#include "global.h"
#include "dns_utils.h" 
#include <windows.h>
// 添加全局互斥锁
static CRITICAL_SECTION g_id_lock;
static volatile int g_lock_initialized = 0;

// 初始化互斥锁
static void init_id_lock()
{
    if (!g_lock_initialized)
    {
        InitializeCriticalSection(&g_id_lock);
        g_lock_initialized = 1;
    }
}


// 线程安全的ID生成函数 
static unsigned short generate_safe_id()
{
    if (!g_lock_initialized)
    {
        init_id_lock();
    }

    EnterCriticalSection(&g_id_lock);

    // 简单的自增逻辑，避免复杂的重复检查
    if (g_id_mapping.next_id == 0)
    {
        g_id_mapping.next_id = 1;
    }
    
    unsigned short new_id = g_id_mapping.next_id;
     g_id_mapping.next_id++;
    
    // 处理溢出情况
    if (g_id_mapping.next_id == 0)
    {
        g_id_mapping.next_id = 1;
    }

    LeaveCriticalSection(&g_id_lock);
    
    // 最后检查，如果仍为0则强制设为1
    return (new_id == 0) ? 1 : new_id;
}
// 哈希函数
static unsigned int hash_function(unsigned short id)
{
    // 哈希函数
    const unsigned int golden_ratio = 0x9E3779B1;
    return (((unsigned int)id * golden_ratio) >> (32 - 19)) & HASH_MASK;
}

// 初始化ID映射表
int init_id_mapping()
{
    memset(&g_id_mapping, 0, sizeof(id_mapping_table_t));
    g_id_mapping.next_id = 1; // 从1开始分配ID
    g_id_mapping.active_count = 0;

    // 初始化哈希桶
    for (int i = 0; i < HASH_TABLE_SIZE; i++)
    {
        g_id_mapping.buckets[i] = NULL;
    }

    // 初始化所有查询槽为未使用状态
    for (int i = 0; i < MAX_PENDING_QUERIES; i++)
    {
        g_id_mapping.queries[i].used = 0;
        g_id_mapping.used_slots[i] = 0;
    }

    return 0;
}

// 添加ID映射
unsigned short add_id_mapping(unsigned short original_id,
                              const struct sockaddr_in *client_addr,
                              const char *domain)
{
    // 查找空闲槽位
    int free_slot = -1;
    for (int i = 0; i < MAX_PENDING_QUERIES; i++)
    {
        if (!g_id_mapping.used_slots[i])
        {
            free_slot = i;
            break;
        }
    }

    if (free_slot == -1)
    {
        // 没有空闲槽位，清理过期查询后重试
        cleanup_expired_mappings();
        for (int i = 0; i < MAX_PENDING_QUERIES; i++)
        {
            if (!g_id_mapping.used_slots[i])
            {
                free_slot = i;
                break;
            }
        }
    }

    if (free_slot == -1)
    {
        print_debug_info(DEBUG_LEVEL1, "No free slots available for ID mapping\n");
        return 0;
    }

    // 使用线程安全的ID生成
    unsigned short new_id = generate_safe_id();

    if (new_id == 0)
    {
        print_debug_info(DEBUG_LEVEL1, "Failed to generate valid ID\n");
        return 0;
    }

    // 填充映射信息
    pending_query_t *query = &g_id_mapping.queries[free_slot];
    query->original_id = original_id;
    query->new_id = new_id;
    query->client_addr = *client_addr;
    query->timestamp = time(NULL);
    strncpy(query->domain, domain, MAX_DOMAIN_LENGTH - 1);
    query->domain[MAX_DOMAIN_LENGTH - 1] = '\0';
    query->used = 1;

    // 添加到哈希表
    unsigned int hash_index = hash_function(new_id);
    hash_node_t *node = (hash_node_t *)malloc(sizeof(hash_node_t));
    if (node == NULL)
    {
        print_debug_info(DEBUG_LEVEL1, "Memory allocation failed for hash node\n");
        // 清理已分配的槽位
        memset(query, 0, sizeof(pending_query_t));
        return 0;
    }

    node->query = *query;
    node->next = g_id_mapping.buckets[hash_index];
    g_id_mapping.buckets[hash_index] = node;

    g_id_mapping.used_slots[free_slot] = 1;
    g_id_mapping.active_count++;

    if (g_config.debug_level >= DEBUG_LEVEL2)
    {
        printf("Added ID mapping: %d -> %d for %s (hash: %u)\n",
               original_id, new_id, domain, hash_index);
    }

    return new_id;
}

// 查找ID映射 - 使用哈希表O(1)查找
pending_query_t *find_id_mapping(unsigned short new_id)
{
    unsigned int hash_index = hash_function(new_id);
    hash_node_t *node = g_id_mapping.buckets[hash_index];

    while (node != NULL)
    {
        if (node->query.new_id == new_id && node->query.used)
        {
            return &node->query;
        }
        node = node->next;
    }

    return NULL;
}

// 移除ID映射
void remove_id_mapping(unsigned short new_id)
{
    unsigned int hash_index = hash_function(new_id);
    hash_node_t **current = &g_id_mapping.buckets[hash_index];

    while (*current != NULL)
    {
        if ((*current)->query.new_id == new_id)
        {
            hash_node_t *to_remove = *current;
            *current = (*current)->next;

            if (g_config.debug_level >= DEBUG_LEVEL2)
            {
                printf("Removed ID mapping: %d -> %d\n",
                       to_remove->query.original_id, new_id);
            }

            // 找到对应的槽位并标记为未使用
            for (int i = 0; i < MAX_PENDING_QUERIES; i++)
            {
                if (g_id_mapping.queries[i].new_id == new_id &&
                    g_id_mapping.queries[i].used)
                {
                    g_id_mapping.queries[i].used = 0;
                    g_id_mapping.used_slots[i] = 0;
                    memset(&g_id_mapping.queries[i], 0, sizeof(pending_query_t));
                    break;
                }
            }

            free(to_remove);
            g_id_mapping.active_count--;
            return;
        }
        current = &(*current)->next;
    }
}

// 清理过期的ID映射
void cleanup_expired_mappings()
{
    time_t current_time = time(NULL);
    int cleaned = 0;

    // 遍历所有哈希桶
    for (int i = 0; i < HASH_TABLE_SIZE; i++)
    {
        hash_node_t **current = &g_id_mapping.buckets[i];

        while (*current != NULL)
        {
            if ((current_time - (*current)->query.timestamp) > QUERY_TIMEOUT)
            {
                hash_node_t *to_remove = *current;
                *current = (*current)->next;

                if (g_config.debug_level >= DEBUG_LEVEL2)
                {
                    printf("Cleaned expired mapping: %d -> %d (age: %ld seconds)\n",
                           to_remove->query.original_id,
                           to_remove->query.new_id,
                           current_time - to_remove->query.timestamp);
                }

                // 找到对应的槽位并标记为未使用
                for (int j = 0; j < MAX_PENDING_QUERIES; j++)
                {
                    if (g_id_mapping.queries[j].new_id == to_remove->query.new_id &&
                        g_id_mapping.queries[j].used)
                    {
                        g_id_mapping.queries[j].used = 0;
                        g_id_mapping.used_slots[j] = 0;
                        memset(&g_id_mapping.queries[j], 0, sizeof(pending_query_t));
                        break;
                    }
                }

                free(to_remove);
                g_id_mapping.active_count--;
                cleaned++;
            }
            else
            {
                current = &(*current)->next;
            }
        }
    }

    if (g_config.debug_level >= DEBUG_LEVEL1 && cleaned > 0)
    {
        printf("Cleaned %d expired ID mappings\n", cleaned);
    }
}

// 清理ID映射表资源
void cleanup_id_mapping()
{
    // 释放所有哈希节点
    for (int i = 0; i < HASH_TABLE_SIZE; i++)
    {
        hash_node_t *current = g_id_mapping.buckets[i];
        while (current != NULL)
        {
            hash_node_t *next = current->next;
            free(current);
            current = next;
        }
    }

    memset(&g_id_mapping, 0, sizeof(id_mapping_table_t));

    // 清理互斥锁
    if (g_lock_initialized)
    {
        DeleteCriticalSection(&g_id_lock);
        g_lock_initialized = 0;
    }

    if (g_config.debug_level >= DEBUG_LEVEL1)
    {
        printf("ID mapping table cleaned up\n");
    }
}