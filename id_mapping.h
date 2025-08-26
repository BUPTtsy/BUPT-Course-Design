#ifndef ID_MAPPING_H
#define ID_MAPPING_H

#include "global.h"

// 初始化ID映射表
int init_id_mapping();

// 添加ID映射
unsigned short add_id_mapping(unsigned short original_id, 
                             const struct sockaddr_in* client_addr,
                             const char* domain);

// 查找ID映射
pending_query_t* find_id_mapping(unsigned short new_id);

// 移除ID映射
void remove_id_mapping(unsigned short new_id);

// 清理过期的ID映射
void cleanup_expired_mappings();

// 清理ID映射表资源
void cleanup_id_mapping();

#endif // ID_MAPPING_H