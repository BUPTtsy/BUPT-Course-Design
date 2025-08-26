#ifndef DNS_UTILS_H
#define DNS_UTILS_H

#include "global.h"

// 解析DNS查询包
int parse_dns_query(const unsigned char* buffer, int len, 
    dns_header_t* header, char* domain, unsigned short* qtype);

// 创建DNS响应包
int create_dns_response(unsigned char* buffer, const dns_header_t* header, 
        const char* domain, const char* ip, int is_error);

// 打印调试信息
void print_debug_info(int level, const char* format, ...);

// 获取当前时间戳字符串
char* get_timestamp();

int extract_ttl_from_response(const unsigned char* buffer, int len);
// 字节序转换函数
unsigned short htons_custom(unsigned short value);
unsigned short ntohs_custom(unsigned short value);
unsigned int htonl_custom(unsigned int value);
char* parse_dns_response_ip(const unsigned char* buffer, int len);
int create_dns_query(unsigned char* buffer, const char* domain);
#endif // DNS_UTILS_H