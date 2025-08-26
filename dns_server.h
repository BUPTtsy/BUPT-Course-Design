#ifndef DNS_SERVER_H
#define DNS_SERVER_H

#include "global.h"
#include "dns_utils.h"

// 初始化DNS服务器
int init_dns_server();

// 清理DNS服务器资源
void cleanup_dns_server();

// 启动DNS服务器
int start_dns_server();

// 处理DNS查询请求
int handle_dns_query(const unsigned char* buffer, int len, 
                    struct sockaddr_in* client_addr);

// 转发查询到外部DNS服务器
int forward_to_dns_server(const unsigned char* buffer, int len, 
                         unsigned short new_id);

// 处理从外部DNS服务器返回的响应
int handle_dns_response(const unsigned char* buffer, int len);


#endif // DNS_SERVER_H