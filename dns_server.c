#include "dns_server.h"
#include "config.h"
#include "id_mapping.h"
#include "dns_cache.h" 
#include "thread_pool.h"
#include "dns_cache.h"

int init_all_components() {
    // 初始化DNS缓存
    if (init_dns_cache() != 0) {
       print_debug_info (DEBUG_NONE,"Failed to initialize DNS cache\n");
        return -1;
    }
    
    // 初始化ID映射表
    if (init_id_mapping() != 0) {
        print_debug_info(DEBUG_NONE,"Failed to initialize ID mapping\n");
        cleanup_dns_cache();
        return -1;
    }
    
    // 初始化线程池
    if (init_thread_pool() != 0) {
        print_debug_info(DEBUG_NONE,"Failed to initialize thread pool\n");
        cleanup_id_mapping();
        cleanup_dns_cache();
        return -1;
    }
    
    return 0;
}
// 初始化DNS服务器
int init_dns_server()
{
    WSADATA wsaData;

    if (init_all_components() != 0) {
        return -1;
    }
    // 初始化Winsock
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    {
        print_debug_info(DEBUG_NONE, "WSAStartup failed\n");
        return -1;
    }

    // 创建服务器套接字
    g_server_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_server_socket == INVALID_SOCKET)
    {
        print_debug_info(DEBUG_NONE, "Failed to create server socket\n");
        WSACleanup();
        return -1;
    }

    // 创建DNS客户端套接字
    g_dns_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_dns_socket == INVALID_SOCKET)
    {
        print_debug_info(DEBUG_NONE, "Failed to create DNS client socket\n");
        closesocket(g_server_socket);
        WSACleanup();
        return -1;
    }

    // 绑定服务器套接字
    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(DNS_PORT);

    if (bind(g_server_socket, (struct sockaddr *)&server_addr, sizeof(server_addr)) == SOCKET_ERROR)
    {
        print_debug_info(DEBUG_NONE, "Failed to bind server socket to port %d\n", DNS_PORT);
        closesocket(g_server_socket);
        closesocket(g_dns_socket);
        WSACleanup();
        return -1;
    }

    // 设置外部DNS服务器地址
    memset(&g_dns_server_addr, 0, sizeof(g_dns_server_addr));
    g_dns_server_addr.sin_family = AF_INET;
    g_dns_server_addr.sin_port = htons(DNS_PORT);
    g_dns_server_addr.sin_addr.s_addr = inet_addr(g_config.dns_server);

    if (g_dns_server_addr.sin_addr.s_addr == INADDR_NONE)
    {
        print_debug_info(DEBUG_NONE, "Invalid DNS server address: %s\n", g_config.dns_server);
        cleanup_dns_server();
        return -1;
    }


    print_debug_info(DEBUG_LEVEL1, "DNS server initialized on port %d\n", DNS_PORT);
    print_debug_info(DEBUG_LEVEL1, "External DNS server: %s\n", g_config.dns_server);

    return 0;
}

// 启动DNS服务器
int start_dns_server()
{
    unsigned char buffer[BUFFER_SIZE];
    struct sockaddr_in client_addr;
    int addr_len = sizeof(client_addr);
    fd_set read_fds;
    struct timeval timeout;
    time_t last_cleanup = time(NULL);

    // 初始化线程池
    if (init_thread_pool() != 0) {
        print_debug_info(DEBUG_NONE, "Failed to initialize thread pool\n");
        return -1;
    }

    print_debug_info(DEBUG_LEVEL1, "DNS server started with thread pool, waiting for queries...\n");

    // 同时检查全局运行状态和服务器运行状态
    while (g_running && g_server_running)
    {
        FD_ZERO(&read_fds);
        FD_SET(g_server_socket, &read_fds);
        FD_SET(g_dns_socket, &read_fds);

        // 设置较短的超时时间，以便及时响应停止信号
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000; // 100ms - 更短的超时以提高响应性

        int activity = select(0, &read_fds, NULL, NULL, &timeout);

        if (activity == SOCKET_ERROR)
        {
            print_debug_info(DEBUG_NONE, "Select error: %d\n", WSAGetLastError());
            break;
        }

        // 定期提交清理任务
        time_t current_time = time(NULL);
        if (current_time - last_cleanup >= CACHE_CLEANUP_INTERVAL) { // 每45秒清理一次，ttl的15%
            submit_task(TASK_CLEANUP, NULL, 0, NULL);
            last_cleanup = current_time;
        }

        // 处理客户端查询 - 提交到线程池
        if (FD_ISSET(g_server_socket, &read_fds))
        {
            int len = recvfrom(g_server_socket, (char *)buffer, BUFFER_SIZE, 0,
                               (struct sockaddr *)&client_addr, &addr_len);

            if (len > 0)
            {
                print_debug_info(DEBUG_LEVEL2, "Received query from %s:%d, submitting to thread pool\n",
                                 inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));

                // 提交DNS查询任务到线程池
                if (submit_task(TASK_DNS_QUERY, buffer, len, &client_addr) != 0) {
                    print_debug_info(DEBUG_LEVEL1, "Failed to submit DNS query task\n");
                }
            }
        }

        // 处理DNS服务器响应 - 提交到线程池
        if (FD_ISSET(g_dns_socket, &read_fds))
        {
            int len = recvfrom(g_dns_socket, (char *)buffer, BUFFER_SIZE, 0, NULL, NULL);

            if (len > 0)
            {
                print_debug_info(DEBUG_LEVEL2, "Received response from DNS server, submitting to thread pool\n");
                
                // 提交DNS响应任务到线程池
                if (submit_task(TASK_DNS_RESPONSE, buffer, len, NULL) != 0) {
                    print_debug_info(DEBUG_LEVEL1, "Failed to submit DNS response task\n");
                }
            }
        }
    }

    // 清理线程池
    cleanup_thread_pool();
    return 0;
}
// 处理DNS查询请求
int handle_dns_query(const unsigned char *buffer, int len,
                     struct sockaddr_in *client_addr)
{
    dns_header_t header;
    char domain[MAX_DOMAIN_LENGTH];
    unsigned short qtype;
    unsigned char response[BUFFER_SIZE];
    int response_len;

    // 解析DNS查询
    if (parse_dns_query(buffer, len, &header, domain,&qtype) != 0)
    {
        print_debug_info(DEBUG_LEVEL1, "Failed to parse DNS query\n");
        return -1;
    }

    print_debug_info(DEBUG_LEVEL1, "Query for domain: %s\n", domain);

    if (qtype == 28) { // AAAA查询
        print_debug_info(DEBUG_LEVEL1, "AAAA query for %s - returning DOMAIN\n", domain);
        int response_len = create_dns_response(response, &header, domain, NULL, 1);
        if (response_len > 0) {
            sendto(g_server_socket, (char *)response, response_len, 0,
                   (struct sockaddr *)client_addr, sizeof(*client_addr));
        }
        return 0;
    }
    if (qtype != 1) { // 不是A记录查询
        print_debug_info(DEBUG_LEVEL2, "Unsupported query type: %d\n", qtype);
        int response_len = create_dns_response(response, &header, domain, NULL, 1);
        if (response_len > 0) {
            sendto(g_server_socket, (char *)response, response_len, 0,
                   (struct sockaddr *)client_addr, sizeof(*client_addr));
        }
        return 0;
    }
    // 1. 首先检查缓存
    if (lookup_dns_cache(domain, response, &response_len) == 0)
    {
        // 缓存命中，修改响应ID并发送
        dns_header_t *response_header = (dns_header_t *)response;
        response_header->id = header.id;  // 使用原始查询ID
        
        int sent = sendto(g_server_socket, (char *)response, response_len, 0,
                         (struct sockaddr *)client_addr, sizeof(*client_addr));
        
        if (sent > 0) {
            print_debug_info(DEBUG_LEVEL1, "Cache hit: sent response for %s\n", domain);
        }
        return 0;
    }

    // 在域名表中查找
    char *ip = NULL;
    for (int i = 0; i < g_domain_table.count; i++)
    {
        if (strcmp(g_domain_table.records[i].domain, domain) == 0)
        {
            ip = g_domain_table.records[i].ip;
            break;
        }
    }

    if (ip != NULL)
    {
        // 找到本地记录
        if (strcmp(ip, "0.0.0.0") == 0)
        {
            // 拦截域名，返回域名不存在错误
            print_debug_info(DEBUG_LEVEL1, "Blocked domain: %s\n", domain);
            int response_len = create_dns_response(response, &header, domain, NULL, 1);
            if (response_len > 0)
            {
                sendto(g_server_socket, (char *)response, response_len, 0,
                       (struct sockaddr *)client_addr, sizeof(*client_addr));
            }
        }
        else
        {
            // 返回本地IP地址
            print_debug_info(DEBUG_LEVEL1, "Local resolution: %s -> %s\n", domain, ip);
            int response_len = create_dns_response(response, &header, domain, ip, 0);
            if (response_len > 0)
            {
                sendto(g_server_socket, (char *)response, response_len, 0,
                       (struct sockaddr *)client_addr, sizeof(*client_addr));
            }
        }
    }
    else
    {
        // 未找到本地记录，转发到外部DNS服务器
        print_debug_info(DEBUG_LEVEL1, "Forwarding query for %s to external DNS\n", domain);

        // 添加ID映射
        unsigned short new_id = add_id_mapping(ntohs_custom(header.id), client_addr, domain);

        print_debug_info(DEBUG_LEVEL2, "add %s to id_mapping\n", domain);

        if (new_id == 0)
        {
            print_debug_info(DEBUG_LEVEL1, "Failed to add ID mapping\n");
            return -1;
        }

        // 转发查询
        forward_to_dns_server(buffer, len, new_id);
    }

    return 0;
}

// 转发查询到外部DNS服务器
int forward_to_dns_server(const unsigned char *buffer, int len,
                          unsigned short new_id)
{
    unsigned char forward_buffer[BUFFER_SIZE];

    // 复制原始查询
    memcpy(forward_buffer, buffer, len);

    // 修改查询ID
    dns_header_t *header = (dns_header_t *)forward_buffer;
    header->id = htons_custom(new_id);

    // 发送到外部DNS服务器
    int sent = sendto(g_dns_socket, (char *)forward_buffer, len, 0,
                      (struct sockaddr *)&g_dns_server_addr, sizeof(g_dns_server_addr));

    if (sent == SOCKET_ERROR)
    {
        print_debug_info(DEBUG_LEVEL1, "Failed to forward query to DNS server\n");
        return -1;
    }

    print_debug_info(DEBUG_LEVEL2, "Forwarded query with new ID: %d\n", new_id);
    return 0;
}

// 处理从外部DNS服务器返回的响应
int handle_dns_response(const unsigned char *buffer, int len)
{
    dns_header_t *header = (dns_header_t *)buffer;
    unsigned short response_id = ntohs_custom(header->id);

    // 查找对应的ID映射
    pending_query_t *query = find_id_mapping(response_id);
    if (query == NULL)
    {
        print_debug_info(DEBUG_LEVEL1, "No mapping found for response ID: %d\n", response_id);
        return -1;
    }

    print_debug_info(DEBUG_LEVEL2, "Found mapping for ID %d -> %d\n",
                     response_id, query->original_id);

    // 修改响应ID为原始ID
    unsigned char response[BUFFER_SIZE];
    memcpy(response, buffer, len);
    dns_header_t *response_header = (dns_header_t *)response;
    response_header->id = htons_custom(query->original_id);

    int ttl = extract_ttl_from_response(buffer, len);
    if (ttl <= 0) ttl = DEFAULT_CACHE_TTL;  // 使用默认TTL
    
    cache_dns_response(query->domain, response, len, ttl);

    // 发送响应给客户端
    int sent = sendto(g_server_socket, (char *)response, len, 0,
                      (struct sockaddr *)&query->client_addr, sizeof(query->client_addr));

    if (sent == SOCKET_ERROR)
    {
        print_debug_info(DEBUG_LEVEL1, "Failed to send response to client\n");
    }
    else
    {
        print_debug_info(DEBUG_LEVEL1, "Sent response for %s to client\n", query->domain);
    }

    // 移除ID映射
    remove_id_mapping(response_id);

    return 0;
}


// 清理过期的查询
void cleanup_dns_server()
{
    // 先清理线程池
    cleanup_thread_pool();
    
    if (g_server_socket != INVALID_SOCKET)
    {
        closesocket(g_server_socket);
        g_server_socket = INVALID_SOCKET;
    }

    if (g_dns_socket != INVALID_SOCKET)
    {
        closesocket(g_dns_socket);
        g_dns_socket = INVALID_SOCKET;
    }

    cleanup_dns_cache();  // 清理缓存
    cleanup_id_mapping();
    WSACleanup();

    print_debug_info(DEBUG_LEVEL1, "DNS server cleaned up\n");
}