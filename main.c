#include "global.h"
#include <windows.h>
#include <process.h>
#include "dns_server.h"
#include "config.h"
#include "dns_utils.h"
#include "id_mapping.h"
#include "dns_cache.h"
#include "thread_pool.h"
#include <signal.h>
#pragma comment(lib, "Ws2_32.lib")
// 全局变量定义
volatile int g_server_running = 1;
HANDLE g_dns_thread = NULL;
config_t g_config;
domain_table_t g_domain_table;
id_mapping_table_t g_id_mapping;
SOCKET g_server_socket = INVALID_SOCKET;
SOCKET g_dns_socket = INVALID_SOCKET;
struct sockaddr_in g_dns_server_addr;

// 程序运行标志
volatile int g_running = 1;

unsigned __stdcall dns_server_thread(void *arg)
{
    print_debug_info(DEBUG_LEVEL1, "DNS server thread started\n");

    // 启动DNS服务器
    start_dns_server();

    print_debug_info(DEBUG_LEVEL1, "DNS server thread stopped\n");
    return 0;
}
// 清理资源
void cleanup_resources()
{
    print_debug_info(DEBUG_LEVEL1, "Cleaning up resources...\n");

    // 清理DNS服务器
    cleanup_dns_server();

    // 清理ID映射表
    cleanup_id_mapping();

    print_debug_info(DEBUG_LEVEL1, "Cleanup completed\n");
}

// 信号处理函数
// 信号处理函数 - 添加缓存统计
void signal_handler(int signal)
{
    switch (signal)
    {
    case SIGINT:
        print_debug_info(DEBUG_NONE, "\nReceived SIGINT, shutting down gracefully...\n");
        
        // 显示缓存统计
        if (g_config.debug_level >= DEBUG_LEVEL2) {
            print_cache_stats();
        }
        g_running = 0;
        break;
    case SIGTERM:
        print_debug_info(DEBUG_NONE, "\nReceived SIGTERM, shutting down gracefully...\n");
        g_running = 0;
        break;
    default:
        print_debug_info(DEBUG_LEVEL1, "Received signal %d\n", signal);
        break;
    }
}

// 查询外部DNS服务器
char *query_external_dns(const char *domain)
{
    // 创建DNS查询包
    unsigned char query_buffer[BUFFER_SIZE];
    int query_len = create_dns_query(query_buffer, domain);

    if (query_len <= 0)
    {
        return NULL;
    }

    // 发送查询到外部DNS服务器
    int bytes_sent = sendto(g_dns_socket, (char *)query_buffer, query_len, 0,
                            (struct sockaddr *)&g_dns_server_addr, sizeof(g_dns_server_addr));

    if (bytes_sent <= 0)
    {
        return NULL;
    }

    // 等待响应
    unsigned char response_buffer[BUFFER_SIZE];
    struct timeval timeout;
    timeout.tv_sec = 5; // 5秒超时
    timeout.tv_usec = 0;

    fd_set read_fds;
    FD_ZERO(&read_fds);
    FD_SET(g_dns_socket, &read_fds);

    int activity = select(0, &read_fds, NULL, NULL, &timeout);

    if (activity > 0 && FD_ISSET(g_dns_socket, &read_fds))
    {
        int response_len = recvfrom(g_dns_socket, (char *)response_buffer, BUFFER_SIZE, 0, NULL, NULL);

        if (response_len > 0)
        {
            // 解析DNS响应获取IP地址
            return parse_dns_response_ip(response_buffer, response_len);
        }
    }

    return NULL;
}
// 交互式域名查询函数
void query_domain_interactive(const char *domain)
{
    printf("Querying domain: %s\n", domain);

    // 在本地域名表中查找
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
        if (strcmp(ip, "0.0.0.0") == 0)
        {
            // 域名被屏蔽
            printf("Result: This website has been blocked\n");
        }
        else
        {
            // 返回本地IP地址
            printf("Result: %s \n", ip);
        }
    }
    else
    {
        // 转发到外部DNS服务器查询
        printf("Local record not found, querying external DNS server......\n");
        char *external_ip = query_external_dns(domain);
        if (external_ip != NULL)
        {
            printf("Result: %s (external query)\n", external_ip);
            free(external_ip);
        }
        else
        {
            printf("Result: Query failed, domain does not exist or network error\n");
        }
    }
}
// 主函数
int main(int argc, char *argv[])
{
    int result = 0;

    printf("DNS Relay Server Starting...\n");

    // 注册信号处理函数
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // 解析命令行参数
    if (parse_arguments(argc, argv) != 0)
    {
        print_usage(argv[0]);
        return 1;
    }

    // 显示配置信息
    printf("Configuration:\n");
    printf("  Running Mode: %s\n", g_config.server_mode ? "DNS Server" : "Local Query");
    printf("  Debug Level: %d\n", g_config.debug_level);
    printf("  DNS Server: %s\n", g_config.dns_server);
    printf("  Config File: %s\n", g_config.config_file);
    printf("\n");

    // 加载域名配置表
    print_debug_info(DEBUG_LEVEL1, "Loading domain table from %s...\n", g_config.config_file);
    if (load_domain_table(g_config.config_file) != 0)
    {
        printf("Failed to load domain table from %s\n", g_config.config_file);
        return 1;
    }

    // 根据模式选择不同的执行路径
    if (g_config.server_mode == 1)
    {
        // DNS服务器模式
        printf("Starting in DNS Server Mode...\n");

        // 初始化DNS服务器
        print_debug_info(DEBUG_LEVEL1, "Initializing DNS server...\n");
        if (init_dns_server() != 0)
        {
            printf("Failed to initialize DNS server\n");
            cleanup_resources();
            return 1;
        }

        printf("DNS Relay Server started successfully\n");
        printf("Press Ctrl+C to stop the server\n\n");

        // 直接在主线程中运行DNS服务器（避免线程冲突）
        start_dns_server();
    }
    else
    {
        // 本地查询模式
        printf("Starting in Local Query Mode...\n");

        // 初始化DNS套接字（用于外部查询）
        if (init_dns_server() != 0)
        {
            printf("Failed to initialize DNS client\n");
            cleanup_resources();
            return 1;
        }

        printf("DNS Query Client started successfully\n\n");

        // 交互式域名查询循环
        while (g_running)
        {
            char domain[MAX_DOMAIN_LENGTH];
            printf("Please enter the domain name to query (type 'quit' or 'exit' to exit): ");

            if (fgets(domain, sizeof(domain), stdin) == NULL)
            {
                break;
            }

            // 移除换行符
            domain[strcspn(domain, "\r\n")] = 0;

            // 检查退出命令
            if (strcmp(domain, "quit") == 0 || strcmp(domain, "exit") == 0)
            {
                printf("Program exiting\n");
                break;
            }

            // 跳过空输入
            if (strlen(domain) == 0)
            {
                continue;
            }

            // 执行域名查询
            query_domain_interactive(domain);
            printf("\n");
        }
    }

    // 清理资源
    cleanup_resources();

    printf("DNS Relay Server stopped\n");
    return 0;
}