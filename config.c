#include "config.h"

// 解析命令行参数
int parse_arguments(int argc, char *argv[])
{
    // 设置默认值
    g_config.debug_level = DEBUG_NONE;
    strcpy(g_config.dns_server, DEFAULT_DNS_SERVER);
    strcpy(g_config.config_file, DEFAULT_CONFIG_FILE);
    g_config.server_mode = 0; // 默认为本地查询模式

    // 解析命令行参数
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-d") == 0)
        {
            g_config.debug_level = DEBUG_LEVEL1;
        }
        else if (strcmp(argv[i], "-dd") == 0)
        {
            g_config.debug_level = DEBUG_LEVEL2;
        }
        else
        {
            // 第一个非选项参数是运行模式
            if (g_config.server_mode == 0 && (strcmp(argv[i], "0") == 0 || strcmp(argv[i], "1") == 0))
            {
                g_config.server_mode = atoi(argv[i]);
            }
            // 第二个非选项参数是DNS服务器IP
            else if (strcmp(g_config.dns_server, DEFAULT_DNS_SERVER) == 0)
            {
                strcpy(g_config.dns_server, argv[i]);
            }
            // 第三个非选项参数是配置文件名
            else if (strcmp(g_config.config_file, DEFAULT_CONFIG_FILE) == 0)
            {
                strcpy(g_config.config_file, argv[i]);
            }
        }
    }

    return 0;
}

// 加载域名表
int load_domain_table(const char *filename)
{
    FILE *file = fopen(filename, "r");
    if (!file)
    {
        printf("Error: Cannot open config file %s\n", filename);
        return -1;
    }

    g_domain_table.count = 0;
    char line[512];

    while (fgets(line, sizeof(line), file) && g_domain_table.count < MAX_DOMAINS)
    {
        // 移除换行符
        line[strcspn(line, "\r\n")] = 0;

        // 跳过空行和注释
        if (strlen(line) == 0 || line[0] == '#')
        {
            continue;
        }

        // 解析IP和域名 (格式: IP 域名)
        char ip[16], domain[MAX_DOMAIN_LENGTH];
        if (sscanf(line, "%15s %255s", ip, domain) == 2)
        {
            strcpy(g_domain_table.records[g_domain_table.count].ip, ip);
            strcpy(g_domain_table.records[g_domain_table.count].domain, domain);
            g_domain_table.count++;
        }
    }

    fclose(file);

    if (g_config.debug_level >= DEBUG_LEVEL1)
    {
        printf("Loaded %d domain records from %s\n", g_domain_table.count, filename);
    }

    return 0;
}

// 打印使用说明
void print_usage(const char *program_name)
{
    printf("DNS Relay Server\n");
    printf("Usage: %s [options] [mode] [dns_server] [config_file]\n", program_name);
    printf("\nOptions:\n");
    printf("  -d        Enable debug level 1\n");
    printf("  -dd       Enable debug level 2\n");
    printf("\nArguments:\n");
    printf("  mode         Running mode: 1=DNS server mode, 0=local query mode (default: 0)\n");
    printf("  dns_server   External DNS server IP (default: %s)\n", DEFAULT_DNS_SERVER);
    printf("  config_file  Domain configuration file (default: %s)\n", DEFAULT_CONFIG_FILE);
    printf("\nExamples:\n");
    printf("  %s 0                    # Local query mode\n", program_name);
    printf("  %s 1                    # DNS server mode\n", program_name);
    printf("  %s -d 1 8.8.8.8         # DNS server mode with debug\n", program_name);
    printf("  %s 0 8.8.8.8 domains.txt # Local query mode with custom settings\n", program_name);
}