#include "dns_utils.h"
#include <stdarg.h>

// 解析DNS查询包
int parse_dns_query(const unsigned char *buffer, int len,
                    dns_header_t *header, char *domain,unsigned short* qtype)
{

    if (len < sizeof(dns_header_t))
    {
        return -1;
    }

    // 解析DNS头部
    memcpy(header, buffer, sizeof(dns_header_t));

    // 转换字节序
    // header->id = ntohs_custom(header->id);让其保持网络字节序
    header->flags = ntohs_custom(header->flags);
    header->qdcount = ntohs_custom(header->qdcount);
    header->ancount = ntohs_custom(header->ancount);
    header->nscount = ntohs_custom(header->nscount);
    header->arcount = ntohs_custom(header->arcount);

    // 检查是否为查询请求
    if ((header->flags & 0x8000) != 0)//判断QR是否为0
    {
        return -1; // 不是查询请求
    }

    if (header->qdcount != 1)
    {
        return -1; // 只支持单个查询
    }

    // 解析域名
    const unsigned char *ptr = buffer + sizeof(dns_header_t);
    int domain_len = 0;

    while (*ptr != 0 && ptr < buffer + len)
    {
        int label_len = *ptr++;

        if (label_len > 63)
        {
            return -1; // 标签长度过长
        }

        if (domain_len + label_len + 1 >= MAX_DOMAIN_LENGTH)
        {
            return -1; // 域名过长
        }

        if (domain_len > 0)
        {
            domain[domain_len++] = '.';
        }

        memcpy(domain + domain_len, ptr, label_len);
        domain_len += label_len;
        ptr += label_len;
    }

    domain[domain_len] = '\0';
     // 解析查询类型和类别
     if (ptr + 4 > buffer + len) {
        return -1; // 缓冲区不足
    }
    
    ptr++; // 跳过域名结束符
    *qtype = ntohs_custom(*((unsigned short *)ptr));
    ptr += 2;
    unsigned short qclass = ntohs_custom(*((unsigned short *)ptr));
    
    if (qclass != 1) { // 只支持IN类
        return -1;
    }

    return 0;
}

// 创建DNS响应包
int create_dns_response(unsigned char *buffer, const dns_header_t *header,
                        const char *domain, const char *ip, int is_error)
{

    unsigned char *ptr = buffer;

    // 构建DNS头部
    dns_header_t response_header = *header;
    response_header.flags = htons_custom(0x8180); // 标准查询响应 QR=RD=RA=1
    response_header.qdcount = htons_custom(1);

    if (is_error)
    {
        // 域名不存在错误
        response_header.flags = htons_custom(0x8183); // NXDOMAIN  RCODE=0011
        response_header.ancount = htons_custom(0);
    }
    else
    {
        response_header.ancount = htons_custom(1);
    }

    response_header.nscount = htons_custom(0);
    response_header.arcount = htons_custom(0);

    memcpy(ptr, &response_header, sizeof(dns_header_t));
    ptr += sizeof(dns_header_t);

    // 编码域名
    const char *domain_ptr = domain;
    while (*domain_ptr)
    {
        const char *dot = strchr(domain_ptr, '.');
        int label_len = dot ? (dot - domain_ptr) : strlen(domain_ptr);

        *ptr++ = (unsigned char)label_len;
        memcpy(ptr, domain_ptr, label_len);
        ptr += label_len;

        if (dot)
        {
            domain_ptr = dot + 1;
        }
        else
        {
            break;
        }
    }
    *ptr++ = 0; // 域名结束标志

    // 查询类型和类
    *((unsigned short *)ptr) = htons_custom(1); // A记录
    ptr += 2;
    *((unsigned short *)ptr) = htons_custom(1); // IN类
    ptr += 2;

    // 如果不是错误响应，添加应答记录
    if (!is_error && ip)
    {
        // 应答记录的域名指针（指向查询部分的域名）
        *((unsigned short *)ptr) = htons_custom(0xC00C); // 压缩指针
        ptr += 2;

        // 记录类型和类
        *((unsigned short *)ptr) = htons_custom(1); // A记录
        ptr += 2;
        *((unsigned short *)ptr) = htons_custom(1); // IN类
        ptr += 2;

        // TTL
        *((unsigned int *)ptr) = htonl_custom(300); // 5分钟
        ptr += 4;

        // 数据长度
        *((unsigned short *)ptr) = htons_custom(4); // IPv4地址长度
        ptr += 2;

        // IP地址
        unsigned int ip_addr = inet_addr(ip);
        memcpy(ptr, &ip_addr, 4);
        ptr += 4;
    }

    return ptr - buffer;
}

// 打印调试信息
void print_debug_info(int level, const char *format, ...)
{
    if (level > g_config.debug_level)
    {
        return;
    }

    char *timestamp = get_timestamp();
    printf("[%s] ", timestamp);
    free(timestamp);

    va_list args;
    va_start(args, format);
    vprintf(format, args);
    va_end(args);

    fflush(stdout);
}

// 获取当前时间戳字符串
char *get_timestamp()
{
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);

    char *timestamp = (char *)malloc(20);
    if (timestamp)
    {
        strftime(timestamp, 20, "%Y-%m-%d %H:%M:%S", tm_info);
    }

    return timestamp;
}
// 解析DNS响应获取IP地址
char *parse_dns_response_ip(const unsigned char *buffer, int len)
{
    if (len < sizeof(dns_header_t))
    {
        return NULL;
    }

    dns_header_t header;
    memcpy(&header, buffer, sizeof(header));

    // 转换字节序
    header.ancount = ntohs_custom(header.ancount);

    if (header.ancount == 0)
    {
        return NULL; // 没有应答记录
    }

    // 跳过查询部分
    const unsigned char *ptr = buffer + sizeof(dns_header_t);

    // 跳过域名
    while (*ptr != 0 && ptr < buffer + len)
    {
        ptr += *ptr + 1;
    }
    ptr += 1; // 跳过结束标志
    ptr += 4; // 跳过类型和类

    // 解析应答记录
    for (int i = 0; i < header.ancount && ptr < buffer + len; i++)
    {
        // 跳过名称（通常是占2个字节的压缩指针）
        if ((*ptr & 0xC0) == 0xC0)
        {
            ptr += 2;
        }
        else
        {
            while (*ptr != 0 && ptr < buffer + len)
            {
                ptr += *ptr + 1;
            }
            ptr++;
        }

        // 检查记录类型
        unsigned short type = ntohs_custom(*((unsigned short *)ptr));
        ptr += 2;
        ptr += 2; // 跳过类
        ptr += 4; // 跳过TTL

        unsigned short data_len = ntohs_custom(*((unsigned short *)ptr));
        ptr += 2;

        if (type == 1 && data_len == 4)
        { // A记录
            char *ip = (char *)malloc(16);
            if (ip)
            {
                sprintf(ip, "%d.%d.%d.%d", ptr[0], ptr[1], ptr[2], ptr[3]);
                return ip;
            }
        }

        ptr += data_len;
    }

    return NULL;
0}

// 创建DNS查询包
int create_dns_query(unsigned char *buffer, const char *domain)
{
    unsigned char *ptr = buffer;

    // DNS头部
    dns_header_t header;
    memset(&header, 0, sizeof(header));
    header.id = htons_custom(rand() % 65536);
    header.flags = htons_custom(0x0100); // 标准查询,RD=1
    header.qdcount = htons_custom(1);
    header.ancount = htons_custom(0);
    header.nscount = htons_custom(0);
    header.arcount = htons_custom(0);

    memcpy(ptr, &header, sizeof(header));
    ptr += sizeof(header);

    // 编码域名
    const char *domain_ptr = domain;
    while (*domain_ptr)
    {
        const char *dot = strchr(domain_ptr, '.');
        int label_len = dot ? (dot - domain_ptr) : strlen(domain_ptr);

        *ptr++ = (unsigned char)label_len;
        memcpy(ptr, domain_ptr, label_len);
        ptr += label_len;

        if (dot)
        {
            domain_ptr = dot + 1;
        }
        else
        {
            break;
        }
    }
    *ptr++ = 0; // 域名结束标志

    // 查询类型和类
    *((unsigned short *)ptr) = htons_custom(1); // A记录
    ptr += 2;
    *((unsigned short *)ptr) = htons_custom(1); // IN类
    ptr += 2;

    return ptr - buffer;
}



// 从DNS响应中提取TTL值
int extract_ttl_from_response(const unsigned char* buffer, int len)
{
    if (len < sizeof(dns_header_t)) {
        return -1;
    }
    
    dns_header_t* header = (dns_header_t*)buffer;
    int answer_count = ntohs_custom(header->ancount);
    
    if (answer_count == 0) {
        return -1;
    }
    
    // 跳过DNS头部
    const unsigned char* ptr = buffer + sizeof(dns_header_t);
    const unsigned char* end = buffer + len;
    
    // 跳过查询部分
    int question_count = ntohs_custom(header->qdcount);
    for (int i = 0; i < question_count && ptr < end; i++) {
        // 跳过域名
        while (ptr < end && *ptr != 0) {
            if ((*ptr & 0xC0) == 0xC0) {
                ptr += 2;  // 压缩指针
                break;
            } else {
                ptr += *ptr + 1;
            }
        }
        if (ptr < end && *ptr == 0) ptr++;  // 跳过结束符
        ptr += 4;  // 跳过TYPE和CLASS
    }
    
    // 读取第一个答案记录的TTL
    if (ptr + 10 < end) {
        // 跳过NAME字段
        if ((*ptr & 0xC0) == 0xC0) {
            ptr += 2;  // 压缩指针
        } else {
            while (ptr < end && *ptr != 0) {
                ptr += *ptr + 1;
            }
            if (ptr < end) ptr++;  // 跳过结束符
        }
        
        // 跳过TYPE和CLASS
        ptr += 4;
        
        // 读取TTL（4字节，网络字节序）
        if (ptr + 4 <= end) {
            unsigned int ttl = (ptr[0] << 24) | (ptr[1] << 16) | (ptr[2] << 8) | ptr[3];
            return (int)ttl;
        }
    }
    
    return -1;
}
// 字节序转换函数
unsigned short htons_custom(unsigned short value)
{
#ifdef _WIN32
    return htons(value);
#else
    return ((value & 0xFF) << 8) | ((value >> 8) & 0xFF);
#endif
}

unsigned short ntohs_custom(unsigned short value)
{
#ifdef _WIN32
    return ntohs(value);
#else
    return ((value & 0xFF) << 8) | ((value >> 8) & 0xFF);
#endif
}

unsigned int htonl_custom(unsigned int value)
{
#ifdef _WIN32
    return htonl(value);
#else
    return ((value & 0xFF) << 24) |
           (((value >> 8) & 0xFF) << 16) |
           (((value >> 16) & 0xFF) << 8) |
           ((value >> 24) & 0xFF);
#endif
}
