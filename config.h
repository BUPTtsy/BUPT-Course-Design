#ifndef CONFIG_H
#define CONFIG_H

#include "global.h"

// 函数声明
int parse_arguments(int argc, char* argv[]);
int load_domain_table(const char* filename);
void print_usage(const char* program_name);

#endif // CONFIG_H

