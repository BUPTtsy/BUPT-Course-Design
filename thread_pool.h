#ifndef THREAD_POOL_H
#define THREAD_POOL_H

#include "global.h"

// 线程池函数声明
int init_thread_pool();
void cleanup_thread_pool();
int submit_task(task_type_t type, const unsigned char* buffer, int len, const struct sockaddr_in* client_addr);
unsigned __stdcall worker_thread(void* arg);
int enqueue_task(const task_t* task);
int dequeue_task(task_t* task);

#endif // THREAD_POOL_H