#include "thread_pool.h"
#include "dns_server.h"
#include "dns_utils.h"
#include "dns_cache.h"

// 全局线程池变量定义
thread_pool_t g_thread_pool;

// 初始化线程池
int init_thread_pool() {
    memset(&g_thread_pool, 0, sizeof(thread_pool_t));
    
    // 初始化队列
    g_thread_pool.queue_front = 0;
    g_thread_pool.queue_rear = 0;
    g_thread_pool.queue_count = 0;
    g_thread_pool.shutdown = 0;
    
    // 初始化同步对象
    InitializeCriticalSection(&g_thread_pool.queue_mutex);
    g_thread_pool.queue_not_empty = CreateSemaphore(NULL, 0, TASK_QUEUE_SIZE, NULL);
    g_thread_pool.queue_not_full = CreateSemaphore(NULL, TASK_QUEUE_SIZE, TASK_QUEUE_SIZE, NULL);
    
    if (!g_thread_pool.queue_not_empty || !g_thread_pool.queue_not_full) {
        print_debug_info(DEBUG_NONE, "Failed to create semaphores\n");
        return -1;
    }
    
    // 创建工作线程
    for (int i = 0; i < THREAD_POOL_SIZE; i++) {
        g_thread_pool.threads[i] = (HANDLE)_beginthreadex(
            NULL, 0, worker_thread, (void*)(intptr_t)i, 0, NULL);
        
        if (!g_thread_pool.threads[i]) {
            print_debug_info(DEBUG_NONE, "Failed to create worker thread %d\n", i);
            cleanup_thread_pool();
            return -1;
        }
    }
    
    print_debug_info(DEBUG_LEVEL1, "Thread pool initialized with %d threads\n", THREAD_POOL_SIZE);
    return 0;
}

// 清理线程池
void cleanup_thread_pool() {
    print_debug_info(DEBUG_LEVEL1, "Shutting down thread pool...\n");
    
    // 设置关闭标志
    g_thread_pool.shutdown = 1;
    
    // 唤醒所有等待的线程
    for (int i = 0; i < THREAD_POOL_SIZE; i++) {
        ReleaseSemaphore(g_thread_pool.queue_not_empty, 1, NULL);
    }
    
    // 等待所有线程结束
    WaitForMultipleObjects(THREAD_POOL_SIZE, g_thread_pool.threads, TRUE, 5000);
    
    // 关闭线程句柄
    for (int i = 0; i < THREAD_POOL_SIZE; i++) {
        if (g_thread_pool.threads[i]) {
            CloseHandle(g_thread_pool.threads[i]);
        }
    }
    
    // 清理同步对象
    DeleteCriticalSection(&g_thread_pool.queue_mutex);
    if (g_thread_pool.queue_not_empty) CloseHandle(g_thread_pool.queue_not_empty);
    if (g_thread_pool.queue_not_full) CloseHandle(g_thread_pool.queue_not_full);
    
    print_debug_info(DEBUG_LEVEL1, "Thread pool shutdown completed\n");
}

// 提交任务到线程池
int submit_task(task_type_t type, const unsigned char* buffer, int len, const struct sockaddr_in* client_addr) {
    if (g_thread_pool.shutdown) {
        return -1;
    }
    
    task_t task;
    task.type = type;
    task.buffer_len = len;
    task.timestamp = time(NULL);
    
    if (buffer && len > 0) {
        memcpy(task.buffer, buffer, len);
    }
    
    if (client_addr) {
        task.client_addr = *client_addr;
    }
    
    return enqueue_task(&task);
}

// 工作线程函数
unsigned __stdcall worker_thread(void* arg) {
    int thread_id = (int)(intptr_t)arg;
    task_t task;
    
    print_debug_info(DEBUG_LEVEL2, "Worker thread %d started\n", thread_id);
    
    while (!g_thread_pool.shutdown) {
        // 等待任务
        if (WaitForSingleObject(g_thread_pool.queue_not_empty, 1000) == WAIT_OBJECT_0) {
            if (g_thread_pool.shutdown) break;
            
            // 取出任务
            if (dequeue_task(&task) == 0) {
                // 处理任务
                switch (task.type) {
                    case TASK_DNS_QUERY:
                        handle_dns_query(task.buffer, task.buffer_len, &task.client_addr);
                        break;
                    case TASK_DNS_RESPONSE:
                        handle_dns_response(task.buffer, task.buffer_len);
                        break;
                    case TASK_CLEANUP:
                        //cleanup_expired_queries();
                        cleanup_expired_cache();
                        break;
                }
                
                print_debug_info(DEBUG_LEVEL2, "Thread %d processed task type %d\n", thread_id, task.type);
            }
        }
    }
    
    print_debug_info(DEBUG_LEVEL2, "Worker thread %d stopped\n", thread_id);
    return 0;
}

// 入队任务
int enqueue_task(const task_t* task) {
    // 等待队列有空间
    if (WaitForSingleObject(g_thread_pool.queue_not_full, 100) != WAIT_OBJECT_0) {
        print_debug_info(DEBUG_LEVEL1, "Task queue is full, dropping task\n");
        return -1;
    }
    
    EnterCriticalSection(&g_thread_pool.queue_mutex);
    
    // 添加任务到队列
    g_thread_pool.task_queue[g_thread_pool.queue_rear] = *task;
    g_thread_pool.queue_rear = (g_thread_pool.queue_rear + 1) % TASK_QUEUE_SIZE;
    g_thread_pool.queue_count++;
    
    LeaveCriticalSection(&g_thread_pool.queue_mutex);
    
    // 通知有新任务
    ReleaseSemaphore(g_thread_pool.queue_not_empty, 1, NULL);
    
    return 0;
}

// 出队任务
int dequeue_task(task_t* task) {
    EnterCriticalSection(&g_thread_pool.queue_mutex);
    
    if (g_thread_pool.queue_count == 0) {
        LeaveCriticalSection(&g_thread_pool.queue_mutex);
        return -1;
    }
    
    // 取出任务
    *task = g_thread_pool.task_queue[g_thread_pool.queue_front];
    g_thread_pool.queue_front = (g_thread_pool.queue_front + 1) % TASK_QUEUE_SIZE;
    g_thread_pool.queue_count--;
    
    LeaveCriticalSection(&g_thread_pool.queue_mutex);
    
    // 通知队列有空间
    ReleaseSemaphore(g_thread_pool.queue_not_full, 1, NULL);
    
    return 0;
}