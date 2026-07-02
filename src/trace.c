#include "global.h"
#include "trace.h"

// 全局日志文件指针：分别对应服务端和客户端的绝对路径日志
FILE *server_event_trace = NULL;
FILE *client_event_trace = NULL;

/*
功能：获取当前时间（微秒级）
返回：当前时间戳（秒*1e6 + 微秒）
*/
long getCurrentTime(){      
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000000 + tv.tv_usec;
}

/*
功能：根据主机名获取对应的绝对路径日志文件句柄
返回：服务端->/vagrant/tju_tcp/test/server.event.trace；客户端->/vagrant/tju_tcp/test/client.event.trace
*/
FILE* getEventtrace(){    
    char hostname[8];
    gethostname(hostname, 8);

    // 按主机名返回对应绝对路径的日志文件指针
    if (strcmp(hostname, "server") == 0) {
        return server_event_trace;
    } else if (strcmp(hostname, "client") == 0) {
        return client_event_trace;
    } else {
        fprintf(stderr, "event跟踪函数: getEventtrace 获取hostname失败（当前hostname：%s）\n", hostname);
        exit(-1);
    }
}

/*
功能：初始化日志模块
说明：创建并打开服务端/客户端的绝对路径日志文件，设置全缓冲
*/
void init_trace() {
    char hostname[8];
    gethostname(hostname, 8);

    // -------------------------- 服务端日志初始化（固定绝对路径）--------------------------
    if (strcmp(hostname, "server") == 0) {
        const char *server_log_path = "/vagrant/tju_tcp/test/server.event.trace";
        server_event_trace = fopen(server_log_path, "w");
        if (!server_event_trace) {
            perror("event跟踪函数: init_trace 打开服务端日志失败（路径：/vagrant/tju_tcp/test/server.event.trace）");
            exit(EXIT_FAILURE);
        }
        // 设置全缓冲（避免实时写入，降低IO开销）
        if (setvbuf(server_event_trace, NULL, _IOFBF, BUFSIZ) != 0) {
            perror("event跟踪函数: init_trace 设置服务端日志缓冲失败");
        }
    }

    // -------------------------- 客户端日志初始化（固定绝对路径）--------------------------
    else if (strcmp(hostname, "client") == 0) {
        const char *client_log_path = "/vagrant/tju_tcp/test/client.event.trace";
        client_event_trace = fopen(client_log_path, "w");
        if (!client_event_trace) {
            perror("event跟踪函数: init_trace 打开客户端日志失败（路径：/vagrant/tju_tcp/test/client.event.trace）");
            exit(EXIT_FAILURE);
        }
        // 设置全缓冲（与服务端保持一致的IO策略）
        if (setvbuf(client_event_trace, NULL, _IOFBF, BUFSIZ) != 0) {
            perror("event跟踪函数: init_trace 设置客户端日志缓冲失败");
        }
    }

    // 非法主机名处理
    else {
        fprintf(stderr, "event跟踪函数: init_trace 获取hostname失败（当前hostname：%s，仅支持server/client）\n", hostname);
        exit(EXIT_FAILURE);
    }
}

/**
 * @brief 手动刷新对应主机的日志缓冲区到磁盘（确保缓冲数据不丢失）
 */
void flush_trace(void) {
    char hostname[8];
    gethostname(hostname, 8);

    if (strcmp(hostname, "server") == 0 && server_event_trace) {
        fflush(server_event_trace);
    } else if (strcmp(hostname, "client") == 0 && client_event_trace) {
        fflush(client_event_trace);
    }
}

/*
功能：关闭日志模块
说明：先刷新缓冲，再关闭对应主机的绝对路径日志文件，避免内存泄漏
*/
void close_trace() {
    char hostname[8];
    gethostname(hostname, 8);

    // 刷新缓冲（确保最后一批日志写入磁盘）
    flush_trace();

    // 关闭对应主机的日志文件
    if (strcmp(hostname, "server") == 0 && server_event_trace) {
        fclose(server_event_trace);
        server_event_trace = NULL; // 置空避免野指针
    } else if (strcmp(hostname, "client") == 0 && client_event_trace) {
        fclose(client_event_trace);
        client_event_trace = NULL; // 置空避免野指针
    }
}