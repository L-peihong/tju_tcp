#include "tju_tcp.h"
#include "trace.h"
#include "timer.h"
#include "syn.h"
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>
#include <arpa/inet.h>

/* 辅助函数：获取当前时间（毫秒） */
static unsigned long get_current_ms() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/*
功能：创建TCP socket
返回：初始化后的tju_tcp_t结构体指针
说明：初始化socket状态（CLOSED）、发送/接收缓冲区、窗口参数、同步锁等
*/
tju_tcp_t* tju_socket(){
    // 初始化event trace
    init_trace();

    // 确定超时处理函数
    signal(SIGALRM, timeout_handler);

    tju_tcp_t* sock = (tju_tcp_t*)malloc(sizeof(tju_tcp_t));
    if (!sock) {
        perror("malloc sock failed");
        exit(-1);
    }
    sock->state = CLOSED;
    
    // 初始化发送缓冲区及锁
    if (pthread_mutex_init(&(sock->send_lock), NULL) != 0) {
        perror("pthread_mutex_init send_lock failed");
        free(sock);
        exit(-1);
    }
    sock->sending_buf = (char *)malloc(MAX_SOCK_BUF_SIZE);
    if (!sock->sending_buf) {
        perror("malloc sending_buf failed");
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    sock->sending_len = 0;
    sock->have_send_len = 0;

    // 初始化接收缓冲区及锁
    if (pthread_mutex_init(&(sock->recv_lock), NULL) != 0) {
        perror("pthread_mutex_init recv_lock failed");
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    sock->received_buf = (char *)malloc(MAX_SOCK_BUF_SIZE);
    if (!sock->received_buf) {
        perror("malloc received_buf failed");
        pthread_mutex_destroy(&sock->recv_lock);
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    sock->received_len = 0;

    // 初始化条件变量（用于recv阻塞）
    if (pthread_cond_init(&sock->wait_cond, NULL) != 0) {
        perror("pthread_cond_init wait_cond failed");
        free(sock->received_buf);
        pthread_mutex_destroy(&sock->recv_lock);
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }

    // 初始化发送窗口（拥塞控制、RTT等参数）
    sock->window.wnd_send = (sender_window_t*)malloc(sizeof(sender_window_t));
    if (!sock->window.wnd_send) {
        perror("malloc wnd_send failed");
        pthread_cond_destroy(&sock->wait_cond);
        free(sock->received_buf);
        pthread_mutex_destroy(&sock->recv_lock);
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    sock->window.wnd_send->window_size = MAX_DLEN;    // 1 个MSS
    sock->window.wnd_send->ack_cnt = 0;
    sock->window.wnd_send->base = 1;
    sock->window.wnd_send->nextseq = 1;
    sock->window.wnd_send->same_ack_cnt = 0;
    sock->window.wnd_send->estmated_rtt = TCP_RTO_MIN;
    sock->window.wnd_send->dev_rtt = 0;
    sock->window.wnd_send->is_estimating_rtt = FALSE;
    sock->window.wnd_send->rtt_expect_ack = 0;
    sock->window.wnd_send->timeout.it_value.tv_sec = 0;
    sock->window.wnd_send->timeout.it_value.tv_usec = 500000;// 初始RTO 500ms
    sock->window.wnd_send->timeout.it_interval.tv_sec = 0;
    sock->window.wnd_send->timeout.it_interval.tv_usec = 0;
    sock->window.wnd_send->rwnd = MAX_RWINDOW_SIZE;
    sock->window.wnd_send->window_status = SLOW_START;
    sock->window.wnd_send->cwnd = MAX_DLEN;
    sock->window.wnd_send->ssthresh = MAX_SWINDOW_SIZE >> 1;

    // 初始化接收窗口
    sock->window.wnd_recv = (receiver_window_t *)malloc(sizeof(receiver_window_t));
    if (!sock->window.wnd_recv) {
        perror("malloc wnd_recv failed");
        free(sock->window.wnd_send);
        pthread_cond_destroy(&sock->wait_cond);
        free(sock->received_buf);
        pthread_mutex_destroy(&sock->recv_lock);
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    sock->window.wnd_recv->remain_size = MAX_RWINDOW_SIZE;
    sock->window.wnd_recv->recv_buf = (char *)malloc(MAX_RWINDOW_SIZE);
    if (!sock->window.wnd_recv->recv_buf) {
        perror("malloc wnd_recv->recv_buf failed");
        free(sock->window.wnd_recv);
        free(sock->window.wnd_send);
        pthread_cond_destroy(&sock->wait_cond);
        free(sock->received_buf);
        pthread_mutex_destroy(&sock->recv_lock);
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    sock->window.wnd_recv->mark = (uint8_t *)malloc(MAX_RWINDOW_SIZE);
    if (!sock->window.wnd_recv->mark) {
        perror("malloc wnd_recv->mark failed");
        free(sock->window.wnd_recv->recv_buf);
        free(sock->window.wnd_recv);
        free(sock->window.wnd_send);
        pthread_cond_destroy(&sock->wait_cond);
        free(sock->received_buf);
        pthread_mutex_destroy(&sock->recv_lock);
        free(sock->sending_buf);
        pthread_mutex_destroy(&sock->send_lock);
        free(sock);
        exit(-1);
    }
    memset(sock->window.wnd_recv->mark, 0, MAX_RWINDOW_SIZE);
    sock->window.wnd_recv->expect_seq = 1;

    sock->is_retransing = FALSE;
    sock->packet_FIN = NULL;

    return sock;
}

/*
功能：绑定socket到指定地址
参数：sock - 目标socket；bind_addr - 要绑定的IP和端口
返回：0（成功）
*/
int tju_bind(tju_tcp_t* sock, tju_sock_addr bind_addr){
    sock->bind_addr = bind_addr;
    return 0;
}

/*
功能：将socket设为监听状态
参数：sock - 目标socket
返回：0（成功）
说明：初始化半连接/全连接队列，将socket加入监听哈希表，状态转为LISTEN
*/
int tju_listen(tju_tcp_t* sock){
    // 初始化半连接和全连接队列
    init_queue();

    sock->state = LISTEN;
    int hashval = cal_hash(sock->bind_addr.ip, sock->bind_addr.port, 0, 0);
    listen_socks[hashval] = sock;
    return 0;
}

/*
功能：接受客户端连接（服务器端）
参数：listen_sock - 监听socket
返回：与客户端建立连接的新socket
说明：从全连接队列取socket，加入已建立连接哈希表，启动发送和重传线程
*/
tju_tcp_t* tju_accept(tju_tcp_t* listen_sock){
    // 判断全连接队列中是否有 socket
    printf("开始监听全连接队列\n");
    tju_tcp_t* accept_socket = get_from_accept();     // 队列为空 阻塞
    printf("从全连接队列中取出一个sock\n");

    tju_tcp_t* new_conn = accept_socket;
    if (new_conn == NULL){
        printf("accpet取出失败\n");
        exit(-1);
    }

    // 将新的conn放到内核建立连接的socket哈希表中
    int hashval = cal_hash(new_conn->established_local_addr.ip, new_conn->established_local_addr.port, 
                new_conn->established_remote_addr.ip, new_conn->established_remote_addr.port);
    established_socks[hashval] = new_conn;

    printf("服务器三次握手完成\n");

    // 创建发送线程
    pthread_t sending_thread_id;
    int rst1 = pthread_create(&sending_thread_id, NULL, sending_thread, (void *)new_conn);
    if (rst1 < 0){
        printf("sending thread 创建失败\n");
        exit(-1);
    }
    printf("sending thread 创建成功\n");

    // 创建重传线程
    pthread_t retrans_thread_id;
    int rst2 = pthread_create(&retrans_thread_id, NULL, retrans_thread, (void *)new_conn);
    if (rst2 < 0){
        printf("retrans thread 创建失败\n");
        exit(-1);
    }
    printf("retrans thread 创建成功\n");
    return new_conn;
}

/* 辅助函数：生成随机可用端口（1024-65535） */
static uint16_t get_random_port() {
    static int initialized = 0;
    if (!initialized) {
        srand(time(NULL));
        initialized = 1;
    }
    return (uint16_t)(1024 + rand() % (65535 - 1024 + 1));
}

/*
功能：建立TCP连接（客户端）
参数：sock - 客户端socket；target_addr - 服务器地址
返回：0（成功）
说明：发送SYN报文（第一次握手），等待SYN_ACK后发送ACK（第三次握手），完成三次握手
*/
int tju_connect(tju_tcp_t* sock, tju_sock_addr target_addr){
    // 绑定本地地址（动态分配端口）
    unsigned long start_ms;     // 计时用
    tju_sock_addr local_addr;
    local_addr.ip = inet_network(CLIENT_IP);
    local_addr.port = get_random_port();  // 动态生成客户端端口
    sock->established_local_addr = local_addr;

    // 向服务器发送 SYN 报文，并将状态改为 SYN_SENT
    uint32_t seq = CLIENT_ISN;
    char* packet_SYN = create_packet_buf(local_addr.port, target_addr.port, seq, 0,
            DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, SYN_FLAG_MASK, 1, 0, NULL, 0);
    if (!packet_SYN) {
        perror("create SYN packet failed");
        return -1;
    }
    sendToLayer3(packet_SYN, DEFAULT_HEADER_LEN);
    _SEND_TRACE_(packet_SYN);
    start_ms = get_current_ms();  // 开始计时（毫秒）
    sock->state = SYN_SENT;
    printf("客户端发送SYN---第一次握手（端口：%d）\n", local_addr.port);

    // 将即将建立连接的socket放入内核已建立连接哈希表中
    int hashval = cal_hash(local_addr.ip, local_addr.port, target_addr.ip, target_addr.port);
    established_socks[hashval] = sock;

    // 阻塞等待连接建立（超时时间6秒）
    while (sock->state != ESTABLISHED) {
        if ((get_current_ms() - start_ms) >= 6000) {    // 超时重传（6秒）
            sendToLayer3(packet_SYN, DEFAULT_HEADER_LEN);
            _SEND_TRACE_(packet_SYN);
            printf("客户端重新发送SYN请求----第一次握手\n");
            start_ms = get_current_ms(); // 重新计时
        }
    }
    
    // 三次握手完成
    sock->established_remote_addr = target_addr;    // 绑定远端地址
    free(packet_SYN);
    
    printf("客户端三次握手完成\n");

    // 创建发送线程
    pthread_t sending_thread_id;
    int rst1 = pthread_create(&sending_thread_id, NULL, sending_thread, (void *)sock);
    if (rst1 < 0){
        printf("sending thread 创建失败\n");
        exit(-1);
    }
    printf("sending thread 创建成功\n");

    // 创建重传线程
    pthread_t retrans_thread_id;
    int rst2 = pthread_create(&retrans_thread_id, NULL, retrans_thread, (void *)sock);
    if (rst2 < 0){
        printf("retrans thread 创建失败\n");
        exit(-1);
    }
    printf("retrans thread 创建成功\n");
    return 0;
}

/*
功能：发送数据（应用层接口）
参数：sock - 目标socket；buffer - 待发送数据；len - 数据长度
返回：0（成功）
说明：将数据拷贝到发送缓冲区，由发送线程负责实际发送
*/
int tju_send(tju_tcp_t* sock, const void *buffer, int len) {
    if (!sock || !buffer || len < 0) {
        printf("invalid parameters for tju_send\n");
        return -1;
    }
    char* tmp_buffer = (char *)buffer;
    int tmp_len = len;
    // 循环直到所有数据都被拷贝到发送缓冲区
    while (tmp_len > 0) {
        pthread_mutex_lock(&sock->send_lock);
        int available = MAX_SOCK_BUF_SIZE - sock->sending_len;
        if (available <= 0) {
            // 缓冲区满时释放锁并短暂休眠，避免死锁
            pthread_mutex_unlock(&sock->send_lock);
            usleep(1000); // 休眠1ms再重试
            continue;
        }
        // 拷贝数据（取剩余数据和可用空间的较小值）
        int copy_len = min(tmp_len, available);
        memcpy(sock->sending_buf + sock->sending_len, tmp_buffer, copy_len);
        sock->sending_len += copy_len;
        tmp_buffer += copy_len;
        tmp_len -= copy_len;
        pthread_mutex_unlock(&sock->send_lock);
    }
    return 0;
}

/*
功能：接收数据（应用层接口）
参数：sock - 目标socket；buffer - 接收缓冲区；len - 期望接收长度
返回：实际接收长度
说明：从接收缓冲区读取数据（缓冲区为空时阻塞）
*/
int tju_recv(tju_tcp_t* sock, void *buffer, int len){
    if (!sock || !buffer || len <= 0) {
        printf("invalid parameters for tju_recv\n");
        return -1;
    }
    pthread_mutex_lock(&sock->recv_lock);
    // 等待接收缓冲区有数据
    while (sock->received_len <= 0) {
        pthread_cond_wait(&sock->wait_cond, &sock->recv_lock);
    }

    int read_len = 0;
    if (sock->received_len >= len) { // 读取指定长度
        read_len = len;
    } else { // 读取所有可用数据
        read_len = sock->received_len;
    }

    memcpy(buffer, sock->received_buf, read_len);

    if (read_len < sock->received_len) { // 还有剩余数据
        char* new_buf = (char *)malloc(MAX_SOCK_BUF_SIZE);
        if (!new_buf) {
            perror("malloc new_buf in tju_recv failed");
            pthread_mutex_unlock(&sock->recv_lock);
            return -1;
        }
        memcpy(new_buf, sock->received_buf + read_len, sock->received_len - read_len);
        free(sock->received_buf);
        sock->received_buf = new_buf;
        sock->received_len -= read_len;
    } else { // 数据已读完
        sock->received_len = 0;
    }
    pthread_mutex_unlock(&sock->recv_lock);

    return read_len;
}

/* 辅助函数：初始化新连接的同步原语和缓冲区（类似tju_socket） */
static tju_tcp_t* init_new_conn(tju_tcp_t* listen_sock) {
    tju_tcp_t* new_conn = (tju_tcp_t*)malloc(sizeof(tju_tcp_t));
    if (!new_conn) return NULL;

    // 复制基础状态（不复制同步原语）
    new_conn->state = SYN_RECV;
    new_conn->bind_addr = listen_sock->bind_addr;
    new_conn->sending_len = 0;
    new_conn->have_send_len = 0;
    new_conn->received_len = 0;
    new_conn->is_retransing = FALSE;
    new_conn->packet_FIN = NULL;

    // 初始化发送锁和缓冲区
    if (pthread_mutex_init(&(new_conn->send_lock), NULL) != 0) goto err;
    new_conn->sending_buf = (char *)malloc(MAX_SOCK_BUF_SIZE);
    if (!new_conn->sending_buf) goto err_send_lock;

    // 初始化接收锁和缓冲区
    if (pthread_mutex_init(&(new_conn->recv_lock), NULL) != 0) goto err_send_buf;
    new_conn->received_buf = (char *)malloc(MAX_SOCK_BUF_SIZE);
    if (!new_conn->received_buf) goto err_recv_lock;

    // 初始化条件变量
    if (pthread_cond_init(&new_conn->wait_cond, NULL) != 0) goto err_recv_buf;

    // 初始化发送窗口
    new_conn->window.wnd_send = (sender_window_t*)malloc(sizeof(sender_window_t));
    if (!new_conn->window.wnd_send) goto err_cond;
    memcpy(new_conn->window.wnd_send, listen_sock->window.wnd_send, sizeof(sender_window_t));
    new_conn->window.wnd_send->base = 1;
    new_conn->window.wnd_send->nextseq = 1;

    // 初始化接收窗口
    new_conn->window.wnd_recv = (receiver_window_t *)malloc(sizeof(receiver_window_t));
    if (!new_conn->window.wnd_recv) goto err_send_window;
    new_conn->window.wnd_recv->remain_size = MAX_RWINDOW_SIZE;
    new_conn->window.wnd_recv->recv_buf = (char *)malloc(MAX_RWINDOW_SIZE);
    if (!new_conn->window.wnd_recv->recv_buf) goto err_recv_window;
    new_conn->window.wnd_recv->mark = (uint8_t *)malloc(MAX_RWINDOW_SIZE);
    if (!new_conn->window.wnd_recv->mark) goto err_recv_buf_inner;
    memset(new_conn->window.wnd_recv->mark, 0, MAX_RWINDOW_SIZE);
    new_conn->window.wnd_recv->expect_seq = 1;

    return new_conn;

err_recv_buf_inner:
    free(new_conn->window.wnd_recv->recv_buf);
err_recv_window:
    free(new_conn->window.wnd_recv);
err_send_window:
    free(new_conn->window.wnd_send);
err_cond:
    pthread_cond_destroy(&new_conn->wait_cond);
err_recv_buf:
    free(new_conn->received_buf);
err_recv_lock:
    pthread_mutex_destroy(&new_conn->recv_lock);
err_send_buf:
    free(new_conn->sending_buf);
err_send_lock:
    pthread_mutex_destroy(&new_conn->send_lock);
err:
    free(new_conn);
    return NULL;
}

/*
功能：处理收到的TCP报文（核心逻辑）
参数：sock - 对应的socket；pkt - 收到的报文
说明：根据socket状态处理报文（如三次握手、数据确认等）
*/
int tju_handle_packet(tju_tcp_t* sock, char* pkt){
    if (!sock || !pkt) {
        printf("invalid parameters for tju_handle_packet\n");
        return -1;
    }
    _RECV_TRACE_(pkt);
    // 处理SYN_SENT状态（客户端等待SYN_ACK）
    if (sock->state == SYN_SENT) {
        if (get_ack(pkt) == CLIENT_ISN + 1) {
            char* packet_SYN_ACK2 = create_packet_buf(get_dst(pkt), get_src(pkt), get_ack(pkt), get_seq(pkt) + 1,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, ACK_FLAG_MASK, 1, 0, NULL, 0);
            if (packet_SYN_ACK2) {
                sendToLayer3(packet_SYN_ACK2, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(packet_SYN_ACK2);
                free(packet_SYN_ACK2);
            }
            sock->state = ESTABLISHED;
            printf("客户端发送ACK----第三次握手\n");
        }
    }
    // 处理LISTEN状态（服务器监听连接）
    else if (sock->state == LISTEN) {
        if (get_flags(pkt) == SYN_FLAG_MASK) {
            // 发送SYN_ACK报文（第二次握手）
            char* packet_SYN_ACK1 = create_packet_buf(get_dst(pkt), get_src(pkt), SERVER_ISN, get_seq(pkt) + 1,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, (SYN_FLAG_MASK | ACK_FLAG_MASK), 1, 0, NULL, 0);
            if (!packet_SYN_ACK1) {
                perror("create SYN_ACK packet failed");
                return -1;
            }
            sendToLayer3(packet_SYN_ACK1, DEFAULT_HEADER_LEN);
            _SEND_TRACE_(packet_SYN_ACK1);
            printf("服务器发送SYN_ACK----第二次握手\n");

            // 创建新连接socket（正确初始化同步原语）
            tju_tcp_t* new_conn = init_new_conn(sock);
            if (new_conn) {
                // 绑定地址
                new_conn->established_local_addr = new_conn->bind_addr;
                new_conn->established_remote_addr.ip = inet_network(CLIENT_IP);
                new_conn->established_remote_addr.port = get_src(pkt);
                en_syn_queue(new_conn, packet_SYN_ACK1); // 加入半连接队列（队列负责管理packet生命周期）
                printf("sock进半连接队列\n");
            } else {
                free(packet_SYN_ACK1);
                perror("malloc new_conn failed");
            }
        } else if (get_flags(pkt) == ACK_FLAG_MASK && get_ack(pkt) == SERVER_ISN + 1) {
            // 取出半连接中的socket加入全连接队列
            tju_tcp_t* tmp_conn = get_from_syn(pkt);
            printf("从半连接队列中取出sock\n");
            if (tmp_conn) {
                tmp_conn->state = ESTABLISHED;
                en_accept_queue(tmp_conn);
                printf("sock加入全连接队列\n");
            } else {
                printf("半连接队列中已不存在该sock\n");
            }
        }
    }
    // 处理ESTABLISHED状态（数据传输）
    else if (sock->state == ESTABLISHED) {
        // 处理FIN报文（连接关闭请求）
        if (get_flags(pkt) == FIN_FLAG_MASK) {     
            // 发送ACK报文，进入CLOSE_WAIT
            uint32_t ack = get_seq(pkt) + 1;
            char* packet_FIN_ACK = create_packet_buf(get_dst(pkt), get_src(pkt), get_ack(pkt), ack,
                    DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, ACK_FLAG_MASK, 1, 0, NULL, 0);
            if (packet_FIN_ACK) {
                sendToLayer3(packet_FIN_ACK, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(packet_FIN_ACK);
                free(packet_FIN_ACK);
            }
            printf("服务器发送ACK报文并进入CLOSE_WAIT\n");

            sock->state = CLOSE_WAIT;
            sleep(1);  // 避免同时关闭冲突

            // 发送FIN报文（第三次挥手）
            char* packet_FIN = create_packet_buf(sock->established_local_addr.port, sock->established_remote_addr.port, FIN_SEQ,
                            ack, DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, FIN_FLAG_MASK | ACK_FLAG_MASK, 1, 0, NULL, 0);
            if (packet_FIN) {
                sendToLayer3(packet_FIN, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(packet_FIN);
                sock->packet_FIN = packet_FIN;
            }
            sock->state = LAST_ACK;
            printf("服务器完成第三次挥手，进入LAST_ACK\n");

            // 创建线程等待连接关闭
            pthread_t id;
            int rst = pthread_create(&id, NULL, tju_close_thread, (void *)sock);
            if (rst < 0) {
                printf("ERROR creating tju_close_thread\n");
                exit(-1); 
            }
        }
        // 处理数据报文
        else if (get_flags(pkt) == NO_FLAG) {      
            if (get_seq(pkt) >= sock->window.wnd_recv->expect_seq) {
                // 计算数据长度和窗口信息
                uint16_t dlen = get_plen(pkt) - get_hlen(pkt);
                uint32_t expt_seq = sock->window.wnd_recv->expect_seq;
                char* recv_buf = sock->window.wnd_recv->recv_buf;
                uint8_t* mark = sock->window.wnd_recv->mark;

                // 接收窗口有足够空间
                if (get_seq(pkt) + dlen < expt_seq + MAX_RWINDOW_SIZE) {
                    memcpy(recv_buf + (get_seq(pkt) - expt_seq), pkt + get_hlen(pkt), dlen);
                    memset(mark + (get_seq(pkt) - expt_seq), 1, dlen);
                }

                // 窗口可以前移（连续数据已接收）
                if (mark[0] != 0) {
                    uint16_t free_len = get_wnd_free_len(mark);
                    if (MAX_SOCK_BUF_SIZE - sock->received_len < free_len) {
                        // 应用层缓冲区不足，更新接收窗口
                        sock->window.wnd_recv->remain_size = MAX_RWINDOW_SIZE - free_len;
                    } else {
                        // 拷贝数据到应用层缓冲区
                        pthread_mutex_lock(&sock->recv_lock);
                        memcpy(sock->received_buf + sock->received_len, recv_buf, free_len);
                        sock->received_len += free_len;
                        pthread_cond_signal(&sock->wait_cond); // 唤醒接收线程
                        pthread_mutex_unlock(&sock->recv_lock);

                        // 更新接收窗口
                        sock->window.wnd_recv->remain_size = MAX_RWINDOW_SIZE;
                        char* old_recv_buf = recv_buf;
                        sock->window.wnd_recv->recv_buf = (char *)malloc(MAX_RWINDOW_SIZE);
                        if (sock->window.wnd_recv->recv_buf) {
                            memcpy(sock->window.wnd_recv->recv_buf, old_recv_buf + free_len, MAX_RWINDOW_SIZE - free_len);
                        }
                        free(old_recv_buf);

                        uint8_t* old_mark = mark;
                        sock->window.wnd_recv->mark = (uint8_t *)malloc(MAX_RWINDOW_SIZE);
                        if (sock->window.wnd_recv->mark) {
                            memset(sock->window.wnd_recv->mark, 0, MAX_RWINDOW_SIZE);
                            memcpy(sock->window.wnd_recv->mark, old_mark + free_len, MAX_RWINDOW_SIZE - free_len);
                        }
                        free(old_mark);

                        sock->window.wnd_recv->expect_seq += free_len;
                        _DELV_TRACE_(expt_seq, free_len);
                    }
                }

                // 发送ACK确认
                uint32_t seq = sock->window.wnd_send->nextseq;
                uint32_t ack = sock->window.wnd_recv->expect_seq;
                uint16_t adv_window = sock->window.wnd_recv->remain_size;

                char* tmp_packet_ACK1 = create_packet_buf(sock->established_local_addr.port, sock->established_remote_addr.port, seq, ack,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, ACK_FLAG_MASK, adv_window, 0, NULL, 0);
                if (tmp_packet_ACK1) {
                    sendToLayer3(tmp_packet_ACK1, DEFAULT_HEADER_LEN);
                    _SEND_TRACE_(tmp_packet_ACK1);
                    free(tmp_packet_ACK1);
                }
            } else {
                // 收到乱序报文，发送当前期望序号的ACK
                uint32_t seq = sock->window.wnd_send->nextseq;
                uint32_t ack = sock->window.wnd_recv->expect_seq;
                uint16_t adv_window = sock->window.wnd_recv->remain_size;

                char* tmp_packet_ACK2 = create_packet_buf(sock->established_local_addr.port, sock->established_remote_addr.port, seq, ack,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, ACK_FLAG_MASK, adv_window, 0, NULL, 0);
                if (tmp_packet_ACK2) {
                    sendToLayer3(tmp_packet_ACK2, DEFAULT_HEADER_LEN);
                    _SEND_TRACE_(tmp_packet_ACK2);
                    free(tmp_packet_ACK2);
                }
            }
        }
        // 处理ACK报文
        else if (get_flags(pkt) == ACK_FLAG_MASK) {
            // 更新接收窗口
            sock->window.wnd_send->rwnd = get_advertised_window(pkt);
            _RWND_TRACE_(sock);

            // ACK在窗口外，丢弃
            if (get_ack(pkt) < sock->window.wnd_send->base) {
                printf("收到的ack报文在发送窗口外 丢弃报文 \n");
                sock->window.wnd_send->window_size = min(sock->window.wnd_send->cwnd, sock->window.wnd_send->rwnd);
                _SWND_TRACE_(sock);
            }
            // 重复ACK
            else if (get_ack(pkt) == sock->window.wnd_send->base) {
                printf("收到重复ACK报文 ack=%d\n", get_ack(pkt));

                // 处理重复ACK计数
                if (sock->window.wnd_send->window_status == SLOW_START || 
                    sock->window.wnd_send->window_status == CONGESTION_AVOIDANCE) {
                    sock->window.wnd_send->same_ack_cnt++;
                } else if (sock->window.wnd_send->window_status == FAST_RECOVERY) {
                    sock->window.wnd_send->cwnd += MAX_DLEN;
                    _CWND_TRACE_(sock, FAST_RECOVERY);
                }

                // 三次重复ACK触发快速重传
                if (sock->window.wnd_send->same_ack_cnt == 3 && 
                    sock->window.wnd_send->window_status != FAST_RECOVERY) {
                    sock->window.wnd_send->ssthresh = sock->window.wnd_send->cwnd >> 1;
                    sock->window.wnd_send->cwnd = sock->window.wnd_send->ssthresh;
                    _CWND_TRACE_(sock, FAST_RECOVERY);
                    sock->window.wnd_send->window_status = FAST_RECOVERY;
                    printf("收到三个重复ack，开始快速重传\n");
                    sock->is_retransing = true;
                    RETRANS = TRUE;
                }

                sock->window.wnd_send->window_size = min(sock->window.wnd_send->cwnd, sock->window.wnd_send->rwnd);
                _SWND_TRACE_(sock);
            }
            // 有效ACK，更新窗口
            else {
                printf("收到有效ACK报文 ack=%d\n", get_ack(pkt));
                sock->window.wnd_send->same_ack_cnt = 0;  // 重置重复计数

                // 更新拥塞窗口
                if (sock->window.wnd_send->window_status == SLOW_START) {
                    sock->window.wnd_send->cwnd *= 2;
                    if (sock->window.wnd_send->cwnd >= sock->window.wnd_send->ssthresh) {
                        sock->window.wnd_send->cwnd = sock->window.wnd_send->ssthresh;
                        sock->window.wnd_send->window_status = CONGESTION_AVOIDANCE;
                    }
                    _CWND_TRACE_(sock, SLOW_START);
                } else if (sock->window.wnd_send->window_status == CONGESTION_AVOIDANCE) {
                    /* 避免cwnd增长过快 */
                    sock->window.wnd_send->cwnd += MAX_DLEN ;
                    _CWND_TRACE_(sock, CONGESTION_AVOIDANCE);
                } else if (sock->window.wnd_send->window_status == FAST_RECOVERY) {
                    sock->window.wnd_send->window_status = CONGESTION_AVOIDANCE;
                }

                // 更新发送窗口大小
                sock->window.wnd_send->window_size = min(sock->window.wnd_send->cwnd, sock->window.wnd_send->rwnd);
                _SWND_TRACE_(sock);

                // 计算RTT
                if (sock->window.wnd_send->is_estimating_rtt == TRUE && 
                    sock->window.wnd_send->rtt_expect_ack == get_ack(pkt)) {
                    CalTimeout(sock);
                }
                sock->window.wnd_send->is_estimating_rtt = FALSE;

                // 滑动窗口
                sock->window.wnd_send->ack_cnt += get_ack(pkt) - sock->window.wnd_send->base;
                sock->window.wnd_send->base = get_ack(pkt);

                // 管理定时器
                if (sock->window.wnd_send->base == sock->window.wnd_send->nextseq) {
                    stopTimer();
                    sock->is_retransing = FALSE;
                } else {
                    startTimer(sock);
                    sock->is_retransing = TRUE;
                }
                
                // 清理已确认的数据
                if (sock->sending_len && 
                    (sock->window.wnd_send->ack_cnt == sock->sending_len || 
                     sock->window.wnd_send->ack_cnt > 4 * MAX_SOCK_BUF_SIZE / 5)) {
                    pthread_mutex_lock(&sock->send_lock);
                    char* new_sending_buf = (char *)malloc(MAX_SOCK_BUF_SIZE);
                    if (new_sending_buf) {
                        memcpy(new_sending_buf, sock->sending_buf + sock->window.wnd_send->ack_cnt, 
                               sock->sending_len - sock->window.wnd_send->ack_cnt);
                        free(sock->sending_buf);
                        sock->sending_buf = new_sending_buf;
                        sock->sending_len -= sock->window.wnd_send->ack_cnt;
                        sock->have_send_len -= sock->window.wnd_send->ack_cnt;
                        sock->window.wnd_send->ack_cnt = 0;
                    }
                    pthread_mutex_unlock(&sock->send_lock);
                }
            }

            // 0窗口探测
            if (sock->window.wnd_send->window_size == 0) {
                printf("开启0窗口定时器: %d  %d\n", sock->window.wnd_send->cwnd, sock->window.wnd_send->rwnd);
                startTimer(sock);
                sock->is_retransing = FALSE;
            }
        }
    }
    // 处理FIN_WAIT_1状态
    else if (sock->state == FIN_WAIT_1) {
        if (get_flags(pkt) == ACK_FLAG_MASK && get_ack(pkt) == FIN_SEQ + 1) {
            sock->state = FIN_WAIT_2;
            printf("客户端进入FIN_WAIT_2\n");
        } else if (get_flags(pkt) == (FIN_FLAG_MASK | ACK_FLAG_MASK) || get_flags(pkt) == FIN_FLAG_MASK) {
            // 同时关闭场景
            char* packet_FIN_ACK3 = create_packet_buf(get_dst(pkt), get_src(pkt), FIN_SEQ + 1, get_seq(pkt) + 1,
                    DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, ACK_FLAG_MASK, 1, 0, NULL, 0);
            if (packet_FIN_ACK3) {
                sendToLayer3(packet_FIN_ACK3, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(packet_FIN_ACK3);
                free(packet_FIN_ACK3);
            }
            sock->state = CLOSING;
            printf("同时关闭进入CLOSING\n");
        }
    }
    // 处理FIN_WAIT_2状态
    else if (sock->state == FIN_WAIT_2) {
        if (get_flags(pkt) == (FIN_FLAG_MASK | ACK_FLAG_MASK)) {
            char* packet_FIN_ACK2 = create_packet_buf(get_dst(pkt), get_src(pkt), get_ack(pkt), get_seq(pkt) + 1,
                    DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, ACK_FLAG_MASK, 1, 0, NULL, 0);
            if (packet_FIN_ACK2) {
                sendToLayer3(packet_FIN_ACK2, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(packet_FIN_ACK2);
                free(packet_FIN_ACK2);
            }
            sock->state = TIME_WAIT;
            printf("客户端发送ACK报文并进入TIME_WAIT，等待2MSL\n");
            sleep(3);
            sock->state = CLOSED;
        }
    }
    // 处理LAST_ACK状态
    else if (sock->state == LAST_ACK) {
        if (get_flags(pkt) == ACK_FLAG_MASK && get_ack(pkt) == FIN_SEQ + 1) {
            printf("服务器最后确认完成--LAST_ACK\n");
            sock->state = CLOSED;
        }
    }
    // 处理CLOSING状态
    else if (sock->state == CLOSING) {
        if (get_flags(pkt) == ACK_FLAG_MASK && get_ack(pkt) == FIN_SEQ + 1) {
            sock->state = TIME_WAIT;
            printf("同时关闭---进入TIME_WAIT等待2MSL\n");
            sleep(3);
            sock->state = CLOSED;
        }
    }

    return 0;
}

/*
关闭TCP连接，执行四次挥手过程
1. 主动关闭方发送FIN报文，进入FIN_WAIT_1状态
2. 等待对端ACK，进入FIN_WAIT_2状态
3. 接收对端FIN报文，发送ACK，进入TIME_WAIT状态
4. TIME_WAIT超时后释放资源，完成连接关闭
*/
int tju_close(tju_tcp_t* sock) {
    if (!sock) {
        printf("invalid sock for tju_close\n");
        return -1;
    }
    unsigned long start_ms;     // 计时用（毫秒）
    if (sock->state == ESTABLISHED) {      // 主动关闭
        // 发送FIN报文
        char* packet_FIN = create_packet_buf(sock->established_local_addr.port, sock->established_remote_addr.port, FIN_SEQ,
                        0, DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN, FIN_FLAG_MASK, 1, 0, NULL, 0);
        if (packet_FIN) {
            sendToLayer3(packet_FIN, DEFAULT_HEADER_LEN);
            _SEND_TRACE_(packet_FIN);
            sock->packet_FIN = packet_FIN;
            start_ms = get_current_ms();     // 开始计时
            sock->state = FIN_WAIT_1;
            printf("客户端进入FIN_WAIT_1\n");
        } else {
            return -1;
        }
    } else if (sock->state == LAST_ACK) {    // 被动关闭
        start_ms = get_current_ms(); // 开始计时
    } else {
        printf("关闭sock时状态错误: %d\n", sock->state);
        return -1;
    }

    // 等待连接完全关闭（超时时间8秒）
    printf("等待中......\n");
    while (sock->state != CLOSED) {
        if ((get_current_ms() - start_ms) >= 8000) { // 超时重传FIN（8秒）
            if (sock->packet_FIN) {
                sendToLayer3(sock->packet_FIN, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(sock->packet_FIN);
                printf("超时重传FIN\n");
            }
            start_ms = get_current_ms();
        }
    }

    printf("连接关闭\n");
    // 释放所有资源
    int hashval = cal_hash(sock->established_local_addr.ip, sock->established_local_addr.port,
                sock->established_remote_addr.ip, sock->established_remote_addr.port);
    established_socks[hashval] = NULL;
    
    // 释放缓冲区和窗口资源
    if (sock->packet_FIN) free(sock->packet_FIN);
    if (sock->sending_buf) free(sock->sending_buf);
    if (sock->received_buf) free(sock->received_buf);
    if (sock->window.wnd_send) free(sock->window.wnd_send);
    if (sock->window.wnd_recv) {
        if (sock->window.wnd_recv->recv_buf) free(sock->window.wnd_recv->recv_buf);
        if (sock->window.wnd_recv->mark) free(sock->window.wnd_recv->mark);
        free(sock->window.wnd_recv);
    }
    // 销毁同步原语
    pthread_mutex_destroy(&sock->send_lock);
    pthread_mutex_destroy(&sock->recv_lock);
    pthread_cond_destroy(&sock->wait_cond);
    free(sock);

    // 关闭event trace
    close_trace();

    return 0;
}

/*
辅助函数：获取接收窗口可前移的长度
*/
uint16_t get_wnd_free_len(uint8_t* mark) {
    if (!mark) return 0;
    uint16_t ans = 0;
    while (ans < MAX_RWINDOW_SIZE && mark[ans] != 0) {
        ans++;
    }
    return ans;
}