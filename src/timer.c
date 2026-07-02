#include "global.h"
#include "timer.h"
#include "trace.h"
#include "tju_tcp.h"


/*
功能：服务器被动关闭连接的线程函数
参数：arg - 待关闭的socket
说明：用于在收到FIN报文后，异步调用tju_close关闭连接
*/
void* tju_close_thread(void* arg){
    tju_tcp_t* sock=(tju_tcp_t* )arg;
    tju_close(sock);
    return NULL; // 避免编译器警告
}

/*
功能：发送线程，负责从发送缓冲区发送数据（首次发送，非重传）
参数：arg - 对应的socket
说明：在发送窗口允许范围内发送数据，启动计时器（针对窗口首个未确认报文），记录RTT
*/
void* sending_thread(void* arg){
    tju_tcp_t* sock=(tju_tcp_t *)arg;

    while (1){ // 持续运行
        // 发送窗口中有未发送的数据 & 首次发送（非重传）
        if (sock->window.wnd_send->window_size
                && sock->have_send_len < sock->sending_len
                && sock->have_send_len < sock->window.wnd_send->ack_cnt + sock->window.wnd_send->window_size
                && !sock->is_retransing){
        
            uint32_t wnd_size = sock->window.wnd_send->window_size;
            uint32_t wnd_ack_cnt = sock->window.wnd_send->ack_cnt;
            uint32_t wnd_base = sock->window.wnd_send->base;
            uint32_t wnd_nextseq = sock->window.wnd_send->nextseq;

            pthread_mutex_lock(&sock->send_lock);   // 加锁
            // 只发送窗口中未发送的数据
            uint32_t tmp_len = min(sock->sending_len, wnd_ack_cnt + wnd_size);
            while (sock->have_send_len < tmp_len){
                char *data = sock->sending_buf + sock->have_send_len;
                int dlen;   // 数据长度
                uint16_t plen;  // 数据包总长
                if (tmp_len - sock->have_send_len <= MAX_DLEN){
                    dlen = tmp_len - sock->have_send_len;
                    plen = DEFAULT_HEADER_LEN + dlen;
                    char *packet1 = create_packet_buf(
                        sock->established_local_addr.port,
                        sock->established_remote_addr.port,
                        wnd_nextseq, 0,
                        DEFAULT_HEADER_LEN, plen,
                        NO_FLAG, 1, 0,
                        data, dlen
                    );
                    sendToLayer3(packet1, plen);
                    _SEND_TRACE_(packet1);
                    free(packet1);
                } else {
                    dlen = MAX_DLEN;
                    plen = DEFAULT_HEADER_LEN + dlen;
                    char *packet2 = create_packet_buf(
                        sock->established_local_addr.port,
                        sock->established_remote_addr.port,
                        wnd_nextseq, 0,
                        DEFAULT_HEADER_LEN, plen,
                        NO_FLAG, 1, 0,
                        data, dlen
                    );
                    sendToLayer3(packet2, plen);
                    _SEND_TRACE_(packet2);
                    free(packet2);
                }
                printf("首次发送 %d 字节大小的报文 seq = %d\n", dlen, wnd_nextseq);

                // 开始计算 SampleRTT
                if (!sock->window.wnd_send->is_estimating_rtt){
                    sock->window.wnd_send->is_estimating_rtt = TRUE;
                    gettimeofday(&sock->window.wnd_send->send_time, NULL);
                    sock->window.wnd_send->rtt_expect_ack = wnd_nextseq + dlen;
                }

                // 如果发送窗口的base和nextseq一样，说明是窗口的第一个，为其启动计时器
                if (wnd_base == wnd_nextseq) {
                    startTimer(sock);
                    sock->is_retransing = TRUE;
                }

                // 更新缓冲区及临时窗口参数
                sock->have_send_len += dlen;
                wnd_nextseq += dlen;
            }

            // 更新窗口参数
            sock->window.wnd_send->nextseq = wnd_nextseq;

            pthread_mutex_unlock(&sock->send_lock);  // 解锁
        } else {
            // 无数据发送时，短暂休眠让出CPU（100微秒）
            usleep(100);
        }
    }
}

/*
功能：重传线程，处理超时重传和零窗口探测
参数：arg - 对应的socket
说明：超时后调整拥塞控制参数，重传所有未确认数据；零窗口时发送探测报文
*/
void* retrans_thread(void* arg){    
    tju_tcp_t *sock = (tju_tcp_t *)arg;
    while (1){
        if (RETRANS){
            if (sock->window.wnd_send->window_size == 0){
                printf("发送0窗口探测报文\n");

                char* get_swnd_packet = create_packet_buf(
                    sock->established_local_addr.port,
                    sock->established_remote_addr.port,
                    sock->window.wnd_send->base - 1, 0,
                    DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN,
                    NO_FLAG, 1, 0,
                    NULL, 0
                );
                sendToLayer3(get_swnd_packet, DEFAULT_HEADER_LEN);
                _SEND_TRACE_(get_swnd_packet);
                free(get_swnd_packet);
                startTimer(sock);
                continue;
            }

            // 没有触发超时重传
            if (sock->is_retransing == FALSE){
                RETRANS = FALSE;
                if (sock->window.wnd_send->ack_cnt < sock->have_send_len){
                    printf("发送窗口还有未收到确认的数据\n");
                    sock->is_retransing = TRUE;
                    RETRANS = TRUE;
                }
                continue;
            }

            pthread_mutex_lock(&(sock->send_lock));   // 加锁
            
            // 如果是超时重传的话要更新窗口参数
            if (TIMEOUT_FLAG){
                // 拥塞阈值变为拥塞窗口大小的一半
                sock->window.wnd_send->ssthresh = sock->window.wnd_send->cwnd >> 1;
                // 当前窗口大小变为一个MSS
                sock->window.wnd_send->cwnd = MAX_DLEN;
                _CWND_TRACE_(sock, TIMEOUT);
                // 更新窗口拥塞控制状态为慢启动
                sock->window.wnd_send->window_status = SLOW_START;
                // 同时更新发送窗口
                sock->window.wnd_send->window_size = min(sock->window.wnd_send->cwnd, sock->window.wnd_send->rwnd);
                _SWND_TRACE_(sock);
            }

            // 重传所有未确认数据
            uint32_t wnd_ack_cnt = sock->window.wnd_send->ack_cnt;
            uint32_t have_sent = sock->have_send_len;
            uint32_t wnd_base = sock->window.wnd_send->base;

            while (wnd_ack_cnt < have_sent){
                char* data = sock->sending_buf + wnd_ack_cnt;
                uint32_t dlen;
                if (have_sent - wnd_ack_cnt <= MAX_DLEN){   // 一次发完
                    dlen = have_sent - wnd_ack_cnt;
                    char* packet1 = create_packet_buf(
                        sock->established_local_addr.port,
                        sock->established_remote_addr.port,
                        wnd_base, 0,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + dlen,
                        NO_FLAG, 1, 0,
                        data, dlen
                    );
                    sendToLayer3(packet1, DEFAULT_HEADER_LEN + dlen);
                    _SEND_TRACE_(packet1);
                    free(packet1);
                } else {
                    dlen = MAX_DLEN;
                    char* packet2 = create_packet_buf(
                        sock->established_local_addr.port,
                        sock->established_remote_addr.port,
                        wnd_base, 0,
                        DEFAULT_HEADER_LEN, DEFAULT_HEADER_LEN + dlen,
                        NO_FLAG, 1, 0,
                        data, dlen
                    );
                    sendToLayer3(packet2, DEFAULT_HEADER_LEN + dlen);
                    _SEND_TRACE_(packet2);
                    free(packet2);
                }
                printf("重新发送 %d 字节大小的报文 seq = %d\n", dlen, wnd_base);

                // 启动计时器
                if (wnd_ack_cnt == sock->window.wnd_send->ack_cnt){
                    startTimer(sock);
                    sock->is_retransing = TRUE;
                }

                // 更新临时参数
                wnd_ack_cnt += dlen;
                wnd_base += dlen;
            }
            
            // 更新窗口参数
            RETRANS = FALSE;
            sock->is_retransing = FALSE;
            pthread_mutex_unlock(&(sock->send_lock));   // 解锁
        } else {
            // 无需重传时，短暂休眠让出CPU（100微秒）
            usleep(100);
        }
    }
}

/*
功能：开启计时器
参数：sock - 对应的socket
说明：基于ITIMER_REAL定时器，超时时间为socket的RTO（重传超时间隔）
*/
void startTimer(tju_tcp_t *sock){   
    struct itimerval tick;
    RETRANS = FALSE;
    TIMEOUT_FLAG = FALSE;

    // 复制socket中的超时参数
    memset(&tick, 0, sizeof(tick));
    memcpy(&tick, &sock->window.wnd_send->timeout, sizeof(tick));

    // 开启计时器
    if (setitimer(ITIMER_REAL, &tick, NULL) < 0){
        printf("Set timer failed!\n");
    }
}

/*
功能：关闭计时器
说明：将计时器的超时时间设为0，停止计时
*/
void stopTimer(void){   
    struct itimerval value;
    value.it_value.tv_sec = 0;
    value.it_value.tv_usec = 0;
    value.it_interval.tv_sec = 0;
    value.it_interval.tv_usec = 0;
    setitimer(ITIMER_REAL, &value, NULL);
}

/*
功能：超时信号处理函数
说明：触发重传标志（RETRANS）和超时标志（TIMEOUT_FLAG）
*/
void timeout_handler(int signo){    
    RETRANS = TRUE;
    TIMEOUT_FLAG = TRUE;
}

/*
功能：计算RTT（往返时间）并更新RTO（重传超时间隔）
参数：sock - 对应的socket
说明：基于采样RTT更新估计RTT和偏差，RTO = 估计RTT + 4*偏差
*/
void CalTimeout(tju_tcp_t *sock) {
    if (!sock->window.wnd_send->is_estimating_rtt) {
        return; // 未在测量RTT，直接返回
    }
    // 计算SampleRTT（当前时间 - 发送时间）
    struct timeval current_time;
    gettimeofday(&current_time, NULL);
    uint64_t sample_rtt = (current_time.tv_sec - sock->window.wnd_send->send_time.tv_sec) * 1000000 +
                         (current_time.tv_usec - sock->window.wnd_send->send_time.tv_usec);
    
    // 首次测量RTT
    if (sock->window.wnd_send->estmated_rtt == TCP_RTO_MIN) {
        sock->window.wnd_send->estmated_rtt = sample_rtt;
        sock->window.wnd_send->dev_rtt = sample_rtt / 2;
    } else {
        // 迭代更新估计RTT和偏差（标准TCP算法）
        sock->window.wnd_send->estmated_rtt = 0.875 * sock->window.wnd_send->estmated_rtt + 0.125 * sample_rtt;
        sock->window.wnd_send->dev_rtt = 0.75 * sock->window.wnd_send->dev_rtt + 0.25 * abs(sample_rtt - sock->window.wnd_send->estmated_rtt);
    }
    // 计算RTO = 估计RTT + 4*偏差（确保不小于最小RTO）
    uint64_t rto = sock->window.wnd_send->estmated_rtt + 4 * sock->window.wnd_send->dev_rtt;
    if (rto < TCP_RTO_MIN) {
        rto = TCP_RTO_MIN;
    }
    // 更新超时参数
    sock->window.wnd_send->timeout.it_value.tv_sec = rto / 1000000;
    sock->window.wnd_send->timeout.it_value.tv_usec = rto % 1000000;
    // 重置RTT测量状态
    sock->window.wnd_send->is_estimating_rtt = FALSE;
}