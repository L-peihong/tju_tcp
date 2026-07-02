#include "global.h"
#include "kernel.h"
#include "syn.h"

/*
功能：初始化半连接队列（SYN_RECV状态）和全连接队列（ESTABLISHED状态）
说明：清空队列，初始化队列互斥锁（保证多线程安全）
*/
void init_queue(){      
    for (int i = 0; i < MAX_SOCK; i++){
        syn_queue[i].sock = accept_queue[i] = NULL;
        syn_queue[i].packet_SYN_ACK = NULL;// 半连接队列存储SYN_ACK报文用于重传
    }
    syn_num = accept_num = 0;
    // 初始化锁
    pthread_mutex_init(&(syn_queue_lock), NULL);
    pthread_mutex_init(&(accept_queue_lock), NULL);
}

/*
功能：从全连接队列中取出一个已建立连接的socket
返回：已建立连接的socket（队列为空时阻塞等待）
说明：用于服务器tju_accept函数，获取三次握手完成的连接
*/
tju_tcp_t* get_from_accept(){   
    // 队列为空时阻塞等待（添加短暂休眠避免忙等）
    while (accept_num == 0) {
        usleep(100000); // 休眠100毫秒
    }
    tju_tcp_t* ret = NULL;
    pthread_mutex_lock(&(accept_queue_lock));  // 加锁保证线程安全
    for (int i = 0; i < MAX_SOCK; i++){
        if (accept_queue[i] != NULL){
            ret = accept_queue[i];
            accept_queue[i] = NULL;
            accept_num--;
            break;
        }
    }
    pthread_mutex_unlock(&(accept_queue_lock));
    return ret;
}

/*
功能：将socket加入半连接队列（SYN_RECV状态）
参数：sock - 待加入的socket；pkt - 对应的SYN_ACK报文（用于重传）
说明：存储SYN_ACK报文，记录重传次数和计时
*/
void en_syn_queue(tju_tcp_t* sock, char* pkt){ 
    int hashval = cal_hash(
        sock->established_local_addr.ip,
        sock->established_local_addr.port,
        sock->established_remote_addr.ip,
        sock->established_remote_addr.port
    );
    pthread_mutex_lock(&(syn_queue_lock));
    if (syn_queue[hashval].sock == NULL){
        syn_queue[hashval].sock = sock;
        syn_queue[hashval].last_ack_time = clock();
        syn_queue[hashval].remands = SYN_DEFAULT_REMANDS;
        // 复制SYN_ACK报文（避免原指针失效）
        syn_queue[hashval].packet_SYN_ACK = (char*)malloc(DEFAULT_HEADER_LEN);
        memcpy(syn_queue[hashval].packet_SYN_ACK, pkt, DEFAULT_HEADER_LEN);
        syn_num++;
    } else {
        printf("该socket已在半连接队列中\n");
    }
    pthread_mutex_unlock(&(syn_queue_lock));
}

/*
功能：将socket加入全连接队列（ESTABLISHED状态）
参数：sock - 已完成三次握手的socket
说明：用于服务器收到客户端ACK后，将连接从半连接队列转移到全连接队列
*/
void en_accept_queue(tju_tcp_t* sock){  
    int hashval = cal_hash(
        sock->established_local_addr.ip,
        sock->established_local_addr.port,
        sock->established_remote_addr.ip,
        sock->established_remote_addr.port
    );
    pthread_mutex_lock(&(accept_queue_lock));
    if (accept_queue[hashval] == NULL){
        accept_queue[hashval] = sock;
        accept_num++;
    } else {
        printf("该socket已在全连接队列中\n");
    }
    pthread_mutex_unlock(&(accept_queue_lock));
}

/*
功能：从半连接队列中取出对应socket（根据收到的ACK报文）
参数：pkt - 客户端发送的ACK报文
返回：对应的socket（未找到返回NULL）
说明：用于服务器收到客户端第三次握手的ACK后，将连接从半连接队列移除
*/
tju_tcp_t* get_from_syn(char* pkt){  
    pthread_mutex_lock(&(syn_queue_lock));
    if (syn_num == 0){    // 半连接队列为空
        pthread_mutex_unlock(&(syn_queue_lock));
        return NULL;
    }
    tju_tcp_t* ret = NULL;
    tju_sock_addr local_addr, remote_addr;
    local_addr.ip = inet_network(SERVER_IP);
    local_addr.port = get_dst(pkt);
    remote_addr.ip = inet_network(CLIENT_IP);
    remote_addr.port = get_src(pkt);

    int hashval = cal_hash(local_addr.ip, local_addr.port, remote_addr.ip, remote_addr.port);
    if (syn_queue[hashval].sock != NULL){
        ret = syn_queue[hashval].sock;
        syn_queue[hashval].sock = NULL;
        free(syn_queue[hashval].packet_SYN_ACK);
        syn_queue[hashval].packet_SYN_ACK = NULL;
        syn_num--;
    }
    pthread_mutex_unlock(&(syn_queue_lock));
    return ret;
}

/*
功能：半连接队列维护线程（处理SYN_ACK超时重传）
参数：arg - 线程参数（未使用）
说明：定期检查半连接队列，对超时未收到ACK的连接重传SYN_ACK，超过最大次数则丢弃
*/
void* syn_retrans_thread(void* arg){       
    while (1) {  // 外层循环控制整体遍历频率
        for (int i = 0; i < MAX_SOCK; i++){
            pthread_mutex_lock(&(syn_queue_lock));
            if (syn_queue[i].sock != NULL){
                // 检查是否超时
                if (syn_queue[i].remands > 0) {
                    clock_t current_time = clock();
                    // 超时判断（间隔1秒）
                    if ((current_time - syn_queue[i].last_ack_time) / CLOCKS_PER_SEC >= 1) {
                        // 重传SYN_ACK报文
                        char* packet_SYN_ACK = (char*)malloc(DEFAULT_HEADER_LEN);
                        memcpy(packet_SYN_ACK, syn_queue[i].packet_SYN_ACK, DEFAULT_HEADER_LEN);
                        sendToLayer3(packet_SYN_ACK, DEFAULT_HEADER_LEN);
                        free(packet_SYN_ACK);
                        // 更新计时和剩余次数
                        syn_queue[i].last_ack_time = current_time;
                        syn_queue[i].remands--;
                        printf("半连接队列：超时重传（剩余%d次）\n", syn_queue[i].remands);
                    }
                } else {
                    // 超过最大重传次数，丢弃
                    free(syn_queue[i].sock);
                    syn_queue[i].sock = NULL;
                    free(syn_queue[i].packet_SYN_ACK);
                    syn_queue[i].packet_SYN_ACK = NULL;
                    syn_num--;
                    printf("半连接队列：超过最大重传次数，丢弃socket\n");
                }
            }
            pthread_mutex_unlock(&(syn_queue_lock));
        }
        // 遍历完一次后休眠1秒，降低CPU占用
        sleep(1);
    }
}