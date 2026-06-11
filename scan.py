#! /usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
多功能网络扫描器
支持：TCP全开扫描、TCP半开(SYN)扫描、ICMP主机存活探测、UDP扫描、服务Banner抓取
依赖：scapy
运行需管理员权限（SYN、ICMP扫描）
"""
import socket
import argparse
from threading import Thread
from queue import Queue
from scapy.all import sr, sr1, send
from scapy.layers.inet import IP, TCP, UDP, ICMP

# 限制最大并发线程数，避免Scapy并发报错
MAX_THREAD = 20


def tcp_half_scan(ip: str, port: int) -> None:
    """TCP 半开(SYN)扫描，不完成三次握手，隐蔽性高"""
    packet = IP(dst=ip) / TCP(dport=port, flags="S")
    ans, _ = sr(packet, timeout=3, verbose=0)

    if not ans:
        print(f"[*] {ip}:{port} | TCP 端口无响应")
        return

    reply_pkt = ans[0][1]
    if reply_pkt.haslayer(TCP):
        tcp_flags = reply_pkt[TCP].flags
        if tcp_flags == 0x12:  # SYN+ACK，端口开放
            print(f"[+] {ip}:{port} | TCP 端口开放")
            send(IP(dst=ip) / TCP(dport=port, flags="R"), timeout=3, verbose=0)
        elif tcp_flags == 0x14:  # RST+ACK，端口关闭
            print(f"[-] {ip}:{port} | TCP 端口关闭")
    else:
        print(f"[*] {ip}:{port} | 未识别TCP响应")


def tcp_full_scan(ip: str, port: int) -> None:
    """TCP 全开扫描，完成完整三次握手"""
    packet = IP(dst=ip) / TCP(dport=port, flags="S")
    resp, _ = sr(packet, timeout=3, verbose=0)
    is_open = False

    for _, rcv in resp:
        if rcv.haslayer(TCP) and rcv[TCP].flags == 0x12:
            print(f"[+] {ip}:{port} | TCP 端口开放")
            send(IP(dst=ip) / TCP(dport=port, flags="AR"), timeout=3, verbose=0)
            is_open = True
            break
    if not is_open:
        print(f"[-] {ip}:{port} | TCP 端口关闭")


def icmp_ping_scan(ip: str, _port: int) -> None:
    """ICMP Ping 主机存活探测，端口仅占位"""
    resp = sr1(IP(dst=ip) / ICMP(), timeout=2, verbose=0)
    if resp:
        print(f"[+] {ip} | 主机存活 (ICMP响应)")
    else:
        print(f"[-] {ip} | 主机未存活/屏蔽ICMP")


def udp_scan(ip: str, port: int) -> None:
    """UDP 端口扫描"""
    resp, _ = sr(IP(dst=ip) / UDP(dport=port), timeout=2, verbose=0)
    if resp:
        print(f"[+] {ip}:{port} | UDP 端口开放")
    else:
        print(f"[-] {ip}:{port} | UDP 端口关闭")


def banner_grab(ip: str, port: int) -> None:
    """抓取端口服务Banner信息"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect((ip, port))
        s.send(b"Hello\r\n")
        banner = s.recv(1024).strip()
        if banner:
            print(f"[+] {ip}:{port} | Banner: {banner.decode('utf-8', errors='ignore')}")
        else:
            print(f"[*] {ip}:{port} | 未获取到Banner")
    except socket.timeout:
        print(f"[*] {ip}:{port} | Banner探测超时")
    except socket.error as e:
        print(f"[-] {ip}:{port} | 连接异常: {str(e)}")
    finally:
        s.close()


def parse_port_range(port_str: str) -> list:
    """解析端口参数：支持 单个端口、逗号分隔、范围、all"""
    port_list = []
    if port_str.lower() == "all":
        return list(range(1, 65536))
    elif "," in port_str:
        for p in port_str.split(","):
            try:
                port_list.append(int(p.strip()))
            except ValueError:
                print(f"[!] 非法端口: {p}")
    elif "-" in port_str:
        parts = port_str.split("-")
        if len(parts) == 2:
            try:
                start = int(parts[0])
                end = int(parts[1])
                port_list = list(range(start, end + 1))
            except ValueError:
                print("[!] 端口范围格式错误")
    else:
        try:
            port_list.append(int(port_str))
        except ValueError:
            print("[!] 非法端口")
    return port_list


def worker(queue, target_ip, scan_func):
    """队列消费线程"""
    while not queue.empty():
        port = queue.get()
        try:
            scan_func(target_ip, port)
        except Exception:
            pass
        queue.task_done()


def main():
    parser = argparse.ArgumentParser(description="Python 多功能网络扫描工具 (类Nmap)")
    parser.add_argument("-i", "--ipaddr", required=True, type=str, help="目标IP地址")
    parser.add_argument("-p", "--port", required=True, type=str,
                        help="目标端口，支持格式：80 | 1-100 | 22,80,443 | all")

    scan_group = parser.add_mutually_exclusive_group(required=True)
    scan_group.add_argument("-sT", action="store_true", help="TCP 全开扫描")
    scan_group.add_argument("-sS", action="store_true", help="TCP 半开(SYN)扫描")
    scan_group.add_argument("-sP", action="store_true", help="ICMP Ping 主机存活探测")
    scan_group.add_argument("-sU", action="store_true", help="UDP 端口扫描")
    scan_group.add_argument("-sB", action="store_true", help="服务 Banner 抓取")

    args = parser.parse_args()
    target_ip = args.ipaddr
    port_list = parse_port_range(args.port)

    if not port_list:
        print("[!] 未解析到有效端口，程序退出")
        return

    # 分配扫描函数
    scan_func = None
    if args.sT:
        scan_func = tcp_full_scan
    elif args.sS:
        scan_func = tcp_half_scan
    elif args.sP:
        scan_func = icmp_ping_scan
    elif args.sU:
        scan_func = udp_scan
    elif args.sB:
        scan_func = banner_grab

    print(f"[+] 开始扫描 目标IP: {target_ip}，端口总数: {len(port_list)}")
    print("-" * 60)

    # 队列 + 线程池限流，解决Windows Scapy并发报错
    task_queue = Queue()
    for port in port_list:
        task_queue.put(port)

    # 启动固定数量工作线程
    threads = []
    for _ in range(MAX_THREAD):
        t = Thread(target=worker, args=(task_queue, target_ip, scan_func))
        t.start()
        threads.append(t)

    # 等待所有任务完成
    task_queue.join()
    # 等待所有线程退出
    for t in threads:
        t.join()

    print("\n[+] 全部扫描任务执行完毕")


if __name__ == "__main__":
    main()