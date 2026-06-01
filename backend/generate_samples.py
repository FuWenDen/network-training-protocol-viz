"""生成测试用 pcap 示例文件，覆盖多种协议场景"""
import struct
import os

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "test", "示例抓包文件")
os.makedirs(OUTPUT_DIR, exist_ok=True)

def write_pcap(filepath, packets_data):
    """
    写入标准 PCAP 文件
    packets_data: list of (ts_sec, ts_usec, raw_bytes)
    """
    global_header = struct.pack("<IHHIIII",
        0xA1B2C3D4,  # magic
        2, 0, 0, 0, 65535, 1  # version, Ethernet
    )
    with open(filepath, "wb") as f:
        f.write(global_header)
        for ts_sec, ts_usec, data in packets_data:
            pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data))
            f.write(pkt_hdr + data)


def make_eth_ip_tcp(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                     flags_byte, seq, ack, ts_sec, ts_usec, payload=b""):
    """构建以太网 + IPv4 + TCP 包"""
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    total_len = 20 + 20 + len(payload)
    ip = bytes([
        0x45, 0x00,
        (total_len >> 8) & 0xFF, total_len & 0xFF,
        0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
    ]) + src_ip + dst_ip
    tcp = struct.pack("!HHIIBBHHH",
        src_port, dst_port, seq, ack,
        0x50,  # data offset = 5 (20 bytes)
        flags_byte,
        65535, 0x00, 0x00,
    )
    pkt = eth + ip + tcp + payload
    return (ts_sec, ts_usec, pkt)


def make_eth_ip_udp(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                     ts_sec, ts_usec, payload=b""):
    """构建以太网 + IPv4 + UDP 包"""
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip = bytes([
        0x45, 0x00,
        (total_len >> 8) & 0xFF, total_len & 0xFF,
        0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
    ]) + src_ip + dst_ip
    udp = struct.pack("!HHHH",
        src_port, dst_port, udp_len, 0x0000,  # checksum = 0
    )
    pkt = eth + ip + udp + payload
    return (ts_sec, ts_usec, pkt)


def make_eth_ip_icmp(src_mac, dst_mac, src_ip, dst_ip,
                     icmp_type, icmp_code, ts_sec, ts_usec, payload=b""):
    """构建以太网 + IPv4 + ICMP 包"""
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    icmp_len = 4 + len(payload)
    total_len = 20 + icmp_len
    ip = bytes([
        0x45, 0x00,
        (total_len >> 8) & 0xFF, total_len & 0xFF,
        0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00,
    ]) + src_ip + dst_ip
    icmp = struct.pack("!BBH", icmp_type, icmp_code, 0x0000) + payload
    pkt = eth + ip + icmp
    return (ts_sec, ts_usec, pkt)


def make_eth_arp(src_mac, dst_mac, arp_op, sender_mac, sender_ip, target_mac, target_ip,
                 ts_sec, ts_usec):
    """构建以太网 + ARP 包"""
    eth = dst_mac + src_mac + struct.pack("!H", 0x0806)
    arp = struct.pack("!HHBB", 1, 0x0800, 6, 4)
    arp += struct.pack("!H", arp_op)
    arp += sender_mac + sender_ip + target_mac + target_ip
    return (ts_sec, ts_usec, eth + arp)


def make_dns_query_payload(domain):
    """构建 DNS 查询 payload"""
    txid = struct.pack("!H", 0x1234)
    flags = struct.pack("!H", 0x0100)  # standard query
    qdcount = struct.pack("!H", 1)
    ancount = struct.pack("!H", 0)
    nscount = struct.pack("!H", 0)
    arcount = struct.pack("!H", 0)
    question = b""
    for label in domain.encode("ascii").split(b"."):
        question += bytes([len(label)]) + label
    question += b"\x00"
    question += struct.pack("!HH", 1, 1)  # type A, class IN
    return txid + flags + qdcount + ancount + nscount + arcount + question


def make_dns_response_payload(domain, ip_bytes):
    """构建 DNS 响应 payload（简化版）"""
    txid = struct.pack("!H", 0x1234)
    flags = struct.pack("!H", 0x8180)  # standard response
    qdcount = struct.pack("!H", 1)
    ancount = struct.pack("!H", 1)
    nscount = struct.pack("!H", 0)
    arcount = struct.pack("!H", 0)
    question = b""
    for label in domain.encode("ascii").split(b"."):
        question += bytes([len(label)]) + label
    question += b"\x00"
    question += struct.pack("!HH", 1, 1)
    # Answer: 压缩指针 + type A + class IN + TTL + IP
    answer = struct.pack("!H", 0xC00C)  # 压缩指针指向域名
    answer += struct.pack("!HHIH", 1, 1, 300, 4) + ip_bytes
    return txid + flags + qdcount + ancount + nscount + arcount + question + answer


def make_http_request_payload(method, host, path):
    """构建 HTTP 请求 payload 文本"""
    request = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nConnection: keep-alive\r\n\r\n"
    return request.encode("ascii")


def make_http_response_payload(status_code, status_text, body):
    """构建 HTTP 响应 payload 文本"""
    response = f"HTTP/1.1 {status_code} {status_text}\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nServer: nginx\r\nConnection: keep-alive\r\n\r\n{body}"
    return response.encode("ascii")


# ========== MAC 和 IP 常量 ==========
MAC_CLIENT = bytes([0x00, 0x50, 0x56, 0xC0, 0x00, 0x01])
MAC_SERVER = bytes([0x00, 0x0C, 0x29, 0xAB, 0xCD, 0xEF])
MAC_GATEWAY = bytes([0x00, 0x0C, 0x29, 0x11, 0x22, 0x33])
MAC_DNS = bytes([0x00, 0x0C, 0x29, 0x44, 0x55, 0x66])
MAC_BROADCAST = bytes([0xFF] * 6)

IP_CLIENT  = bytes([192, 168, 1, 100])
IP_SERVER  = bytes([93, 184, 216, 34])   # example.com
IP_GATEWAY = bytes([192, 168, 1, 1])
IP_DNS     = bytes([8, 8, 8, 8])
IP_DHCP    = bytes([192, 168, 1, 254])


# ===================================================================
# 场景1: HTTP 网页访问完整流程
# DNS查询 → DNS应答 → TCP三次握手 → HTTP请求 → HTTP响应 → TCP挥手
# ===================================================================
def gen_scene1_http():
    """核心测试场景：HTTP 网页访问"""
    pkts = []
    t = 0

    # 1) DNS Query: client → DNS server
    pkts.append(make_eth_ip_udp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_DNS, 54321, 53, t, 0,
        make_dns_query_payload("example.com")
    ))
    t += 1

    # 2) DNS Reply
    pkts.append(make_eth_ip_udp(
        MAC_GATEWAY, MAC_CLIENT, IP_DNS, IP_CLIENT, 53, 54321, t, 50000,
        make_dns_response_payload("example.com", IP_SERVER)
    ))
    t += 1

    # 3) TCP SYN
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12345, 80,
        0x02, 1000, 0, t, 0
    ))
    t += 1

    # 4) TCP SYN+ACK
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 12345,
        0x12, 5000, 1001, t, 30000
    ))
    t += 1

    # 5) TCP ACK (握手完成)
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12345, 80,
        0x10, 1001, 5001, t, 0
    ))
    t += 1

    # 6) HTTP GET 请求
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12345, 80,
        0x18, 1001, 5001, t, 0,
        make_http_request_payload("GET", "example.com", "/index.html")
    ))
    t += 1

    # 7) HTTP 200 响应
    body = "<html><body><h1>Hello World</h1></body></html>"
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 12345,
        0x18, 5001, 1001 + len(make_http_request_payload("GET", "example.com", "/index.html")), t, 0,
        make_http_response_payload("200", "OK", body)
    ))
    t += 1

    # 8) TCP FIN (client → server)
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12345, 80,
        0x11, 1200, 5100, t, 0
    ))
    t += 1

    # 9) TCP ACK (server → client)
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 12345,
        0x10, 5100, 1201, t, 30000
    ))
    t += 1

    # 10) TCP FIN (server → client)
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 12345,
        0x11, 5100, 1201, t, 15000
    ))
    t += 1

    # 11) TCP ACK (client → server) — 挥手完成
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12345, 80,
        0x10, 1201, 5101, t, 0
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "01-HTTP网页访问完整流程.pcap"), pkts)
    print(f"[OK] 01-HTTP网页访问完整流程.pcap ({len(pkts)} 包) — DNS + TCP握手 + HTTP + TCP挥手")


# ===================================================================
# 场景2: DHCP 地址获取 (DORA)
# ===================================================================
def gen_scene2_dhcp():
    """DHCP Discover → Offer → Request → ACK"""
    # 构建 DHCP 报文的最小结构
    def make_dhcp(msg_type, xid, yiaddr=b"\x00\x00\x00\x00", ciaddr=b"\x00\x00\x00\x00"):
        op = 1 if msg_type in ("Discover", "Request") else 2  # 1=bootrequest, 2=bootreply
        base = struct.pack("!BBBBIHH", op, 1, 6, 0, xid, 0, 0)
        base += b"\x00" * 4  # ciaddr
        base += yiaddr           # yiaddr
        base += b"\x00" * 4  # siaddr
        base += b"\x00" * 4  # giaddr
        base += MAC_CLIENT + b"\x00" * 10  # chaddr (16 bytes)
        base += b"\x00" * 192       # 填充
        base += b"\x63\x82\x53\x63"  # Magic cookie
        # DHCP Message Type option
        type_map = {"Discover": 1, "Offer": 2, "Request": 3, "ACK": 5}
        base += bytes([53, 1, type_map.get(msg_type, 1)])
        base += bytes([255])  # End option
        return base

    pkts = []
    t = 0

    # 1) DHCP Discover: client → broadcast
    dhcp_discover = make_dhcp("Discover", 0xABCD0001)
    pkts.append(make_eth_ip_udp(
        MAC_CLIENT, MAC_BROADCAST,
        bytes([0, 0, 0, 0]), bytes([255, 255, 255, 255]),
        68, 67, t, 0, dhcp_discover
    ))
    t += 1

    # 2) DHCP Offer: server → client
    dhcp_offer = make_dhcp("Offer", 0xABCD0001, IP_CLIENT)
    pkts.append(make_eth_ip_udp(
        MAC_GATEWAY, MAC_CLIENT, IP_DHCP, IP_CLIENT,
        67, 68, t, 50000, dhcp_offer
    ))
    t += 1

    # 3) DHCP Request
    dhcp_request = make_dhcp("Request", 0xABCD0001, IP_CLIENT)
    pkts.append(make_eth_ip_udp(
        MAC_CLIENT, MAC_BROADCAST,
        bytes([0, 0, 0, 0]), bytes([255, 255, 255, 255]),
        68, 67, t, 0, dhcp_request
    ))
    t += 1

    # 4) DHCP ACK
    dhcp_ack = make_dhcp("ACK", 0xABCD0001, IP_CLIENT)
    pkts.append(make_eth_ip_udp(
        MAC_GATEWAY, MAC_CLIENT, IP_DHCP, IP_CLIENT,
        67, 68, t, 75000, dhcp_ack
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "02-DHCP地址获取DORA流程.pcap"), pkts)
    print(f"[OK] 02-DHCP地址获取DORA流程.pcap ({len(pkts)} 包) — Discover → Offer → Request → ACK")


# ===================================================================
# 场景3: ARP 请求/响应
# ===================================================================
def gen_scene3_arp():
    """ARP 请求和响应"""
    pkts = []

    # ARP Request: who has 192.168.1.1?
    pkts.append(make_eth_arp(
        MAC_CLIENT, MAC_BROADCAST, 1,
        MAC_CLIENT, IP_CLIENT,
        bytes([0]*6), IP_GATEWAY,
        0, 0
    ))

    # ARP Reply: 192.168.1.1 is at MAC_GATEWAY
    pkts.append(make_eth_arp(
        MAC_GATEWAY, MAC_CLIENT, 2,
        MAC_GATEWAY, IP_GATEWAY,
        MAC_CLIENT, IP_CLIENT,
        1, 50000
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "03-ARP地址解析.pcap"), pkts)
    print(f"[OK] 03-ARP地址解析.pcap ({len(pkts)} 包) — ARP Request + Reply")


# ===================================================================
# 场景4: ICMP Ping
# ===================================================================
def gen_scene4_icmp():
    """ICMP Echo Request + Echo Reply (Ping)"""
    pkts = []

    # ICMP Echo Request
    ping_data = struct.pack("!HH", 0x0001, 0x0001) + b"PINGDATA"
    pkts.append(make_eth_ip_icmp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER,
        8, 0, 0, 0, ping_data
    ))

    # ICMP Echo Reply
    pkts.append(make_eth_ip_icmp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT,
        0, 0, 1, 30000, ping_data
    ))

    # 再一组
    pkts.append(make_eth_ip_icmp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER,
        8, 0, 2, 0, struct.pack("!HH", 0x0002, 0x0002) + b"PINGDATA2"
    ))
    pkts.append(make_eth_ip_icmp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT,
        0, 0, 3, 25000, struct.pack("!HH", 0x0002, 0x0002) + b"PINGDATA2"
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "04-ICMP-Ping连通性测试.pcap"), pkts)
    print(f"[OK] 04-ICMP-Ping连通性测试.pcap ({len(pkts)} 包) — Echo Request + Echo Reply")


# ===================================================================
# 场景5: TCP 异常 — 重传 + RST
# ===================================================================
def gen_scene5_tcp_anomaly():
    """TCP 重传和 RST 重置"""
    pkts = []
    t = 0

    # SYN
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12346, 80,
        0x02, 2000, 0, t, 0
    ))
    t += 1

    # SYN+ACK
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 12346,
        0x12, 6000, 2001, t, 30000
    ))
    t += 1

    # ACK
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12346, 80,
        0x10, 2001, 6001, t, 0
    ))
    t += 1

    # 数据包 seq=2001
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12346, 80,
        0x18, 2001, 6001, t, 0, b"HELLO"
    ))
    t += 2  # 模拟超时

    # 重传! 相同 seq=2001
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 12346, 80,
        0x18, 2001, 6001, t, 0, b"HELLO"
    ))
    t += 1

    # RST 重置
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 12346,
        0x04, 6001, 0, t, 50000
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "05-TCP异常-重传与RST.pcap"), pkts)
    print(f"[OK] 05-TCP异常-重传与RST.pcap ({len(pkts)} 包) — 重传 + RST 异常")


# ===================================================================
# 场景6: 多协议混合 — ARP + DNS + TCP + HTTP
# ===================================================================
def gen_scene6_mixed():
    """多协议混合场景，适合全面测试"""
    pkts = []
    t = 0

    # ARP: 客户端询问网关 MAC
    pkts.append(make_eth_arp(
        MAC_CLIENT, MAC_BROADCAST, 1,
        MAC_CLIENT, IP_CLIENT,
        bytes([0]*6), IP_GATEWAY,
        t, 0
    ))
    t += 1
    pkts.append(make_eth_arp(
        MAC_GATEWAY, MAC_CLIENT, 2,
        MAC_GATEWAY, IP_GATEWAY,
        MAC_CLIENT, IP_CLIENT,
        t, 30000
    ))
    t += 1

    # DNS: 查询 www.example.com
    pkts.append(make_eth_ip_udp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_DNS, 54322, 53,
        t, 0, make_dns_query_payload("www.example.com")
    ))
    t += 1
    pkts.append(make_eth_ip_udp(
        MAC_GATEWAY, MAC_CLIENT, IP_DNS, IP_CLIENT, 53, 54322,
        t, 45000, make_dns_response_payload("www.example.com", IP_SERVER)
    ))
    t += 1

    # TCP 握手 (client → server)
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 23456, 80,
        0x02, 3000, 0, t, 0
    ))
    t += 1
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 23456,
        0x12, 7000, 3001, t, 25000
    ))
    t += 1
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 23456, 80,
        0x10, 3001, 7001, t, 0
    ))
    t += 1

    # HTTP GET
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 23456, 80,
        0x18, 3001, 7001, t, 0,
        make_http_request_payload("GET", "www.example.com", "/")
    ))
    t += 1

    # HTTP 200 OK
    body = "<html><body>Welcome</body></html>"
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 23456,
        0x18, 7001, 3001 + len(make_http_request_payload("GET", "www.example.com", "/")),
        t, 15000,
        make_http_response_payload("200", "OK", body)
    ))
    t += 1

    # ICMP Ping 到服务器（验证连通性）
    pkts.append(make_eth_ip_icmp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER,
        8, 0, t, 0, struct.pack("!HH", 0x0001, 0x0001) + b"HELLO"
    ))
    t += 1
    pkts.append(make_eth_ip_icmp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT,
        0, 0, t, 20000, struct.pack("!HH", 0x0001, 0x0001) + b"HELLO"
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "06-多协议混合-ARP+DNS+TCP+HTTP+ICMP.pcap"), pkts)
    print(f"[OK] 06-多协议混合-ARP+DNS+TCP+HTTP+ICMP.pcap ({len(pkts)} 包) — 全面测试")


# ===================================================================
# 场景7: HTTP POST + 302 重定向
# ===================================================================
def gen_scene7_http_post():
    """HTTP POST 请求和 302 重定向"""
    pkts = []
    t = 0

    # 握手
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 34567, 80,
        0x02, 4000, 0, t, 0
    ))
    t += 1
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 34567,
        0x12, 8000, 4001, t, 35000
    ))
    t += 1
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 34567, 80,
        0x10, 4001, 8001, t, 0
    ))
    t += 1

    # HTTP POST
    post_body = "username=admin&password=123456"
    pkts.append(make_eth_ip_tcp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER, 34567, 80,
        0x18, 4001, 8001, t, 0,
        f"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(post_body)}\r\nConnection: close\r\n\r\n{post_body}".encode("ascii")
    ))
    t += 1

    # HTTP 302 重定向
    pkts.append(make_eth_ip_tcp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT, 80, 34567,
        0x18, 8001, 4100, t, 20000,
        "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "07-HTTP-POST与302重定向.pcap"), pkts)
    print(f"[OK] 07-HTTP-POST与302重定向.pcap ({len(pkts)} 包) — POST + 302 重定向")


# ===================================================================
# 场景8: UDP 纯通信（无应用层协议识别）
# ===================================================================
def gen_scene8_udp():
    """UDP 通用通信（非标准端口，测试 UDP 显示）"""
    pkts = []
    t = 0

    # UDP 包：client → server（自定义端口 9999）
    pkts.append(make_eth_ip_udp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER,
        12345, 9999, t, 0, b"Custom UDP data packet"
    ))
    t += 1

    # UDP 包：server → client
    pkts.append(make_eth_ip_udp(
        MAC_GATEWAY, MAC_CLIENT, IP_SERVER, IP_CLIENT,
        9999, 12345, t, 50000, b"Custom UDP response"
    ))
    t += 1

    # UDP 包到 DNS 端口但不含 DNS 内容（边界测试）
    pkts.append(make_eth_ip_udp(
        MAC_CLIENT, MAC_GATEWAY, IP_CLIENT, IP_SERVER,
        11223, 53, t, 0, b"\x00\x00\x00\x00"
    ))

    write_pcap(os.path.join(OUTPUT_DIR, "08-UDP通用通信.pcap"), pkts)
    print(f"[OK] 08-UDP通用通信.pcap ({len(pkts)} 包) — UDP 非标准端口")


# ===================================================================
# 主函数
# ===================================================================
if __name__ == "__main__":
    gen_scene1_http()
    gen_scene2_dhcp()
    gen_scene3_arp()
    gen_scene4_icmp()
    gen_scene5_tcp_anomaly()
    gen_scene6_mixed()
    gen_scene7_http_post()
    gen_scene8_udp()
    print(f"\n=== 共生成 8 个测试文件，存放在: {OUTPUT_DIR} ===")
