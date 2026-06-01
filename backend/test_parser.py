"""pcap 解析器单元测试"""
import os
import sys
import struct

# 确保 backend 目录在 path 中
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from services.pcap_parser import PcapParser


def create_test_pcap() -> str:
    """创建一个简单的测试 pcap 文件（包含以太网 + IP + TCP 包）"""
    filepath = os.path.join(os.path.dirname(__file__), "test_sample.pcap")

    # PCAP 全局头
    global_header = struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,  # magic
        2, 0,         # version major/minor
        0,            # thiszone
        0,            # sigfigs
        65535,        # snaplen
        1,            # Ethernet
    )

    # 构建一个简单的以太网 + IPv4 + TCP (SYN) 数据包
    # 以太网头部 (14 bytes)
    dst_mac = bytes([0x00, 0x0c, 0x29, 0xab, 0xcd, 0xef])
    src_mac = bytes([0x00, 0x50, 0x56, 0xc0, 0x00, 0x01])
    ethertype = struct.pack("!H", 0x0800)  # IPv4

    # IPv4 头部 (20 bytes)
    ip_header = bytes([
        0x45,       # Version + IHL
        0x00,       # DSCP + ECN
        0x00, 0x34, # Total Length (52)
        0x00, 0x01, # Identification
        0x00, 0x00, # Flags + Fragment Offset
        0x40,       # TTL (64)
        0x06,       # Protocol (TCP)
        0x00, 0x00, # Header Checksum (placeholder)
        0xC0, 0xA8, 0x01, 0x0A,  # Src IP: 192.168.1.10
        0xC0, 0xA8, 0x01, 0x01,  # Dst IP: 192.168.1.1
    ])

    # TCP 头部 (SYN, 20 bytes minimum)
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        12345,  # Src Port
        4433,   # Dst Port (non-standard to keep protocol as TCP)
        1000,   # Seq
        0,      # Ack
        0x50,   # Data Offset (5 * 4 = 20)
        0x02,   # Flags (SYN)
        65535,  # Window
        0x00,   # Checksum (placeholder)
        0x00,   # Urgent Pointer
    )

    packet = dst_mac + src_mac + ethertype + ip_header + tcp_header
    ts_sec = 1000
    ts_usec = 0
    incl_len = len(packet)
    orig_len = len(packet)

    packet_header = struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len)

    # 再做一个第二个包：SYN+ACK 反向
    ip_header2 = bytes([
        0x45, 0x00, 0x00, 0x34, 0x00, 0x02,
        0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
        0xC0, 0xA8, 0x01, 0x01,  # Src: 192.168.1.1
        0xC0, 0xA8, 0x01, 0x0A,  # Dst: 192.168.1.10
    ])
    tcp_header2 = struct.pack(
        "!HHIIBBHHH",
        4433, 12345, 5000, 1001, 0x50, 0x12, 65535, 0x00, 0x00,  # SYN+ACK
    )
    packet2 = dst_mac + src_mac + ethertype + ip_header2 + tcp_header2
    ts_sec2 = 1000
    ts_usec2 = 50000
    packet_header2 = struct.pack("<IIII", ts_sec2, ts_usec2, len(packet2), len(packet2))

    with open(filepath, "wb") as f:
        f.write(global_header + packet_header + packet + packet_header2 + packet2)

    return filepath


def test_parse_pcap():
    """测试解析 pcap 文件"""
    filepath = create_test_pcap()
    parser = PcapParser(filepath)
    packets = parser.parse()

    assert len(packets) == 2, f"Expected 2 packets, got {len(packets)}"

    # 第一个包
    pkt1 = packets[0]
    assert pkt1["protocol"] == "TCP", f"Expected TCP, got {pkt1['protocol']}"
    assert pkt1["src_ip"] == "192.168.1.10"
    assert pkt1["dst_ip"] == "192.168.1.1"
    assert pkt1["src_port"] == 12345
    assert pkt1["dst_port"] == 4433
    assert "SYN" in pkt1["flags"]
    assert pkt1["timestamp"] == 1000.0

    # 第二个包
    pkt2 = packets[1]
    assert pkt2["protocol"] == "TCP"
    assert pkt2["src_ip"] == "192.168.1.1"
    assert pkt2["dst_ip"] == "192.168.1.10"
    assert "SYN" in pkt2["flags"]
    assert "ACK" in pkt2["flags"]
    assert pkt2["timestamp"] == 1000.05

    # 清理
    os.remove(filepath)
    print("[OK] test_parse_pcap 通过")


def test_parse_arp():
    """测试 ARP 解析"""
    filepath = os.path.join(os.path.dirname(__file__), "test_arp.pcap")

    # 简化 ARP 包
    dst_mac = bytes([0xFF] * 6)
    src_mac = bytes([0x00, 0x50, 0x56, 0xc0, 0x00, 0x01])
    ethertype = struct.pack("!H", 0x0806)  # ARP

    arp_body = struct.pack(
        "!HHBB",
        1,     # Hardware type: Ethernet
        0x0800, # Protocol type: IPv4
        6,     # Hardware len
        4,     # Protocol len
    ) + struct.pack("!H", 1)  # Opcode: Request
    arp_body += bytes([0x00, 0x50, 0x56, 0xc0, 0x00, 0x01])  # Sender MAC
    arp_body += bytes([192, 168, 1, 10])  # Sender IP
    arp_body += bytes([0x00] * 6)  # Target MAC (zero)
    arp_body += bytes([192, 168, 1, 1])  # Target IP

    packet = dst_mac + src_mac + ethertype + arp_body

    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 0, 0, 0, 65535, 1)
    packet_header = struct.pack("<IIII", 1000, 0, len(packet), len(packet))

    with open(filepath, "wb") as f:
        f.write(global_header + packet_header + packet)

    parser = PcapParser(filepath)
    packets = parser.parse()
    assert len(packets) == 1
    assert packets[0]["protocol"] == "ARP"
    assert "ARP Request" in packets[0]["info"]

    os.remove(filepath)
    print("[OK] test_parse_arp 通过")


def test_empty_file():
    """测试空文件"""
    filepath = os.path.join(os.path.dirname(__file__), "test_empty.pcap")
    with open(filepath, "wb") as f:
        f.write(b"")

    parser = PcapParser(filepath)
    try:
        parser.parse()
        assert False, "Should have raised ValueError"
    except ValueError:
        pass

    os.remove(filepath)
    print("[OK] test_empty_file 通过")


if __name__ == "__main__":
    test_parse_pcap()
    test_parse_arp()
    test_empty_file()
    print("\n=== 所有测试通过! ===")
