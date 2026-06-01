"""pcap 抓包文件解析引擎"""
import struct
from typing import Optional


class PcapParser:
    """解析 .pcap 和 .pcapng 文件，提取各层协议字段"""

    # 协议号映射
    IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
    # 常见端口到应用协议映射
    PORT_PROTOCOLS = {
        80: "HTTP", 8080: "HTTP",
        443: "HTTPS", 8443: "HTTPS",
        53: "DNS",
        67: "DHCP", 68: "DHCP",
        22: "SSH",
        23: "Telnet",
        21: "FTP", 20: "FTP-DATA",
        25: "SMTP", 587: "SMTP",
        110: "POP3",
        143: "IMAP",
    }

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.packets = []
        self._global_header = None
        self._is_pcapng = False
        self._link_type = 1  # 默认 Ethernet

    def parse(self) -> list:
        """解析文件，返回数据包列表"""
        with open(self.file_path, "rb") as f:
            data = f.read()

        if len(data) < 4:
            raise ValueError("文件太小，无法识别格式")

        # 判断文件格式
        magic = struct.unpack("<I", data[0:4])[0]
        if magic == 0xA1B2C3D4:
            self._is_pcapng = False
            return self._parse_pcap(data)
        elif magic == 0xD4C3B2A1:
            self._is_pcapng = False
            return self._parse_pcap_swapped(data)
        elif magic == 0x4D3C2B1A:
            self._is_pcapng = True
            return self._parse_pcapng(data)
        elif magic == 0x0A0D0D0A:
            self._is_pcapng = True
            return self._parse_pcapng(data)
        else:
            raise ValueError(f"不支持的文件格式，魔数: {hex(magic)}")

    def _determine_app_protocol(self, src_port: int, dst_port: int, transport: str) -> str:
        """根据端口号判断应用层协议"""
        for port in (src_port, dst_port):
            if port in self.PORT_PROTOCOLS:
                return self.PORT_PROTOCOLS[port]
        return transport

    def _make_info(self, protocol: str, src_ip: str, dst_ip: str,
                   src_port: int, dst_port: int, flags: str, raw: dict) -> str:
        """生成数据包摘要信息"""
        if protocol == "TCP":
            flag_str = f" [{flags}]" if flags else ""
            return f"{src_ip}:{src_port} → {dst_ip}:{dst_port}{flag_str}"
        elif protocol == "UDP":
            return f"{src_ip}:{src_port} → {dst_ip}:{dst_port}"
        elif protocol == "ICMP":
            icmp_type = raw.get("icmp_type", "")
            return f"{src_ip} → {dst_ip} {icmp_type}"
        elif protocol == "ARP":
            arp_op = raw.get("arp_op", "")
            return f"{raw.get('arp_src_ip', '')} → {raw.get('arp_dst_ip', '')} {arp_op}"
        elif protocol == "DNS":
            return f"{src_ip} → {dst_ip} DNS"
        elif protocol == "HTTP":
            return f"{src_ip}:{src_port} → {dst_ip}:{dst_port} HTTP"
        elif protocol == "DHCP":
            return f"{src_ip}:{src_port} → {dst_ip}:{dst_port} DHCP"
        else:
            return f"{src_ip} → {dst_ip}"

    # ================== PCAP 格式解析 ==================

    def _parse_pcap(self, data: bytes) -> list:
        """解析标准 PCAP 格式（小端）"""
        results = []
        offset = 24  # 跳过 Global Header (24 bytes)
        self._link_type = struct.unpack("<I", data[20:24])[0]
        pkt_idx = 0

        while offset < len(data):
            if offset + 16 > len(data):
                break

            # Packet Header: 16 bytes
            ts_sec = struct.unpack("<I", data[offset:offset + 4])[0]
            ts_usec = struct.unpack("<I", data[offset + 4:offset + 8])[0]
            incl_len = struct.unpack("<I", data[offset + 8:offset + 12])[0]
            orig_len = struct.unpack("<I", data[offset + 12:offset + 16])[0]
            offset += 16

            if offset + incl_len > len(data):
                break

            timestamp = ts_sec + ts_usec / 1_000_000.0
            pkt_data = data[offset:offset + incl_len]
            offset += incl_len

            if self._link_type == 1:  # Ethernet
                parsed = self._parse_ethernet(pkt_data, timestamp, pkt_idx)
            else:
                parsed = {
                    "timestamp": timestamp,
                    "protocol": "Raw",
                    "length": incl_len,
                    "info": f"LinkType {self._link_type} 数据",
                    "raw_data": {},
                }

            results.append(parsed)
            pkt_idx += 1

        return results

    def _parse_pcap_swapped(self, data: bytes) -> list:
        """解析字节交换的 PCAP 格式（大端）"""
        results = []
        offset = 24
        self._link_type = struct.unpack(">I", data[20:24])[0]
        pkt_idx = 0

        while offset < len(data):
            if offset + 16 > len(data):
                break

            ts_sec = struct.unpack(">I", data[offset:offset + 4])[0]
            ts_usec = struct.unpack(">I", data[offset + 4:offset + 8])[0]
            incl_len = struct.unpack(">I", data[offset + 8:offset + 12])[0]
            orig_len = struct.unpack(">I", data[offset + 12:offset + 16])[0]
            offset += 16

            if offset + incl_len > len(data):
                break

            timestamp = ts_sec + ts_usec / 1_000_000.0
            pkt_data = data[offset:offset + incl_len]
            offset += incl_len

            if self._link_type == 1:
                parsed = self._parse_ethernet(pkt_data, timestamp, pkt_idx)
            else:
                parsed = {
                    "timestamp": timestamp,
                    "protocol": "Raw",
                    "length": incl_len,
                    "info": f"LinkType {self._link_type} 数据",
                    "raw_data": {},
                }

            results.append(parsed)
            pkt_idx += 1

        return results

    # ================== PCAPNG 格式解析（简化版）==================

    def _parse_pcapng(self, data: bytes) -> list:
        """解析 PCAPNG 格式"""
        results = []
        offset = 0
        pkt_idx = 0
        self._link_type = 1
        byte_order = "<"  # 默认小端

        # 先读 Section Header Block 判断字节序
        if len(data) >= 8:
            btype = struct.unpack("<I", data[4:8])[0]
            if btype == 0x0A0D0D0A:
                byte_order = "<"
            else:
                byte_order = ">"

        while offset < len(data):
            if offset + 8 > len(data):
                break

            block_type = struct.unpack(f"{byte_order}I", data[offset:offset + 4])[0]
            block_len = struct.unpack(f"{byte_order}I", data[offset + 4:offset + 8])[0]

            if block_len < 8 or offset + block_len > len(data):
                break

            # Interface Description Block (0x00000001)
            if block_type == 0x00000001 and block_len >= 16:
                self._link_type = struct.unpack(f"{byte_order}H", data[offset + 8:offset + 10])[0]

            # Enhanced Packet Block (0x00000006)
            elif block_type == 0x00000006 and block_len >= 28:
                iface_id = struct.unpack(f"{byte_order}I", data[offset + 8:offset + 12])[0]
                ts_high = struct.unpack(f"{byte_order}I", data[offset + 12:offset + 16])[0]
                ts_low = struct.unpack(f"{byte_order}I", data[offset + 16:offset + 20])[0]
                cap_len = struct.unpack(f"{byte_order}I", data[offset + 20:offset + 24])[0]
                orig_len = struct.unpack(f"{byte_order}I", data[offset + 24:offset + 28])[0]

                timestamp = ts_high + ts_low / 1_000_000_000.0  # 纳秒精度
                pkt_data = data[offset + 28:offset + 28 + cap_len]

                if self._link_type == 1:
                    parsed = self._parse_ethernet(pkt_data, timestamp, pkt_idx)
                else:
                    parsed = {
                        "timestamp": timestamp,
                        "protocol": "Raw",
                        "length": cap_len,
                        "info": f"LinkType {self._link_type} 数据",
                        "raw_data": {},
                    }

                results.append(parsed)
                pkt_idx += 1

            offset += block_len

        return results

    # ================== 协议解析（纯手动解析，无需 scapy 运行时依赖）==================

    def _parse_ethernet(self, data: bytes, timestamp: float, pkt_idx: int) -> dict:
        """解析以太网帧"""
        if len(data) < 14:
            return self._empty_packet(timestamp, "Unknown")

        dst_mac = ":".join(f"{b:02x}" for b in data[0:6])
        src_mac = ":".join(f"{b:02x}" for b in data[6:12])
        ethertype = struct.unpack("!H", data[12:14])[0]
        payload = data[14:]

        # IPv4 (0x0800)
        if ethertype == 0x0800:
            return self._parse_ipv4(payload, timestamp, pkt_idx, src_mac, dst_mac)
        # ARP (0x0806)
        elif ethertype == 0x0806:
            return self._parse_arp(payload, timestamp, pkt_idx, src_mac, dst_mac)
        # IPv6 (0x86DD)
        elif ethertype == 0x86DD:
            return self._parse_ipv6(payload, timestamp, pkt_idx, src_mac, dst_mac)
        else:
            return {
                "timestamp": timestamp,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "src_ip": "",
                "dst_ip": "",
                "src_port": 0,
                "dst_port": 0,
                "protocol": f"EtherType({hex(ethertype)})",
                "length": len(data),
                "info": f"{src_mac} → {dst_mac} EtherType={hex(ethertype)}",
                "flags": "",
                "raw_data": {"ethertype": ethertype},
            }

    def _parse_ipv4(self, data: bytes, timestamp: float, pkt_idx: int,
                    src_mac: str, dst_mac: str) -> dict:
        """解析 IPv4 头部"""
        if len(data) < 20:
            return self._empty_packet(timestamp, "IP")

        version_ihl = data[0]
        ihl = (version_ihl & 0x0F) * 4
        total_len = struct.unpack("!H", data[2:4])[0]
        ttl = data[8]
        proto = data[9]
        src_ip = ".".join(str(b) for b in data[12:16])
        dst_ip = ".".join(str(b) for b in data[16:20])

        if ihl > len(data):
            ihl = 20
        payload = data[ihl:total_len] if total_len <= len(data) else data[ihl:]

        proto_name = self.IP_PROTOCOLS.get(proto, f"IP-{proto}")

        # ICMP
        if proto == 1:
            return self._parse_icmp(payload, timestamp, src_mac, dst_mac, src_ip, dst_ip)
        # TCP
        elif proto == 6:
            return self._parse_tcp(payload, timestamp, src_mac, dst_mac, src_ip, dst_ip)
        # UDP
        elif proto == 17:
            return self._parse_udp(payload, timestamp, src_mac, dst_mac, src_ip, dst_ip)
        else:
            return {
                "timestamp": timestamp,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": 0,
                "dst_port": 0,
                "protocol": proto_name,
                "length": total_len,
                "info": f"{src_ip} → {dst_ip} {proto_name}",
                "flags": "",
                "raw_data": {"ttl": ttl, "proto": proto},
            }

    def _parse_ipv6(self, data: bytes, timestamp: float, pkt_idx: int,
                    src_mac: str, dst_mac: str) -> dict:
        """解析 IPv6 头部"""
        if len(data) < 40:
            return self._empty_packet(timestamp, "IPv6")

        payload_len = struct.unpack("!H", data[4:6])[0]
        next_header = data[6]
        hop_limit = data[7]
        src_ip = ":".join(f"{struct.unpack('!H', data[8 + i * 2:10 + i * 2])[0]:x}" for i in range(8))
        dst_ip = ":".join(f"{struct.unpack('!H', data[24 + i * 2:26 + i * 2])[0]:x}" for i in range(8))

        payload = data[40:40 + payload_len] if 40 + payload_len <= len(data) else data[40:]

        proto_name = self.IP_PROTOCOLS.get(next_header, f"IPv6-{next_header}")
        if next_header == 6:
            return self._parse_tcp(payload, timestamp, src_mac, dst_mac, src_ip, dst_ip)
        elif next_header == 17:
            return self._parse_udp(payload, timestamp, src_mac, dst_mac, src_ip, dst_ip)
        elif next_header == 1:
            return self._parse_icmp(payload, timestamp, src_mac, dst_mac, src_ip, dst_ip)
        else:
            return {
                "timestamp": timestamp,
                "src_mac": src_mac, "dst_mac": dst_mac,
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": 0, "dst_port": 0,
                "protocol": proto_name,
                "length": payload_len + 40,
                "info": f"{src_ip} → {dst_ip} {proto_name}",
                "flags": "",
                "raw_data": {"next_header": next_header, "hop_limit": hop_limit},
            }

    def _parse_arp(self, data: bytes, timestamp: float, pkt_idx: int,
                   src_mac: str, dst_mac: str) -> dict:
        """解析 ARP 协议"""
        if len(data) < 28:
            return self._empty_packet(timestamp, "ARP")

        htype = struct.unpack("!H", data[0:2])[0]
        ptype = struct.unpack("!H", data[2:4])[0]
        hlen = data[4]
        plen = data[5]
        opcode = struct.unpack("!H", data[6:8])[0]

        arp_src_mac = ":".join(f"{b:02x}" for b in data[8:14])
        arp_src_ip = ".".join(str(b) for b in data[14:18])
        arp_dst_mac = ":".join(f"{b:02x}" for b in data[18:24])
        arp_dst_ip = ".".join(str(b) for b in data[24:28])

        if opcode == 1:
            op_name = "ARP Request"
        elif opcode == 2:
            op_name = "ARP Reply"
        else:
            op_name = f"ARP({opcode})"

        return {
            "timestamp": timestamp,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "src_ip": arp_src_ip,
            "dst_ip": arp_dst_ip,
            "src_port": 0,
            "dst_port": 0,
            "protocol": "ARP",
            "length": 28 + 14,
            "info": f"{arp_src_ip} → {arp_dst_ip} {op_name}",
            "flags": "",
            "raw_data": {
                "arp_op": op_name,
                "arp_src_mac": arp_src_mac,
                "arp_dst_mac": arp_dst_mac,
                "arp_src_ip": arp_src_ip,
                "arp_dst_ip": arp_dst_ip,
                "opcode": opcode,
            },
        }

    def _parse_tcp(self, data: bytes, timestamp: float,
                   src_mac: str, dst_mac: str, src_ip: str, dst_ip: str) -> dict:
        """解析 TCP 头部"""
        if len(data) < 20:
            return {
                "timestamp": timestamp,
                "src_mac": src_mac, "dst_mac": dst_mac,
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": 0, "dst_port": 0,
                "protocol": "TCP",
                "length": len(data),
                "info": f"{src_ip} → {dst_ip} TCP",
                "flags": "",
                "raw_data": {},
            }

        src_port = struct.unpack("!H", data[0:2])[0]
        dst_port = struct.unpack("!H", data[2:4])[0]
        seq = struct.unpack("!I", data[4:8])[0]
        ack = struct.unpack("!I", data[8:12])[0]
        data_offset = ((data[12] & 0xF0) >> 4) * 4
        flags_byte = data[13]

        flag_names = []
        if flags_byte & 0x01: flag_names.append("FIN")
        if flags_byte & 0x02: flag_names.append("SYN")
        if flags_byte & 0x04: flag_names.append("RST")
        if flags_byte & 0x08: flag_names.append("PSH")
        if flags_byte & 0x10: flag_names.append("ACK")
        if flags_byte & 0x20: flag_names.append("URG")
        flags_str = ",".join(flag_names) if flag_names else ""

        window = struct.unpack("!H", data[14:16])[0]

        # 应用层数据
        if data_offset > len(data):
            data_offset = 20
        app_data = data[data_offset:]

        # 判断应用协议和解析应用层
        app_proto = self._determine_app_protocol(src_port, dst_port, "TCP")
        app_raw = {}
        if app_proto == "HTTP" and app_data:
            app_raw = self._parse_http(app_data)
        elif app_proto == "DNS" and app_data:
            app_raw = self._parse_dns_over_tcp(app_data)

        raw_data = {
            "seq": seq, "ack": ack,
            "window": window,
            "flags_raw": flags_byte,
            "data_offset": data_offset,
        }
        raw_data.update(app_raw)

        info = self._make_app_info(app_proto, src_ip, dst_ip, src_port, dst_port, flags_str, app_raw)

        return {
            "timestamp": timestamp,
            "src_mac": src_mac, "dst_mac": dst_mac,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "protocol": app_proto if app_proto in ("HTTP", "DNS") else "TCP",
            "length": len(data),
            "info": info if info else self._make_info("TCP", src_ip, dst_ip, src_port, dst_port, flags_str, {}),
            "flags": flags_str,
            "raw_data": raw_data,
        }

    def _parse_udp(self, data: bytes, timestamp: float,
                   src_mac: str, dst_mac: str, src_ip: str, dst_ip: str) -> dict:
        """解析 UDP 头部"""
        if len(data) < 8:
            return {
                "timestamp": timestamp,
                "src_mac": src_mac, "dst_mac": dst_mac,
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": 0, "dst_port": 0,
                "protocol": "UDP",
                "length": len(data),
                "info": f"{src_ip} → {dst_ip} UDP",
                "flags": "",
                "raw_data": {},
            }

        src_port = struct.unpack("!H", data[0:2])[0]
        dst_port = struct.unpack("!H", data[2:4])[0]
        length = struct.unpack("!H", data[4:6])[0]

        app_data = data[8:length] if length <= len(data) else data[8:]

        # 判断应用协议
        app_proto = self._determine_app_protocol(src_port, dst_port, "UDP")
        app_raw = {}

        if app_proto == "DNS" and app_data:
            app_raw = self._parse_dns(app_data)
            app_proto = "DNS"
        elif app_proto == "DHCP" and app_data:
            app_raw = self._parse_dhcp(app_data)
            app_proto = "DHCP"

        raw_data = {"udp_length": length}
        raw_data.update(app_raw)

        info = self._make_app_info(app_proto, src_ip, dst_ip, src_port, dst_port, "", app_raw)

        return {
            "timestamp": timestamp,
            "src_mac": src_mac, "dst_mac": dst_mac,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "protocol": app_proto if app_proto in ("DNS", "DHCP") else "UDP",
            "length": length,
            "info": info if info else f"{src_ip}:{src_port} → {dst_ip}:{dst_port} UDP",
            "flags": "",
            "raw_data": raw_data,
        }

    def _parse_icmp(self, data: bytes, timestamp: float,
                    src_mac: str, dst_mac: str, src_ip: str, dst_ip: str) -> dict:
        """解析 ICMP 头部"""
        if len(data) < 4:
            return self._empty_packet(timestamp, "ICMP")

        icmp_type = data[0]
        icmp_code = data[1]

        type_names = {
            0: "Echo Reply", 8: "Echo Request",
            3: "Destination Unreachable", 11: "Time Exceeded",
            5: "Redirect",
        }
        type_name = type_names.get(icmp_type, f"ICMP Type({icmp_type})")

        return {
            "timestamp": timestamp,
            "src_mac": src_mac, "dst_mac": dst_mac,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": 0, "dst_port": 0,
            "protocol": "ICMP",
            "length": len(data),
            "info": f"{src_ip} → {dst_ip} {type_name}",
            "flags": "",
            "raw_data": {
                "icmp_type": type_name,
                "icmp_type_num": icmp_type,
                "icmp_code": icmp_code,
            },
        }

    # ================== 应用层解析 ==================

    def _parse_dns(self, data: bytes) -> dict:
        """解析 DNS 报文（UDP）"""
        if len(data) < 12:
            return {}
        txid = struct.unpack("!H", data[0:2])[0]
        flags = struct.unpack("!H", data[2:4])[0]
        qdcount = struct.unpack("!H", data[4:6])[0]
        ancount = struct.unpack("!H", data[6:8])[0]

        is_query = (flags & 0x8000) == 0

        # 解析查询域名
        queries = []
        offset = 12
        for _ in range(min(qdcount, 10)):
            if offset >= len(data):
                break
            labels = []
            while offset < len(data) and data[offset] != 0:
                length = data[offset]
                if length & 0xC0:  # 压缩指针
                    offset += 2
                    break
                offset += 1
                if offset + length <= len(data):
                    labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
                    offset += length
            if offset < len(data) and data[offset] == 0:
                offset += 1
            if labels:
                queries.append(".".join(labels))
            if offset < len(data):
                offset += 4  # 跳过 type + class

        # 解析应答
        answers = []
        for _ in range(min(ancount, 10)):
            if offset >= len(data):
                break
            if offset < len(data) and data[offset] & 0xC0:
                offset += 2  # 压缩指针
            else:
                while offset < len(data) and data[offset] != 0:
                    offset += data[offset] + 1
                offset += 1
            if offset + 10 > len(data):
                break
            rtype = struct.unpack("!H", data[offset:offset + 2])[0]
            rclass = struct.unpack("!H", data[offset + 2:offset + 4])[0]
            rdlength = struct.unpack("!H", data[offset + 8:offset + 10])[0]
            offset += 10
            if rtype == 1 and rdlength == 4 and offset + 4 <= len(data):  # A 记录
                answers.append(".".join(str(b) for b in data[offset:offset + 4]))
            elif rtype == 28 and rdlength == 16 and offset + 16 <= len(data):  # AAAA
                answers.append(":".join(f"{struct.unpack('!H', data[offset + i * 2:offset + i * 2 + 2])[0]:x}" for i in range(8)))
            elif rtype == 5:  # CNAME
                # 简化处理
                answers.append("<CNAME>")
            else:
                answers.append(f"<Type {rtype}>")
            offset += rdlength

        return {
            "dns_txid": txid,
            "dns_flags": flags,
            "dns_is_query": is_query,
            "dns_queries": queries,
            "dns_answers": answers,
            "dns_query_name": queries[0] if queries else "",
            "dns_answer_ip": answers[0] if answers else "",
        }

    def _parse_dns_over_tcp(self, data: bytes) -> dict:
        """解析 DNS over TCP（前 2 字节是长度）"""
        if len(data) < 14:
            return {}
        dns_len = struct.unpack("!H", data[0:2])[0]
        if 2 + dns_len <= len(data):
            return self._parse_dns(data[2:2 + dns_len])
        return {}

    def _parse_dhcp(self, data: bytes) -> dict:
        """解析 DHCP 报文"""
        if len(data) < 240:
            return {}

        op = data[0]
        htype = data[1]
        hlen = data[2]
        hops = data[3]
        xid = struct.unpack("!I", data[4:8])[0]
        ciaddr = ".".join(str(b) for b in data[12:16])
        yiaddr = ".".join(str(b) for b in data[16:20])
        siaddr = ".".join(str(b) for b in data[20:24])
        giaddr = ".".join(str(b) for b in data[24:28])
        chaddr = ":".join(f"{b:02x}" for b in data[28:44])

        # DHCP 消息类型
        msg_type_map = {1: "Discover", 2: "Offer", 3: "Request", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
        msg_type = "Unknown"
        options = data[240:]
        i = 0
        while i < len(options):
            opt_code = options[i]
            if opt_code == 255:
                break  # End
            if opt_code == 0:
                i += 1
                continue  # Padding
            if i + 1 >= len(options):
                break
            opt_len = options[i + 1]
            if opt_code == 53 and opt_len >= 1 and i + 2 < len(options):
                msg_type = msg_type_map.get(options[i + 2], f"DHCP({options[i + 2]})")
            i += 2 + opt_len

        return {
            "dhcp_op": "Request" if op == 1 else "Reply",
            "dhcp_xid": xid,
            "dhcp_ciaddr": ciaddr,
            "dhcp_yiaddr": yiaddr,
            "dhcp_chaddr": chaddr,
            "dhcp_msg_type": msg_type,
        }

    def _parse_http(self, data: bytes) -> dict:
        """解析 HTTP 报文"""
        try:
            text = data.decode("ascii", errors="replace")
        except Exception:
            return {}

        lines = text.split("\r\n")
        result = {"http_method": "", "http_url": "", "http_status": "", "http_headers": {}}

        # 判断是请求还是响应
        first_line = lines[0] if lines else ""
        if first_line.startswith("HTTP/"):
            # 响应
            parts = first_line.split(" ", 2)
            result["http_status"] = parts[1] if len(parts) > 1 else ""
        elif " " in first_line:
            # 请求
            parts = first_line.split(" ")
            result["http_method"] = parts[0] if len(parts) > 0 else ""
            result["http_url"] = parts[1] if len(parts) > 1 else ""

        # 解析头部
        for line in lines[1:]:
            if not line.strip():
                break
            if ":" in line:
                key, value = line.split(":", 1)
                result["http_headers"][key.strip()] = value.strip()

        return result

    def _make_app_info(self, app_proto: str, src_ip: str, dst_ip: str,
                       src_port: int, dst_port: int, flags: str, raw: dict) -> str:
        """生成应用层摘要信息"""
        if app_proto == "DNS":
            qname = raw.get("dns_query_name", "")
            qtype = "Query" if raw.get("dns_is_query") else "Response"
            answers = raw.get("dns_answers", [])
            ans_str = f" → {', '.join(answers)}" if answers else ""
            return f"DNS {qtype}: {qname}{ans_str}" if qname else f"DNS {qtype}"
        elif app_proto == "DHCP":
            msg = raw.get("dhcp_msg_type", "")
            yiaddr = raw.get("dhcp_yiaddr", "")
            return f"DHCP {msg}" + (f" ({yiaddr})" if yiaddr and yiaddr != "0.0.0.0" else "")
        elif app_proto == "HTTP":
            method = raw.get("http_method", "")
            url = raw.get("http_url", "")
            status = raw.get("http_status", "")
            if method:
                return f"HTTP {method} {url}" if url else f"HTTP {method}"
            elif status:
                return f"HTTP {status}"
            return "HTTP"
        return ""

    def _empty_packet(self, timestamp: float, protocol: str) -> dict:
        """空数据包占位"""
        return {
            "timestamp": timestamp,
            "src_mac": "", "dst_mac": "",
            "src_ip": "", "dst_ip": "",
            "src_port": 0, "dst_port": 0,
            "protocol": protocol,
            "length": 0,
            "info": "",
            "flags": "",
            "raw_data": {},
        }
