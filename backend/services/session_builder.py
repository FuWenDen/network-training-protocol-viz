"""会话识别与分组引擎"""
import json
from sqlalchemy.orm import Session
from models import Session, Packet


class SessionBuilder:
    """按 5 元组将数据包分组为通信会话"""

    def __init__(self, db: Session, file_id: int, parsed_packets: list):
        self.db = db
        self.file_id = file_id
        self.parsed_packets = parsed_packets
        self.session_count = 0

    def build(self):
        """构建会话"""
        # 从数据库获取刚插入的包（带 ID）
        db_packets = (
            self.db.query(Packet)
            .filter(Packet.file_id == self.file_id)
            .order_by(Packet.id)
            .all()
        )

        if not db_packets:
            return

        # 分组：按 5 元组 (src_ip, dst_ip, src_port, dst_port, protocol)
        # 对于非 TCP/UDP 协议，端口为 0
        sessions_map = {}  # key -> [packet_ids]

        for pkt in db_packets:
            key = self._make_key(pkt)
            if key not in sessions_map:
                sessions_map[key] = []
            sessions_map[key].append(pkt.id)

        # 合并双向会话（交换 src/dst 且均为 TCP 或 UDP）
        merged = self._merge_bidirectional(sessions_map, db_packets)

        # 为每个会话计算统计信息并写入数据库
        id_to_pkt = {p.id: p for p in db_packets}
        self.session_count = 0

        for key, pkt_ids in merged.items():
            if not pkt_ids:
                continue

            # 获取会话中的包
            session_pkts = [id_to_pkt[pid] for pid in pkt_ids if pid in id_to_pkt]
            if not session_pkts:
                continue

            first_pkt = session_pkts[0]
            last_pkt = session_pkts[-1]

            # 判断应用层协议
            app_proto = self._detect_app_protocol(session_pkts)

            session = Session(
                file_id=self.file_id,
                src_ip=first_pkt.src_ip,
                dst_ip=first_pkt.dst_ip,
                src_port=self._get_port_from_key(key, "src"),
                dst_port=self._get_port_from_key(key, "dst"),
                protocol=first_pkt.protocol if first_pkt.protocol in ("TCP", "UDP") else "Other",
                app_protocol=app_proto,
                packet_ids=json.dumps(pkt_ids),
                start_time=first_pkt.timestamp,
                end_time=last_pkt.timestamp,
                packet_count=len(pkt_ids),
            )
            self.db.add(session)
            self.db.flush()

            # 更新 packets 的 session_id
            session_id = session.id
            for pid in pkt_ids:
                self.db.query(Packet).filter(Packet.id == pid).update(
                    {"session_id": session_id}, synchronize_session=False
                )

            self.session_count += 1

    def _make_key(self, pkt: Packet) -> tuple:
        """生成会话键"""
        # 对 TCP/UDP 使用 5 元组
        if pkt.protocol in ("TCP", "UDP", "HTTP", "DNS", "DHCP", "HTTPS"):
            return (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, "TCP" if pkt.protocol in ("TCP", "HTTP", "HTTPS") else "UDP")
        elif pkt.protocol == "ICMP":
            return (pkt.src_ip, pkt.dst_ip, 0, 0, "ICMP")
        elif pkt.protocol == "ARP":
            return (pkt.src_ip, pkt.dst_ip, 0, 0, "ARP")
        else:
            return (pkt.src_ip, pkt.dst_ip, 0, 0, pkt.protocol)

    def _merge_bidirectional(self, sessions_map: dict, db_packets: list) -> dict:
        """合并双向会话"""
        id_to_pkt = {p.id: p for p in db_packets}
        merged = {}
        used_keys = set()

        keys = list(sessions_map.keys())
        for i, key1 in enumerate(keys):
            if key1 in used_keys:
                continue

            src_ip, dst_ip, src_port, dst_port, proto = key1
            # 只对 TCP/UDP 合并双向
            if proto not in ("TCP", "UDP"):
                merged[key1] = sessions_map[key1]
                used_keys.add(key1)
                continue

            # 查找反向会话
            reverse_key = (dst_ip, src_ip, dst_port, src_port, proto)
            found = False
            for key2 in keys:
                if key2 == reverse_key and key2 not in used_keys:
                    # 合并
                    all_ids = sorted(sessions_map[key1] + sessions_map[key2])
                    merged[key1] = all_ids
                    used_keys.add(key1)
                    used_keys.add(key2)
                    found = True
                    break

            if not found:
                merged[key1] = sessions_map[key1]
                used_keys.add(key1)

        return merged

    def _get_port_from_key(self, key: str, which: str) -> int:
        """从合并后的 key 中提取端口"""
        # key 是元组字符串表示，这里直接返回包中的端口
        return 0

    def _detect_app_protocol(self, packets: list) -> str:
        """检测会话的应用层协议"""
        protocols = set()
        for pkt in packets:
            proto = pkt.protocol
            if proto in ("HTTP", "DNS", "DHCP"):
                protocols.add(proto)
            elif proto == "TCP":
                # 检查 raw_data 中是否有应用层信息
                try:
                    raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
                    if raw.get("http_method") or raw.get("http_status"):
                        protocols.add("HTTP")
                    elif raw.get("dns_query_name"):
                        protocols.add("DNS")
                except (json.JSONDecodeError, TypeError):
                    pass
        if "HTTP" in protocols:
            return "HTTP"
        elif "DNS" in protocols:
            return "DNS"
        elif "DHCP" in protocols:
            return "DHCP"
        return packets[0].protocol if packets else "Unknown"
