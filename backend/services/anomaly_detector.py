"""异常检测器 — 检测 TCP 重传、RST、握手失败等异常"""
import json
from collections import defaultdict
from sqlalchemy.orm import Session
from models import Packet


class AnomalyDetector:
    """检测数据包中的异常情况"""

    def __init__(self, db: Session, file_id: int):
        self.db = db
        self.file_id = file_id
        self.anomaly_count = 0

    def detect(self):
        """执行异常检测"""
        packets = (
            self.db.query(Packet)
            .filter(Packet.file_id == self.file_id)
            .order_by(Packet.timestamp)
            .all()
        )

        if not packets:
            return

        # 按连接分组检测 TCP 异常
        tcp_packets = [p for p in packets if p.protocol in ("TCP", "HTTP", "HTTPS")]

        # 检测 TCP 重传
        self._detect_retransmissions(tcp_packets)

        # 检测 RST 包
        self._detect_rst(tcp_packets)

        # 检测 ICMP 不可达
        icmp_packets = [p for p in packets if p.protocol == "ICMP"]
        self._detect_icmp_unreachable(icmp_packets)

        self.db.flush()

    def _detect_retransmissions(self, packets: list):
        """检测 TCP 重传（相同连接中 sequence 号重复）"""
        # 按连接分组
        connections = defaultdict(list)
        for pkt in packets:
            conn_key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port)
            connections[conn_key].append(pkt)
            # 也按反向分组
            rev_key = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port)
            connections[rev_key].append(pkt)

        detected = set()
        for conn_key, pkts in connections.items():
            seq_seen = defaultdict(list)
            for pkt in sorted(pkts, key=lambda p: p.timestamp):
                try:
                    raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
                except (json.JSONDecodeError, TypeError):
                    raw = {}
                seq = raw.get("seq")
                if seq is not None and seq > 0:
                    flags = pkt.flags or ""
                    if "SYN" not in flags:  # SYN 的 seq 不算重传
                        if seq in seq_seen:
                            # 只标记非 SYN 的重传
                            if pkt.id not in detected:
                                pkt.is_anomaly = True
                                pkt.anomaly_type = "TCP重传"
                                detected.add(pkt.id)
                                self.anomaly_count += 1
                        seq_seen[seq].append(pkt.id)

    def _detect_rst(self, packets: list):
        """标记 RST 包"""
        for pkt in packets:
            flags = pkt.flags or ""
            if "RST" in flags:
                pkt.is_anomaly = True
                pkt.anomaly_type = "TCP RST重置"
                self.anomaly_count += 1

    def _detect_icmp_unreachable(self, packets: list):
        """标记 ICMP 不可达"""
        for pkt in packets:
            try:
                raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            icmp_type = raw.get("icmp_type_num")
            if icmp_type == 3:  # Destination Unreachable
                pkt.is_anomaly = True
                pkt.anomaly_type = "ICMP目标不可达"
                self.anomaly_count += 1
