"""协议分析器 — 识别通信模式、生成分析报告"""
import json
from sqlalchemy.orm import Session
from models import Packet, Session, UploadedFile


class ProtocolAnalyzer:
    """分析协议通信过程，识别握手、挥手、查询-响应等模式"""

    def __init__(self, db: Session, file_id: int):
        self.db = db
        self.file_id = file_id
        self.analysis_result = {}

    def analyze(self) -> dict:
        """执行全部分析"""
        sessions = self.db.query(Session).filter(Session.file_id == self.file_id).all()
        all_packets = (
            self.db.query(Packet)
            .filter(Packet.file_id == self.file_id)
            .order_by(Packet.id)
            .all()
        )

        id_to_pkt = {p.id: p for p in all_packets}

        sessions_analysis = []
        for session in sessions:
            pkt_ids = json.loads(session.packet_ids) if session.packet_ids else []
            pkts = [id_to_pkt[pid] for pid in pkt_ids if pid in id_to_pkt]
            if not pkts:
                continue

            result = self._analyze_session(session, pkts)
            sessions_analysis.append(result)

        self.analysis_result = {
            "sessions": sessions_analysis,
            "overview": self._generate_overview(sessions_analysis, all_packets),
        }
        return self.analysis_result

    def _analyze_session(self, session: Session, pkts: list) -> dict:
        """分析单个会话"""
        proto = session.app_protocol or session.protocol

        if proto == "TCP" or proto == "HTTP" or proto == "HTTPS":
            return self._analyze_tcp_session(session, pkts)
        elif proto == "DNS":
            return self._analyze_dns_session(session, pkts)
        elif proto == "DHCP":
            return self._analyze_dhcp_session(session, pkts)
        elif proto == "ARP":
            return self._analyze_arp_session(session, pkts)
        elif proto == "ICMP":
            return self._analyze_icmp_session(session, pkts)
        else:
            return self._analyze_generic_session(session, pkts)

    def _analyze_tcp_session(self, session: Session, pkts: list) -> dict:
        """分析 TCP 会话（握手/数据传输/挥手）"""
        details = []
        key_events = []
        phase = "unknown"
        summary = ""

        pkts_sorted = sorted(pkts, key=lambda p: p.timestamp)

        # 检测握手
        handshake_pkts = []
        for i, pkt in enumerate(pkts_sorted[:10]):  # 只看前10个包
            flags = pkt.flags or ""
            if "SYN" in flags and "ACK" not in flags:
                handshake_pkts.append(("SYN", pkt))
            elif "SYN" in flags and "ACK" in flags:
                handshake_pkts.append(("SYN+ACK", pkt))
            elif "ACK" in flags and len(handshake_pkts) > 0:
                # 判断是否是握手第三个包
                if len(handshake_pkts) < 3:
                    # 检查是否是握手后第一个 ACK（不含数据或数据很小）
                    handshake_pkts.append(("ACK", pkt))

        if len(handshake_pkts) >= 3:
            syn_time = handshake_pkts[0][1].timestamp
            synack_time = handshake_pkts[1][1].timestamp
            ack_time = handshake_pkts[2][1].timestamp
            details.append(f"✅ TCP 三次握手完成")
            rtt = synack_time - syn_time
            details.append(f"   - RTT (往返时延): {rtt * 1000:.2f} ms")
            key_events.append({
                "type": "handshake",
                "name": "三次握手",
                "packets": [h[1].id for h in handshake_pkts[:3]],
                "rtt_ms": round(rtt * 1000, 2),
            })
            phase = "established"
        elif len(handshake_pkts) == 1 and handshake_pkts[0][0] == "SYN":
            details.append("⚠️ TCP 握手未完成 — 可能只有 SYN 未收到 SYN+ACK")
            handshake_pkts = []
            phase = "incomplete"

        # 检测挥手
        teardown_pkts = []
        for pkt in pkts_sorted[-10:]:  # 只看最后10个包
            flags = pkt.flags or ""
            if "FIN" in flags:
                teardown_pkts.append(pkt)
            elif "RST" in flags:
                teardown_pkts.append(pkt)

        if teardown_pkts:
            fin_count = sum(1 for p in teardown_pkts if "FIN" in (p.flags or ""))
            rst_count = sum(1 for p in teardown_pkts if "RST" in (p.flags or ""))
            if fin_count >= 2:
                details.append(f"✅ TCP 四次挥手完成")
                key_events.append({
                    "type": "teardown",
                    "name": "四次挥手",
                    "packets": [p.id for p in teardown_pkts[:4]],
                })
            elif rst_count > 0:
                details.append(f"⚠️ TCP 连接被 RST 重置（异常关闭）")
                key_events.append({
                    "type": "teardown",
                    "name": "RST 重置",
                    "packets": [p.id for p in teardown_pkts if "RST" in (p.flags or "")],
                })

        summary = f"TCP 会话: {session.src_ip}:{session.src_port} ↔ {session.dst_ip}:{session.dst_port}，共 {len(pkts)} 个包"
        return {
            "session_id": session.id,
            "src_ip": session.src_ip, "dst_ip": session.dst_ip,
            "protocol": "TCP",
            "app_protocol": session.app_protocol or "TCP",
            "packet_count": len(pkts),
            "summary": summary,
            "details": details if details else ["数据传输阶段，无特殊事件"],
            "key_events": key_events,
            "is_complete": phase != "incomplete",
        }

    def _analyze_dns_session(self, session: Session, pkts: list) -> dict:
        """分析 DNS 会话"""
        details = []
        key_events = []
        queries = []
        answers = []

        for pkt in sorted(pkts, key=lambda p: p.timestamp):
            try:
                raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}

            qname = raw.get("dns_query_name", "")
            is_query = raw.get("dns_is_query", True)
            ans_list = raw.get("dns_answers", [])

            if qname and is_query:
                queries.append(qname)
            if ans_list and not is_query:
                answers.extend(ans_list)

        if queries:
            details.append(f"查询域名: {', '.join(set(queries))}")
        if answers:
            details.append(f"解析结果: {', '.join(set(answers))}")

        key_events.append({
            "type": "dns_resolution",
            "name": "DNS 解析",
            "queries": list(set(queries)),
            "answers": list(set(answers)),
        })

        summary = f"DNS 解析: {' → '.join(set(queries)) if queries else '未知'} → {'; '.join(set(answers)) if answers else '未知'}"
        return {
            "session_id": session.id,
            "src_ip": session.src_ip, "dst_ip": session.dst_ip,
            "protocol": "DNS",
            "app_protocol": "DNS",
            "packet_count": len(pkts),
            "summary": summary,
            "details": details if details else ["DNS 查询/响应"],
            "key_events": key_events,
            "is_complete": bool(queries and answers),
        }

    def _analyze_dhcp_session(self, session: Session, pkts: list) -> dict:
        """分析 DHCP 会话"""
        details = []
        key_events = []
        msg_types = []

        for pkt in sorted(pkts, key=lambda p: p.timestamp):
            try:
                raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            msg = raw.get("dhcp_msg_type", "")
            yiaddr = raw.get("dhcp_yiaddr", "")
            if msg:
                msg_types.append((msg, yiaddr, pkt.id))

        steps = []
        for msg, ip, pid in msg_types:
            ip_str = f" (IP: {ip})" if ip and ip != "0.0.0.0" else ""
            steps.append(f"{msg}{ip_str}")
            details.append(f"{msg}{ip_str}")

        if len(msg_types) >= 4:
            details.insert(0, "✅ DHCP DORA 流程完整 (Discover → Offer → Request → ACK)")

        key_events.append({
            "type": "dhcp_process",
            "name": "DHCP 地址分配",
            "steps": steps,
        })

        summary = f"DHCP: {' → '.join(steps) if steps else 'DHCP 通信'}"
        return {
            "session_id": session.id,
            "src_ip": session.src_ip, "dst_ip": session.dst_ip,
            "protocol": "DHCP",
            "app_protocol": "DHCP",
            "packet_count": len(pkts),
            "summary": summary,
            "details": details if details else ["DHCP 通信"],
            "key_events": key_events,
            "is_complete": len(msg_types) >= 4,
        }

    def _analyze_arp_session(self, session: Session, pkts: list) -> dict:
        """分析 ARP 会话"""
        details = []
        for pkt in sorted(pkts, key=lambda p: p.timestamp):
            try:
                raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            arp_op = raw.get("arp_op", "")
            arp_src_ip = raw.get("arp_src_ip", "")
            arp_dst_ip = raw.get("arp_dst_ip", "")
            details.append(f"{arp_op}: {arp_src_ip} → {arp_dst_ip}")

        summary = f"ARP: {details[0] if details else 'ARP 通信'}"
        return {
            "session_id": session.id,
            "src_ip": session.src_ip, "dst_ip": session.dst_ip,
            "protocol": "ARP",
            "app_protocol": "ARP",
            "packet_count": len(pkts),
            "summary": summary,
            "details": details,
            "key_events": [],
            "is_complete": True,
        }

    def _analyze_icmp_session(self, session: Session, pkts: list) -> dict:
        """分析 ICMP 会话"""
        details = []
        for pkt in sorted(pkts, key=lambda p: p.timestamp):
            try:
                raw = json.loads(pkt.raw_data) if pkt.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            icmp_type = raw.get("icmp_type", "")
            details.append(f"{icmp_type}: {pkt.src_ip} → {pkt.dst_ip}")

        summary = f"ICMP: {details[0] if details else 'ICMP 通信'}"
        return {
            "session_id": session.id,
            "src_ip": session.src_ip, "dst_ip": session.dst_ip,
            "protocol": "ICMP",
            "app_protocol": "ICMP",
            "packet_count": len(pkts),
            "summary": summary,
            "details": details,
            "key_events": [],
            "is_complete": True,
        }

    def _analyze_generic_session(self, session: Session, pkts: list) -> dict:
        """通用会话分析"""
        return {
            "session_id": session.id,
            "src_ip": session.src_ip, "dst_ip": session.dst_ip,
            "protocol": session.protocol or "Unknown",
            "app_protocol": session.app_protocol or "",
            "packet_count": len(pkts),
            "summary": f"{session.protocol} 通信: {session.src_ip} ↔ {session.dst_ip}，共 {len(pkts)} 个包",
            "details": [f"协议: {session.protocol}", f"数据包数: {len(pkts)}"],
            "key_events": [],
            "is_complete": True,
        }

    def _generate_overview(self, sessions_analysis: list, all_packets: list) -> str:
        """生成总览说明"""
        if not all_packets:
            return "无数据"

        protocols = set()
        total_pkts = len(all_packets)
        for pkt in all_packets:
            proto = pkt.protocol
            if proto:
                protocols.add(proto)

        lines = [
            f"本抓包文件共包含 {total_pkts} 个数据包，",
            f"涉及 {len(sessions_analysis)} 个通信会话。",
            f"检测到的协议包括: {', '.join(sorted(protocols))}。",
        ]

        # 识别主要通信场景
        has_tcp = any(s["protocol"] == "TCP" for s in sessions_analysis)
        has_dns = any(s["protocol"] == "DNS" for s in sessions_analysis)
        has_http = any(s.get("app_protocol") == "HTTP" for s in sessions_analysis)
        has_dhcp = any(s["protocol"] == "DHCP" for s in sessions_analysis)
        has_arp = any(s["protocol"] == "ARP" for s in sessions_analysis)
        has_icmp = any(s["protocol"] == "ICMP" for s in sessions_analysis)

        if has_dns and has_tcp and has_http:
            lines.append("场景识别: 典型的网页访问流程（DNS 解析 → TCP 连接 → HTTP 请求/响应）。")
        elif has_dhcp:
            lines.append("场景识别: DHCP 地址获取过程。")
        elif has_arp:
            lines.append("场景识别: 包含 ARP 地址解析过程。")
        elif has_icmp:
            lines.append("场景识别: ICMP 连通性测试（Ping/Traceroute）。")

        # TCP 指标
        tcp_sessions = [s for s in sessions_analysis if s["protocol"] == "TCP"]
        complete_handshakes = sum(1 for s in tcp_sessions if s.get("is_complete", True))
        if tcp_sessions:
            lines.append(f"TCP 会话: {len(tcp_sessions)} 个，其中握手完整 {complete_handshakes} 个。")

        return "".join(lines)
