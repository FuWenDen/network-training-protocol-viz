"""协议分析报告路由"""
import json
from datetime import datetime
from collections import Counter
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database import get_db
from models import Packet, Session, UploadedFile

router = APIRouter()


@router.get("/files/{file_id}/analysis")
def get_analysis_report(file_id: int, db: Session = Depends(get_db)):
    """获取完整的协议分析报告"""
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")

    # 流量统计
    packets = (
        db.query(Packet)
        .filter(Packet.file_id == file_id)
        .order_by(Packet.timestamp)
        .all()
    )

    total_bytes = sum(p.length for p in packets)
    protocol_dist = Counter()
    byte_dist = Counter()
    for pkt in packets:
        protocol_dist[pkt.protocol] += 1
        byte_dist[pkt.protocol] += pkt.length

    traffic_stats = {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocol_distribution": dict(protocol_dist.most_common()),
        "byte_distribution": dict(byte_dist.most_common()),
    }

    # 会话分析
    sessions = (
        db.query(Session)
        .filter(Session.file_id == file_id)
        .order_by(Session.start_time)
        .all()
    )

    sessions_analysis = []
    for session in sessions:
        try:
            pkt_ids = json.loads(session.packet_ids) if session.packet_ids else []
        except (json.JSONDecodeError, TypeError):
            pkt_ids = []

        session_pkts = [p for p in packets if p.id in pkt_ids]
        session_pkts.sort(key=lambda p: p.timestamp)

        # 构建会话分析
        analysis = _analyze_session_for_report(session, session_pkts)
        sessions_analysis.append(analysis)

    # 异常汇总
    anomalies = [
        {
            "packet_id": p.id,
            "timestamp": p.timestamp,
            "anomaly_type": p.anomaly_type,
            "description": f"{p.anomaly_type}: {p.info}",
            "packet_info": p.info,
        }
        for p in packets
        if p.is_anomaly
    ]

    # 生成概述
    overview = _generate_overview(traffic_stats, sessions_analysis, anomalies)

    return {
        "code": 200,
        "message": "success",
        "data": {
            "file_id": file_id,
            "filename": f.filename,
            "traffic_stats": traffic_stats,
            "sessions": sessions_analysis,
            "anomalies": anomalies,
            "overview": overview,
            "generated_at": datetime.utcnow().isoformat(),
        },
    }


def _analyze_session_for_report(session: Session, pkts: list) -> dict:
    """为报告分析单个会话"""
    app_proto = session.app_protocol or session.protocol
    summary = ""
    details = []
    key_events = []

    if not pkts:
        return {
            "session_id": session.id,
            "src_ip": session.src_ip,
            "dst_ip": session.dst_ip,
            "protocol": session.protocol,
            "app_protocol": app_proto,
            "packet_count": 0,
            "summary": "空会话",
            "details": [],
            "key_events": [],
            "is_complete": True,
        }

    # 按协议类型进行分析
    if app_proto in ("TCP", "HTTP", "HTTPS"):
        # 检测握手
        syn_pkts = [p for p in pkts[:10] if p.flags and "SYN" in p.flags]
        if len(syn_pkts) >= 2:
            summary = f"TCP 连接: {session.src_ip}:{session.src_port} ↔ {session.dst_ip}:{session.dst_port}"
            details.append(f"✅ 三次握手完成（{len(pkts)} 个包）")
            rtt = pkts[1].timestamp - pkts[0].timestamp if len(pkts) >= 2 else 0
            if syn_pkts:
                details.append(f"RTT: {rtt * 1000:.2f} ms")
            key_events.append({"type": "handshake", "name": "三次握手", "rtt_ms": round(rtt * 1000, 2)})
        else:
            summary = f"TCP 通信: {session.src_ip}:{session.src_port} ↔ {session.dst_ip}:{session.dst_port}"
            details.append(f"共 {len(pkts)} 个数据包")

        # 检测挥手
        fin_pkts = [p for p in pkts[-10:] if p.flags and "FIN" in p.flags]
        rst_pkts = [p for p in pkts if p.flags and "RST" in p.flags]
        if len(fin_pkts) >= 2:
            details.append("✅ 四次挥手完成")
            key_events.append({"type": "teardown", "name": "四次挥手"})
        elif rst_pkts:
            details.append("⚠️ 连接被 RST 异常重置")
            key_events.append({"type": "teardown", "name": "RST 异常关闭"})

        # HTTP 分析
        http_pkts = [p for p in pkts if p.protocol == "HTTP"]
        for p in http_pkts[:5]:
            try:
                raw = json.loads(p.raw_data) if p.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            method = raw.get("http_method", "")
            url = raw.get("http_url", "")
            status = raw.get("http_status", "")
            if method:
                details.append(f"HTTP 请求: {method} {url}")
            if status:
                details.append(f"HTTP 响应: {status}")

    elif app_proto == "DNS":
        queries = set()
        answers = set()
        for p in pkts:
            try:
                raw = json.loads(p.raw_data) if p.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            q = raw.get("dns_query_name", "")
            if q:
                queries.add(q)
            ans = raw.get("dns_answer_ip", "")
            if ans:
                answers.add(ans)
        summary = f"DNS 解析: {', '.join(queries) if queries else '未知'}"
        if queries:
            details.append(f"查询: {', '.join(queries)}")
        if answers:
            details.append(f"结果: {', '.join(answers)}")

    elif app_proto == "DHCP":
        steps = []
        for p in pkts:
            try:
                raw = json.loads(p.raw_data) if p.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            msg = raw.get("dhcp_msg_type", "")
            ip = raw.get("dhcp_yiaddr", "")
            if msg:
                steps.append(f"{msg}" + (f" ({ip})" if ip and ip != "0.0.0.0" else ""))
        summary = f"DHCP: {' → '.join(steps) if steps else 'DHCP 通信'}"
        details = steps

    elif app_proto == "ARP":
        details = []
        for p in pkts[:4]:
            try:
                raw = json.loads(p.raw_data) if p.raw_data else {}
            except (json.JSONDecodeError, TypeError):
                raw = {}
            arp_op = raw.get("arp_op", "")
            arp_src = raw.get("arp_src_ip", "")
            arp_dst = raw.get("arp_dst_ip", "")
            details.append(f"{arp_op}: {arp_src} → {arp_dst}")
        summary = f"ARP: {details[0] if details else 'ARP 通信'}"

    else:
        summary = f"{app_proto} 通信: {session.src_ip} ↔ {session.dst_ip}"
        details.append(f"共 {len(pkts)} 个数据包")

    return {
        "session_id": session.id,
        "src_ip": session.src_ip,
        "dst_ip": session.dst_ip,
        "protocol": session.protocol,
        "app_protocol": app_proto,
        "packet_count": len(pkts),
        "summary": summary,
        "details": details,
        "key_events": key_events,
        "is_complete": True,
    }


def _generate_overview(traffic_stats: dict, sessions: list, anomalies: list) -> str:
    """生成报告概述"""
    lines = [
        f"本次抓包共捕获 {traffic_stats['total_packets']} 个数据包，",
        f"总流量 {traffic_stats['total_bytes']} 字节，",
        f"涉及 {len(sessions)} 个通信会话。",
    ]

    proto_dist = traffic_stats.get("protocol_distribution", {})
    if proto_dist:
        main_protos = list(proto_dist.keys())[:5]
        lines.append(f"主要协议: {', '.join(main_protos)}。")

    has_tcp = any(s["protocol"] == "TCP" for s in sessions)
    has_dns = any(s["protocol"] == "DNS" for s in sessions)
    has_http = any(s.get("app_protocol") == "HTTP" for s in sessions)
    has_dhcp = any(s["protocol"] == "DHCP" for s in sessions)

    if has_dns and has_tcp and has_http:
        lines.append("通信场景: 典型的网页访问流程（DNS 解析 → TCP 连接 → HTTP 通信）。")
    elif has_dhcp:
        lines.append("通信场景: DHCP 地址获取过程。")
    else:
        lines.append("通信场景: 通用网络通信。")

    if anomalies:
        lines.append(f"检测到 {len(anomalies)} 个异常数据包，请查看异常标记。")

    return "".join(lines)
