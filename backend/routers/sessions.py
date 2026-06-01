"""会话分析路由"""
import json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database import get_db
from models import Session, Packet, UploadedFile

router = APIRouter()


@router.get("/files/{file_id}/sessions")
def list_sessions(file_id: int, db: Session = Depends(get_db)):
    """获取文件的所有会话列表"""
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")

    sessions = (
        db.query(Session)
        .filter(Session.file_id == file_id)
        .order_by(Session.start_time)
        .all()
    )

    return {
        "code": 200,
        "message": "success",
        "data": {
            "total": len(sessions),
            "items": [s.to_dict() for s in sessions],
        },
    }


@router.get("/files/{file_id}/sessions/{session_id}")
def get_session_detail(file_id: int, session_id: int, db: Session = Depends(get_db)):
    """获取单个会话详情，含包列表"""
    session = (
        db.query(Session)
        .filter(Session.file_id == file_id, Session.id == session_id)
        .first()
    )
    if not session:
        raise HTTPException(status_code=404, detail="会话不存在")

    data = session.to_dict()

    # 获取关联的数据包
    try:
        pkt_ids = json.loads(session.packet_ids) if session.packet_ids else []
    except (json.JSONDecodeError, TypeError):
        pkt_ids = []

    if pkt_ids:
        packets = (
            db.query(Packet)
            .filter(Packet.id.in_(pkt_ids))
            .order_by(Packet.timestamp)
            .all()
        )
        data["packets"] = [p.to_dict() for p in packets]
        data["packet_ids"] = pkt_ids
    else:
        data["packets"] = []
        data["packet_ids"] = []

    return {"code": 200, "message": "success", "data": data}


@router.get("/files/{file_id}/sequence")
def get_sequence_data(file_id: int, db: Session = Depends(get_db)):
    """获取时序图数据（节点、消息、阶段标注）"""
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")

    # 获取所有数据包
    packets = (
        db.query(Packet)
        .filter(Packet.file_id == file_id)
        .order_by(Packet.timestamp)
        .all()
    )

    if not packets:
        return {
            "code": 200,
            "message": "success",
            "data": {"nodes": [], "messages": [], "phases": [], "time_range": [0, 0]},
        }

    # 收集所有参与通信的 IP 端点
    endpoints = {}  # ip -> {"id": ..., "label": ..., "type": ...}
    for pkt in packets:
        for ip in (pkt.src_ip, pkt.dst_ip):
            if ip and ip not in endpoints:
                # 判断端点类型
                if ip == "0.0.0.0" or ip == "255.255.255.255":
                    etype = "broadcast"
                elif ip.endswith(".1") or ip.endswith(".254"):
                    etype = "gateway"
                elif ip.startswith("8.8.") or ip.startswith("1.1."):
                    etype = "dns"
                else:
                    etype = "host"
                endpoints[ip] = {
                    "id": ip,
                    "label": ip,
                    "type": etype,
                }

    nodes = list(endpoints.values())

    # 构建消息列表（时序图中的箭头）
    messages = []
    for pkt in packets:
        from_ip = pkt.src_ip or "Unknown"
        to_ip = pkt.dst_ip or "Unknown"
        messages.append({
            "id": pkt.id,
            "from_id": from_ip,
            "to_id": to_ip,
            "timestamp": pkt.timestamp,
            "protocol": pkt.protocol,
            "info": pkt.info,
            "flags": pkt.flags or "",
            "is_anomaly": pkt.is_anomaly,
        })

    # 识别通信阶段（握手、数据传输、挥手等）
    phases = []
    tcp_sessions = (
        db.query(Session)
        .filter(Session.file_id == file_id, Session.app_protocol.in_(["TCP", "HTTP", "HTTPS"]))
        .all()
    )

    for session in tcp_sessions:
        try:
            pkt_ids = json.loads(session.packet_ids) if session.packet_ids else []
        except (json.JSONDecodeError, TypeError):
            pkt_ids = []

        if len(pkt_ids) < 3:
            continue

        session_pkts = [p for p in packets if p.id in pkt_ids]
        session_pkts_sorted = sorted(session_pkts, key=lambda p: p.timestamp)

        # 找握手 (前三个 SYN 相关包)
        handshake_ids = []
        for sp in session_pkts_sorted[:10]:
            if sp.flags and ("SYN" in sp.flags or ("ACK" in sp.flags and len(handshake_ids) < 3)):
                handshake_ids.append(sp.id)
        if len(handshake_ids) >= 3:
            phases.append({
                "name": f"TCP 三次握手 ({session.src_ip}:{session.src_port} ↔ {session.dst_ip}:{session.dst_port})",
                "start_id": handshake_ids[0],
                "end_id": handshake_ids[2],
                "color": "#52c41a",
            })

        # 找挥手 (最后 FIN 相关包)
        teardown_ids = [sp.id for sp in session_pkts_sorted[-10:] if sp.flags and "FIN" in sp.flags]
        if len(teardown_ids) >= 2:
            phases.append({
                "name": f"TCP 四次挥手",
                "start_id": teardown_ids[0],
                "end_id": teardown_ids[-1],
                "color": "#ff4d4f",
            })

    time_range = [packets[0].timestamp, packets[-1].timestamp]

    return {
        "code": 200,
        "message": "success",
        "data": {
            "nodes": nodes,
            "messages": messages,
            "phases": phases,
            "time_range": time_range,
        },
    }
