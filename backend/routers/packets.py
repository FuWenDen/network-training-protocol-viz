"""数据包查询路由"""
import json
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import and_
from database import get_db
from models import Packet, UploadedFile
from config import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE

router = APIRouter()


@router.get("/files/{file_id}/packets")
def list_packets(
    file_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    protocol: str = Query(None, description="协议过滤"),
    keyword: str = Query(None, description="关键词搜索"),
    anomaly_only: bool = Query(False, description="仅显示异常包"),
    src_ip: str = Query(None, description="源 IP 过滤"),
    dst_ip: str = Query(None, description="目的 IP 过滤"),
    db: Session = Depends(get_db),
):
    """分页获取数据包列表"""
    # 检查文件是否存在
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")

    # 构建查询
    query = db.query(Packet).filter(Packet.file_id == file_id)

    if protocol:
        query = query.filter(Packet.protocol == protocol)

    if keyword:
        query = query.filter(
            Packet.info.contains(keyword)
            | Packet.src_ip.contains(keyword)
            | Packet.dst_ip.contains(keyword)
            | Packet.raw_data.contains(keyword)
        )

    if anomaly_only:
        query = query.filter(Packet.is_anomaly == True)

    if src_ip:
        query = query.filter(Packet.src_ip == src_ip)

    if dst_ip:
        query = query.filter(Packet.dst_ip == dst_ip)

    # 总数
    total = query.count()

    # 分页
    offset = (page - 1) * page_size
    packets = query.order_by(Packet.id).offset(offset).limit(page_size).all()

    return {
        "code": 200,
        "message": "success",
        "data": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "items": [p.to_dict() for p in packets],
        },
    }


@router.get("/files/{file_id}/packets/{pkt_id}")
def get_packet_detail(file_id: int, pkt_id: int, db: Session = Depends(get_db)):
    """获取单个数据包详情（含完整协议字段）"""
    pkt = (
        db.query(Packet)
        .filter(Packet.file_id == file_id, Packet.id == pkt_id)
        .first()
    )
    if not pkt:
        raise HTTPException(status_code=404, detail="数据包不存在")

    data = pkt.to_dict()
    try:
        data["raw_data"] = json.loads(pkt.raw_data) if pkt.raw_data else {}
    except (json.JSONDecodeError, TypeError):
        data["raw_data"] = {}

    return {"code": 200, "message": "success", "data": data}


@router.get("/files/{file_id}/anomalies")
def list_anomalies(file_id: int, db: Session = Depends(get_db)):
    """获取文件中的全部异常包"""
    packets = (
        db.query(Packet)
        .filter(Packet.file_id == file_id, Packet.is_anomaly == True)
        .order_by(Packet.timestamp)
        .all()
    )

    items = []
    for p in packets:
        item = p.to_dict()
        item["description"] = f"{p.anomaly_type}: {p.info}"
        items.append(item)

    return {
        "code": 200,
        "message": "success",
        "data": {
            "total": len(items),
            "items": items,
        },
    }


@router.get("/files/{file_id}/protocols")
def get_protocols(file_id: int, db: Session = Depends(get_db)):
    """获取文件中包含的所有协议类型（用于过滤器下拉）"""
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")

    try:
        protocols = json.loads(f.protocols_found) if f.protocols_found else []
    except (json.JSONDecodeError, TypeError):
        protocols = []

    # 统计每种协议的数量
    from collections import Counter
    protocol_counts = Counter()
    packets = db.query(Packet).filter(Packet.file_id == file_id).all()
    for p in packets:
        protocol_counts[p.protocol] += 1

    result = [
        {"protocol": proto, "count": count}
        for proto, count in protocol_counts.most_common()
    ]

    return {"code": 200, "message": "success", "data": result}
