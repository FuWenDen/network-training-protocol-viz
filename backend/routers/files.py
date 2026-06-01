"""文件上传与管理路由"""
import os
import json
import uuid
from fastapi import APIRouter, UploadFile, File, Depends, HTTPException
from sqlalchemy.orm import Session
from database import get_db
from models import UploadedFile
from config import UPLOAD_DIR, ALLOWED_EXTENSIONS, MAX_FILE_SIZE
from services.pcap_parser import PcapParser
from services.session_builder import SessionBuilder
from services.protocol_analyzer import ProtocolAnalyzer
from services.anomaly_detector import AnomalyDetector

router = APIRouter()


def validate_file(filename: str, size: int):
    """验证上传文件"""
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的文件格式: {ext}，仅支持 {', '.join(ALLOWED_EXTENSIONS)}",
        )
    if size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=400,
            detail=f"文件过大: {size} 字节，最大支持 {MAX_FILE_SIZE} 字节",
        )


@router.post("/upload")
async def upload_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """上传 pcap/pcapng 文件"""
    # 读取文件内容以获取大小
    content = await file.read()
    file_size = len(content)

    # 验证文件
    validate_file(file.filename, file_size)

    # 生成唯一文件名并保存
    ext = os.path.splitext(file.filename)[1]
    stored_name = f"{uuid.uuid4().hex}{ext}"
    file_path = os.path.join(UPLOAD_DIR, stored_name)
    with open(file_path, "wb") as f:
        f.write(content)

    # 解析 pcap 文件
    parser = PcapParser(file_path)
    try:
        parsed_packets = parser.parse()
    except Exception as e:
        # 解析失败删除文件
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(status_code=400, detail=f"文件解析失败: {str(e)}")

    # 获取协议列表
    protocols = list(set(p.get("protocol", "Unknown") for p in parsed_packets))

    # 保存文件记录
    db_file = UploadedFile(
        filename=file.filename,
        file_path=file_path,
        file_size=file_size,
        packet_count=len(parsed_packets),
        protocols_found=json.dumps(protocols),
    )
    db.add(db_file)
    db.flush()  # 获取 file_id

    # 保存数据包到数据库
    from models import Packet
    for pkt_data in parsed_packets:
        db_packet = Packet(
            file_id=db_file.id,
            timestamp=pkt_data.get("timestamp", 0),
            src_mac=pkt_data.get("src_mac", ""),
            dst_mac=pkt_data.get("dst_mac", ""),
            src_ip=pkt_data.get("src_ip", ""),
            dst_ip=pkt_data.get("dst_ip", ""),
            src_port=pkt_data.get("src_port", 0),
            dst_port=pkt_data.get("dst_port", 0),
            protocol=pkt_data.get("protocol", ""),
            length=pkt_data.get("length", 0),
            info=pkt_data.get("info", ""),
            raw_data=json.dumps(pkt_data.get("raw_data", {}), ensure_ascii=False),
            flags=pkt_data.get("flags", ""),
        )
        db.add(db_packet)

    db.flush()

    # 构建会话
    session_builder = SessionBuilder(db, db_file.id, parsed_packets)
    session_builder.build()

    # 运行协议分析
    analyzer = ProtocolAnalyzer(db, db_file.id)
    analyzer.analyze()

    # 运行异常检测
    detector = AnomalyDetector(db, db_file.id)
    detector.detect()

    db.commit()

    return {
        "code": 200,
        "message": "success",
        "data": {
            "id": db_file.id,
            "filename": db_file.filename,
            "file_size": file_size,
            "packet_count": len(parsed_packets),
            "protocols_found": protocols,
            "session_count": session_builder.session_count,
            "anomaly_count": detector.anomaly_count,
        },
    }


@router.get("/files")
def list_files(db: Session = Depends(get_db)):
    """获取上传文件列表"""
    files = db.query(UploadedFile).order_by(UploadedFile.created_at.desc()).all()
    return {
        "code": 200,
        "message": "success",
        "data": {
            "total": len(files),
            "items": [f.to_dict() for f in files],
        },
    }


@router.get("/files/{file_id}")
def get_file(file_id: int, db: Session = Depends(get_db)):
    """获取单个文件详情"""
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")
    return {
        "code": 200,
        "message": "success",
        "data": f.to_dict(),
    }


@router.delete("/files/{file_id}")
def delete_file(file_id: int, db: Session = Depends(get_db)):
    """删除文件及其关联数据"""
    f = db.query(UploadedFile).filter(UploadedFile.id == file_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="文件不存在")

    # 删除物理文件
    if os.path.exists(f.file_path):
        os.remove(f.file_path)

    # 数据库级联删除（packets, sessions 会自动删除）
    db.delete(f)
    db.commit()

    return {
        "code": 200,
        "message": "success",
        "data": None,
    }
