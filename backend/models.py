"""数据库模型定义"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, Text, DateTime, ForeignKey, JSON
from database import Base


class UploadedFile(Base):
    """上传文件记录表"""
    __tablename__ = "uploaded_files"

    id = Column(Integer, primary_key=True, autoincrement=True)
    filename = Column(String(255), nullable=False, comment="原始文件名")
    file_path = Column(String(512), nullable=False, comment="服务端存储路径")
    file_size = Column(Integer, default=0, comment="文件大小(字节)")
    packet_count = Column(Integer, default=0, comment="数据包总数")
    protocols_found = Column(String(512), default="[]", comment="发现的协议列表(JSON)")
    created_at = Column(DateTime, default=datetime.utcnow, comment="上传时间")

    def to_dict(self):
        return {
            "id": self.id,
            "filename": self.filename,
            "file_size": self.file_size,
            "packet_count": self.packet_count,
            "protocols_found": self.protocols_found,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Session(Base):
    """通信会话表"""
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    file_id = Column(Integer, ForeignKey("uploaded_files.id", ondelete="CASCADE"), nullable=False)
    src_ip = Column(String(45), nullable=False, comment="源IP")
    dst_ip = Column(String(45), nullable=False, comment="目的IP")
    src_port = Column(Integer, default=0, comment="源端口")
    dst_port = Column(Integer, default=0, comment="目的端口")
    protocol = Column(String(10), default="", comment="传输层协议(TCP/UDP)")
    app_protocol = Column(String(20), default="", comment="应用层协议")
    packet_ids = Column(Text, default="[]", comment="属于该会话的包ID列表(JSON)")
    start_time = Column(Float, default=0.0, comment="开始时间戳")
    end_time = Column(Float, default=0.0, comment="结束时间戳")
    packet_count = Column(Integer, default=0, comment="包数量")

    def to_dict(self):
        return {
            "id": self.id,
            "file_id": self.file_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "app_protocol": self.app_protocol,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "packet_count": self.packet_count,
        }


class Packet(Base):
    """数据包详情表"""
    __tablename__ = "packets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    file_id = Column(Integer, ForeignKey("uploaded_files.id", ondelete="CASCADE"), nullable=False)
    session_id = Column(Integer, ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True)
    timestamp = Column(Float, default=0.0, comment="时间戳(相对)")
    src_mac = Column(String(17), default="", comment="源MAC")
    dst_mac = Column(String(17), default="", comment="目的MAC")
    src_ip = Column(String(45), default="", comment="源IP")
    dst_ip = Column(String(45), default="", comment="目的IP")
    src_port = Column(Integer, default=0, comment="源端口")
    dst_port = Column(Integer, default=0, comment="目的端口")
    protocol = Column(String(20), default="", comment="协议类型")
    length = Column(Integer, default=0, comment="包长度(字节)")
    info = Column(String(512), default="", comment="摘要信息")
    raw_data = Column(Text, default="{}", comment="完整协议字段(JSON)")
    flags = Column(String(20), default="", comment="TCP Flags")
    is_anomaly = Column(Boolean, default=False, comment="是否异常")
    anomaly_type = Column(String(50), default="", comment="异常类型")

    def to_dict(self):
        return {
            "id": self.id,
            "file_id": self.file_id,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "info": self.info,
            "flags": self.flags,
            "is_anomaly": self.is_anomaly,
            "anomaly_type": self.anomaly_type,
        }
