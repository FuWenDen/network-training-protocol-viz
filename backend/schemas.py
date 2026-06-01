"""Pydantic 数据模型（请求/响应校验）"""
from typing import Optional, Any
from pydantic import BaseModel, Field


# ========== 通用响应模型 ==========

class ApiResponse(BaseModel):
    """统一 API 响应格式"""
    code: int = 200
    message: str = "success"
    data: Any = None


# ========== 文件相关 ==========

class FileInfo(BaseModel):
    id: int
    filename: str
    file_size: int
    packet_count: int
    protocols_found: str
    created_at: Optional[str] = None


class FileListData(BaseModel):
    total: int
    items: list[FileInfo]


# ========== 数据包相关 ==========

class PacketBase(BaseModel):
    id: int
    file_id: int
    session_id: Optional[int] = None
    timestamp: float
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    info: str
    flags: str
    is_anomaly: bool
    anomaly_type: str


class PacketDetail(PacketBase):
    raw_data: Any = None


class PacketListData(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[PacketBase]


class PacketFilter(BaseModel):
    protocol: Optional[str] = None
    keyword: Optional[str] = None
    anomaly_only: bool = False
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None


# ========== 会话相关 ==========

class SessionBase(BaseModel):
    id: int
    file_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    app_protocol: str
    start_time: float
    end_time: float
    packet_count: int


class SessionDetail(SessionBase):
    packet_ids: list[int] = []
    packets: list[PacketBase] = []


class SessionListData(BaseModel):
    total: int
    items: list[SessionBase]


# ========== 时序图相关 ==========

class SequenceNode(BaseModel):
    """时序图中的端点"""
    id: str
    label: str
    type: str = "host"  # host / gateway / dns


class SequenceMessage(BaseModel):
    """时序图中的一条消息（一个数据包）"""
    id: int
    from_id: str
    to_id: str
    timestamp: float
    protocol: str
    info: str
    flags: str = ""
    is_anomaly: bool = False


class SequencePhase(BaseModel):
    """时序图阶段标注"""
    name: str
    start_index: int
    end_index: int
    color: str = "#1890ff"


class SequenceData(BaseModel):
    """时序图完整数据"""
    nodes: list[dict] = []
    messages: list[dict] = []
    phases: list[dict] = []
    time_range: tuple[float, float] = (0, 0)


# ========== 分析报告相关 ==========

class SessionAnalysis(BaseModel):
    """单个会话的分析"""
    session_id: int
    src_ip: str
    dst_ip: str
    protocol: str
    app_protocol: str
    packet_count: int
    summary: str = ""
    details: list[str] = []
    key_events: list[dict] = []
    is_complete: bool = True


class TrafficStats(BaseModel):
    """流量统计"""
    total_packets: int
    total_bytes: int
    protocol_distribution: dict = {}  # {协议: 包数}
    byte_distribution: dict = {}      # {协议: 字节数}


class AnalysisReport(BaseModel):
    """完整分析报告"""
    file_id: int
    filename: str
    traffic_stats: dict = {}
    sessions: list[dict] = []
    anomalies: list[dict] = []
    overview: str = ""
    generated_at: str = ""


# ========== 异常相关 ==========

class AnomalyInfo(BaseModel):
    packet_id: int
    timestamp: float
    anomaly_type: str
    description: str
    packet_info: str


class AnomalyListData(BaseModel):
    total: int
    items: list[dict]
