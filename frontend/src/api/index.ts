import axios from 'axios'

const api = axios.create({
  baseURL: '/api',
  timeout: 30000,
})

// 响应拦截：统一提取 data
api.interceptors.response.use(
  (response) => {
    const body = response.data
    if (body.code !== 200) {
      return Promise.reject(new Error(body.message || '请求失败'))
    }
    return body.data
  },
  (error) => {
    const msg = error.response?.data?.detail || error.message || '网络错误'
    return Promise.reject(new Error(msg))
  }
)

// ========== 文件相关 ==========

export interface FileInfo {
  id: number
  filename: string
  file_size: number
  packet_count: number
  protocols_found: string
  created_at: string
}

export interface UploadResult {
  id: number
  filename: string
  file_size: number
  packet_count: number
  protocols_found: string[]
  session_count: number
  anomaly_count: number
}

export function uploadFile(file: File): Promise<UploadResult> {
  const formData = new FormData()
  formData.append('file', file)
  return api.post('/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}

export function getFileList(): Promise<{ total: number; items: FileInfo[] }> {
  return api.get('/files')
}

export function getFileDetail(fileId: number): Promise<FileInfo> {
  return api.get(`/files/${fileId}`)
}

export function deleteFile(fileId: number): Promise<null> {
  return api.delete(`/files/${fileId}`)
}

// ========== 数据包相关 ==========

export interface PacketItem {
  id: number
  file_id: number
  session_id: number | null
  timestamp: number
  src_mac: string
  dst_mac: string
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  length: number
  info: string
  flags: string
  is_anomaly: boolean
  anomaly_type: string
}

export interface PacketDetail extends PacketItem {
  raw_data: Record<string, unknown>
}

export interface PacketListResult {
  total: number
  page: number
  page_size: number
  items: PacketItem[]
}

export interface ProtocolCount {
  protocol: string
  count: number
}

export function getPackets(
  fileId: number,
  params: {
    page?: number
    page_size?: number
    protocol?: string
    keyword?: string
    anomaly_only?: boolean
    src_ip?: string
    dst_ip?: string
  }
): Promise<PacketListResult> {
  return api.get(`/files/${fileId}/packets`, { params })
}

export function getPacketDetail(fileId: number, pktId: number): Promise<PacketDetail> {
  return api.get(`/files/${fileId}/packets/${pktId}`)
}

export function getProtocols(fileId: number): Promise<ProtocolCount[]> {
  return api.get(`/files/${fileId}/protocols`)
}

export function getAnomalies(fileId: number): Promise<{ total: number; items: PacketItem[] }> {
  return api.get(`/files/${fileId}/anomalies`)
}

// ========== 会话相关 ==========

export interface SessionItem {
  id: number
  file_id: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  app_protocol: string
  start_time: number
  end_time: number
  packet_count: number
}

export interface SessionDetail extends SessionItem {
  packet_ids: number[]
  packets: PacketItem[]
}

export function getSessions(fileId: number): Promise<{ total: number; items: SessionItem[] }> {
  return api.get(`/files/${fileId}/sessions`)
}

export function getSessionDetail(fileId: number, sessionId: number): Promise<SessionDetail> {
  return api.get(`/files/${fileId}/sessions/${sessionId}`)
}

// ========== 时序图相关 ==========

export interface SequenceData {
  nodes: { id: string; label: string; type: string }[]
  messages: {
    id: number
    from_id: string
    to_id: string
    timestamp: number
    protocol: string
    info: string
    flags: string
    is_anomaly: boolean
  }[]
  phases: { name: string; start_id: number; end_id: number; color: string }[]
  time_range: [number, number]
}

export function getSequenceData(fileId: number): Promise<SequenceData> {
  return api.get(`/files/${fileId}/sequence`)
}

// ========== 分析报告相关 ==========

export interface AnalysisReport {
  file_id: number
  filename: string
  traffic_stats: {
    total_packets: number
    total_bytes: number
    protocol_distribution: Record<string, number>
    byte_distribution: Record<string, number>
  }
  sessions: {
    session_id: number
    src_ip: string
    dst_ip: string
    protocol: string
    app_protocol: string
    packet_count: number
    summary: string
    details: string[]
    key_events: { type: string; name: string }[]
    is_complete?: boolean
  }[]
  anomalies: {
    packet_id: number
    timestamp: number
    anomaly_type: string
    description: string
    packet_info: string
  }[]
  overview: string
  generated_at: string
}

export function getAnalysisReport(fileId: number): Promise<AnalysisReport> {
  return api.get(`/files/${fileId}/analysis`)
}
