import { useState, useEffect, useCallback } from 'react'
import { useSearchParams, useNavigate } from 'react-router-dom'
import { Card, Typography, Button, Space, Select, Tag, Timeline, message, Empty, Spin } from 'antd'
import { ArrowLeftOutlined, BranchesOutlined, ClockCircleOutlined } from '@ant-design/icons'
import { getSequenceData, getSessions, getSessionDetail, getPacketDetail, type SequenceData, type SessionItem, type SessionDetail as SessionDetailType, type PacketItem } from '../api'
import SequenceDiagram from '../components/SequenceDiagram'
import { getProtocolColor } from '../utils/constants'

const { Title, Text } = Typography

export default function SessionPage() {
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const fileId = Number(searchParams.get('fileId')) || 0

  const [sequenceData, setSequenceData] = useState<SequenceData | null>(null)
  const [sessions, setSessions] = useState<SessionItem[]>([])
  const [selectedSession, setSelectedSession] = useState<SessionDetailType | null>(null)
  const [loading, setLoading] = useState(false)
  const [sessionLoading, setSessionLoading] = useState(false)

  const fetchData = useCallback(async () => {
    if (!fileId) return
    setLoading(true)
    try {
      const [seqData, sessData] = await Promise.all([
        getSequenceData(fileId),
        getSessions(fileId),
      ])
      setSequenceData(seqData)
      setSessions(sessData.items)
    } catch (e: any) {
      message.error('获取数据失败: ' + e.message)
    } finally {
      setLoading(false)
    }
  }, [fileId])

  useEffect(() => {
    fetchData()
  }, [fetchData])

  const handleSessionClick = async (sessionId: number) => {
    setSessionLoading(true)
    try {
      const detail = await getSessionDetail(fileId, sessionId)
      setSelectedSession(detail)
    } catch (e: any) {
      message.error('获取会话详情失败: ' + e.message)
    } finally {
      setSessionLoading(false)
    }
  }

  if (!fileId) {
    return (
      <div className="page-container" style={{ textAlign: 'center', paddingTop: 100 }}>
        <Title level={4}>请从首页选择一个文件查看时序图</Title>
        <Button type="primary" icon={<ArrowLeftOutlined />} onClick={() => navigate('/')}>
          返回首页
        </Button>
      </div>
    )
  }

  return (
    <div className="page-container">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <Title level={4} style={{ margin: 0 }}>
          通信时序图
          <Text type="secondary" style={{ fontSize: 14, marginLeft: 12 }}>
            {sequenceData ? `${sequenceData.nodes.length} 个端点, ${sequenceData.messages.length} 条消息` : ''}
          </Text>
        </Title>
        <Space>
          <Button onClick={() => navigate(`/packets?fileId=${fileId}`)}>数据包列表</Button>
          <Button onClick={() => navigate(`/report?fileId=${fileId}`)}>分析报告</Button>
          <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/')}>返回首页</Button>
        </Space>
      </div>

      <div style={{ display: 'flex', gap: 16 }}>
        {/* 左侧：会话列表 */}
        <Card
          title={<Space><BranchesOutlined />会话列表</Space>}
          size="small"
          style={{ width: 320, flexShrink: 0, maxHeight: 'calc(100vh - 160px)', overflow: 'auto' }}
        >
          {sessions.length === 0 && !loading ? (
            <Empty description="暂无会话" />
          ) : (
            sessions.map((s) => (
              <Card
                key={s.id}
                size="small"
                hoverable
                style={{
                  marginBottom: 8,
                  border: selectedSession?.id === s.id ? '2px solid #1677ff' : undefined,
                }}
                onClick={() => handleSessionClick(s.id)}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <Tag color={getProtocolColor(s.app_protocol || s.protocol)}>
                    {s.app_protocol || s.protocol}
                  </Tag>
                  <Text type="secondary" style={{ fontSize: 12 }}>{s.packet_count} 包</Text>
                </div>
                <Text style={{ fontSize: 12, display: 'block', marginTop: 4 }}>
                  {s.src_ip}:{s.src_port || ''} → {s.dst_ip}:{s.dst_port || ''}
                </Text>
              </Card>
            ))
          )}
        </Card>

        {/* 右侧：时序图 + 会话详情 */}
        <div style={{ flex: 1 }}>
          {/* 时序图 */}
          <Card title="通信时序图" style={{ marginBottom: 16 }} loading={loading}>
            {sequenceData && sequenceData.messages.length > 0 ? (
              <div className="sequence-diagram-container">
                <SequenceDiagram
                  data={sequenceData}
                  onPacketClick={async (pktId) => {
                    try {
                      await getPacketDetail(fileId, pktId)
                    } catch { /* ignore */ }
                  }}
                />
              </div>
            ) : (
              <Empty description="暂无时序数据" />
            )}
          </Card>

          {/* 选中会话详情 */}
          {selectedSession && (
            <Card
              title={
                <Space>
                  <Tag color={getProtocolColor(selectedSession.app_protocol || selectedSession.protocol)}>
                    {selectedSession.app_protocol || selectedSession.protocol}
                  </Tag>
                  会话详情
                </Space>
              }
              loading={sessionLoading}
            >
              <Timeline
                items={selectedSession.packets?.map((pkt: PacketItem) => ({
                  color: pkt.is_anomaly ? 'red' : 'blue',
                  children: (
                    <div>
                      <Space size={4}>
                        <ClockCircleOutlined />
                        <Text code>{pkt.timestamp.toFixed(6)}s</Text>
                        <Tag color={getProtocolColor(pkt.protocol)} style={{ fontSize: 11 }}>{pkt.protocol}</Tag>
                        {pkt.flags && <Tag color="green" style={{ fontSize: 11 }}>{pkt.flags}</Tag>}
                        {pkt.is_anomaly && <Tag color="red" style={{ fontSize: 11 }}>⚠ {pkt.anomaly_type}</Tag>}
                      </Space>
                      <div style={{ fontSize: 12, color: '#666', marginTop: 2 }}>
                        {pkt.src_ip}:{pkt.src_port} → {pkt.dst_ip}:{pkt.dst_port}
                      </div>
                      <div style={{ fontSize: 12 }}>{pkt.info}</div>
                    </div>
                  ),
                })) || []}
              />
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}
