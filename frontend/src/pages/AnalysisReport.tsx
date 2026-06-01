import { useState, useEffect, useCallback } from 'react'
import { useSearchParams, useNavigate } from 'react-router-dom'
import {
  Card, Typography, Button, Space, Tag, Collapse, Table,
  Alert, Spin, Empty, Statistic, Row, Col, Divider, Timeline,
} from 'antd'
import {
  ArrowLeftOutlined, BarChartOutlined, WarningOutlined,
  CheckCircleOutlined, CloseCircleOutlined, ThunderboltOutlined,
} from '@ant-design/icons'
import { getAnalysisReport, type AnalysisReport as ReportType } from '../api'
import { getProtocolColor } from '../utils/constants'

const { Title, Text, Paragraph } = Typography

export default function AnalysisReport() {
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const fileId = Number(searchParams.get('fileId')) || 0

  const [report, setReport] = useState<ReportType | null>(null)
  const [loading, setLoading] = useState(false)

  const fetchReport = useCallback(async () => {
    if (!fileId) return
    setLoading(true)
    try {
      const data = await getAnalysisReport(fileId)
      setReport(data)
    } catch (e: any) {
      // message handled by caller
    } finally {
      setLoading(false)
    }
  }, [fileId])

  useEffect(() => {
    fetchReport()
  }, [fetchReport])

  if (!fileId) {
    return (
      <div className="page-container" style={{ textAlign: 'center', paddingTop: 100 }}>
        <Title level={4}>请从首页选择一个文件查看分析报告</Title>
        <Button type="primary" icon={<ArrowLeftOutlined />} onClick={() => navigate('/')}>
          返回首页
        </Button>
      </div>
    )
  }

  if (loading) {
    return (
      <div className="page-container" style={{ textAlign: 'center', paddingTop: 100 }}>
        <Spin size="large" tip="正在生成分析报告..." />
      </div>
    )
  }

  if (!report) {
    return (
      <div className="page-container" style={{ textAlign: 'center', paddingTop: 100 }}>
        <Empty description="暂无分析数据" />
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/')}>返回首页</Button>
      </div>
    )
  }

  const stats = report.traffic_stats
  const protoDist = stats.protocol_distribution || {}
  const byteDist = stats.byte_distribution || {}

  return (
    <div className="page-container">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <Title level={4} style={{ margin: 0 }}>
          <BarChartOutlined /> 协议分析报告
          <Text type="secondary" style={{ fontSize: 14, marginLeft: 12 }}>{report.filename}</Text>
        </Title>
        <Space>
          <Button onClick={() => navigate(`/sessions?fileId=${fileId}`)}>时序图</Button>
          <Button onClick={() => navigate(`/packets?fileId=${fileId}`)}>数据包列表</Button>
          <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/')}>返回首页</Button>
        </Space>
      </div>

      {/* 总览 */}
      <Card style={{ marginBottom: 16 }}>
        <Alert
          type="info"
          message="通信概览"
          description={report.overview}
          showIcon
          style={{ marginBottom: 16 }}
        />
      </Card>

      {/* 流量统计 */}
      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col span={6}>
          <Card>
            <Statistic
              title="数据包总数"
              value={stats.total_packets}
              prefix={<ThunderboltOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="总流量"
              value={stats.total_bytes}
              suffix="B"
              formatter={(v) => {
                const n = Number(v)
                if (n > 1024 * 1024) return `${(n / 1024 / 1024).toFixed(2)} MB`
                if (n > 1024) return `${(n / 1024).toFixed(1)} KB`
                return `${n} B`
              }}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="会话数"
              value={report.sessions.length}
              prefix={<BarChartOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="异常包"
              value={report.anomalies.length}
              prefix={report.anomalies.length > 0 ? <WarningOutlined /> : <CheckCircleOutlined />}
              valueStyle={{ color: report.anomalies.length > 0 ? '#ff4d4f' : '#52c41a' }}
            />
          </Card>
        </Col>
      </Row>

      {/* 协议分布 */}
      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col span={12}>
          <Card title="协议包数分布" size="small">
            <Space size={8} wrap>
              {Object.entries(protoDist).map(([proto, count]) => (
                <Tag key={proto} color={getProtocolColor(proto)} style={{ fontSize: 13, padding: '2px 12px' }}>
                  {proto}: {count} 包
                </Tag>
              ))}
            </Space>
          </Card>
        </Col>
        <Col span={12}>
          <Card title="协议流量分布" size="small">
            <Space size={8} wrap>
              {Object.entries(byteDist).map(([proto, bytes]) => (
                <Tag key={proto} color={getProtocolColor(proto)} style={{ fontSize: 13, padding: '2px 12px' }}>
                  {proto}: {(Number(bytes) / 1024).toFixed(1)} KB
                </Tag>
              ))}
            </Space>
          </Card>
        </Col>
      </Row>

      {/* 会话详细分析 */}
      <Card title={`通信会话分析 (${report.sessions.length} 个会话)`} style={{ marginBottom: 16 }}>
        <Collapse
          items={report.sessions.map((s) => ({
            key: String(s.session_id),
            label: (
              <Space>
                <Tag color={getProtocolColor(s.app_protocol || s.protocol)}>
                  {s.app_protocol || s.protocol}
                </Tag>
                <Text>{s.summary}</Text>
                <Text type="secondary">({s.packet_count} 包)</Text>
                {s.is_complete === false && <Tag color="orange">未完成</Tag>}
              </Space>
            ),
            children: (
              <div>
                <Paragraph>
                  <strong>端点:</strong> {s.src_ip} ↔ {s.dst_ip}
                </Paragraph>
                {s.details.length > 0 && (
                  <Timeline
                    items={s.details.map((d) => ({
                      color: d.startsWith('✅') ? 'green' : d.startsWith('⚠️') ? 'orange' : 'blue',
                      children: <Text>{d}</Text>,
                    }))}
                  />
                )}
                {s.key_events.length > 0 && (
                  <div style={{ marginTop: 8 }}>
                    <Text type="secondary">关键事件: </Text>
                    {s.key_events.map((e, i) => (
                      <Tag key={i} color={e.type === 'handshake' ? 'green' : e.type === 'teardown' ? 'red' : 'blue'}>
                        {e.name}
                      </Tag>
                    ))}
                  </div>
                )}
              </div>
            ),
          }))}
        />
      </Card>

      {/* 异常汇总 */}
      {report.anomalies.length > 0 && (
        <Card
          title={
            <Space>
              <WarningOutlined style={{ color: '#ff4d4f' }} />
              异常数据包 ({report.anomalies.length})
            </Space>
          }
        >
          <Table
            dataSource={report.anomalies}
            rowKey="packet_id"
            size="small"
            pagination={{ pageSize: 10 }}
            columns={[
              {
                title: '包 ID',
                dataIndex: 'packet_id',
                width: 80,
              },
              {
                title: '时间',
                dataIndex: 'timestamp',
                width: 160,
                render: (v: number) => `${v.toFixed(6)}s`,
              },
              {
                title: '类型',
                dataIndex: 'anomaly_type',
                width: 150,
                render: (t: string) => <Tag color="red">{t}</Tag>,
              },
              {
                title: '说明',
                dataIndex: 'description',
                ellipsis: true,
              },
            ]}
          />
        </Card>
      )}
    </div>
  )
}
