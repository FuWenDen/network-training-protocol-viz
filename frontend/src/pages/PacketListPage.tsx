import { useState, useEffect, useCallback } from 'react'
import { useSearchParams, useNavigate } from 'react-router-dom'
import { Card, Table, Select, Input, Switch, Space, Typography, Tag, Button, message } from 'antd'
import { SearchOutlined, WarningOutlined, ArrowLeftOutlined } from '@ant-design/icons'
import type { TableColumnsType } from 'antd'
import { getPackets, getPacketDetail, getProtocols, type PacketItem, type PacketDetail, type ProtocolCount } from '../api'
import PacketDetailDrawer from '../components/PacketDetailDrawer'
import { getProtocolColor } from '../utils/constants'

const { Title, Text } = Typography

export default function PacketListPage() {
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const fileId = Number(searchParams.get('fileId')) || 0

  const [packets, setPackets] = useState<PacketItem[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [loading, setLoading] = useState(false)

  // 过滤器
  const [protocolFilter, setProtocolFilter] = useState<string | undefined>()
  const [keyword, setKeyword] = useState('')
  const [anomalyOnly, setAnomalyOnly] = useState(false)
  const [protocols, setProtocols] = useState<ProtocolCount[]>([])

  // 详情抽屉
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [selectedPacket, setSelectedPacket] = useState<PacketDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)

  const fetchPackets = useCallback(async () => {
    if (!fileId) return
    setLoading(true)
    try {
      const data = await getPackets(fileId, {
        page,
        page_size: pageSize,
        protocol: protocolFilter,
        keyword: keyword || undefined,
        anomaly_only: anomalyOnly,
      })
      setPackets(data.items)
      setTotal(data.total)
    } catch (e: any) {
      message.error('获取数据包失败: ' + e.message)
    } finally {
      setLoading(false)
    }
  }, [fileId, page, pageSize, protocolFilter, keyword, anomalyOnly])

  const fetchProtocols = useCallback(async () => {
    if (!fileId) return
    try {
      const data = await getProtocols(fileId)
      setProtocols(data)
    } catch {
      // ignore
    }
  }, [fileId])

  useEffect(() => {
    fetchPackets()
    fetchProtocols()
  }, [fetchPackets, fetchProtocols])

  const handleRowClick = async (record: PacketItem) => {
    setDetailLoading(true)
    setDrawerOpen(true)
    try {
      const detail = await getPacketDetail(fileId, record.id)
      setSelectedPacket(detail)
    } catch (e: any) {
      message.error('获取详情失败: ' + e.message)
    } finally {
      setDetailLoading(false)
    }
  }

  const timeFormat = (ts: number) => {
    const ms = Math.round(ts * 1000) / 1000
    return `${ms.toFixed(6)}s`
  }

  const columns: TableColumnsType<PacketItem> = [
    {
      title: '#',
      dataIndex: 'id',
      key: 'id',
      width: 70,
      render: (id: number) => <Text type="secondary">{id}</Text>,
    },
    {
      title: '时间',
      dataIndex: 'timestamp',
      key: 'timestamp',
      width: 160,
      render: (v: number) => <Text code>{timeFormat(v)}</Text>,
      sorter: (a: PacketItem, b: PacketItem) => a.timestamp - b.timestamp,
    },
    {
      title: '源 IP',
      dataIndex: 'src_ip',
      key: 'src_ip',
      width: 150,
      render: (ip: string) => <Text>{ip || '-'}</Text>,
    },
    {
      title: '目的 IP',
      dataIndex: 'dst_ip',
      key: 'dst_ip',
      width: 150,
      render: (ip: string) => <Text>{ip || '-'}</Text>,
    },
    {
      title: '协议',
      dataIndex: 'protocol',
      key: 'protocol',
      width: 90,
      render: (proto: string) => (
        <Tag color={getProtocolColor(proto)}>{proto}</Tag>
      ),
    },
    {
      title: '长度',
      dataIndex: 'length',
      key: 'length',
      width: 80,
      render: (len: number) => `${len}B`,
    },
    {
      title: '摘要信息',
      dataIndex: 'info',
      key: 'info',
      ellipsis: true,
      render: (info: string, record: PacketItem) => (
        <Space size={4}>
          {record.is_anomaly && <WarningOutlined style={{ color: '#ff4d4f' }} />}
          <Text>{info || '-'}</Text>
          {record.flags && <Tag color="green" style={{ fontSize: 11 }}>{record.flags}</Tag>}
        </Space>
      ),
    },
  ]

  if (!fileId) {
    return (
      <div className="page-container" style={{ textAlign: 'center', paddingTop: 100 }}>
        <Title level={4}>请从首页选择一个文件查看数据包</Title>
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
          数据包列表
          <Text type="secondary" style={{ fontSize: 14, marginLeft: 12 }}>共 {total} 个包</Text>
        </Title>
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/')}>返回首页</Button>
      </div>

      {/* 过滤器 */}
      <Card size="small" style={{ marginBottom: 16 }}>
        <Space size={16} wrap>
          <Space>
            <Text>协议:</Text>
            <Select
              allowClear
              placeholder="全部"
              style={{ width: 130 }}
              value={protocolFilter}
              onChange={(v) => { setProtocolFilter(v); setPage(1) }}
              options={protocols.map((p) => ({
                label: `${p.protocol} (${p.count})`,
                value: p.protocol,
              }))}
            />
          </Space>
          <Space>
            <Text>搜索:</Text>
            <Input
              placeholder="IP / 关键字"
              prefix={<SearchOutlined />}
              style={{ width: 200 }}
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              onPressEnter={() => { setPage(1); fetchPackets() }}
            />
          </Space>
          <Space>
            <Text>仅异常:</Text>
            <Switch
              checked={anomalyOnly}
              onChange={(v) => { setAnomalyOnly(v); setPage(1) }}
            />
          </Space>
        </Space>
      </Card>

      {/* 数据包表格 */}
      <Card>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={packets}
          loading={loading}
          size="small"
          onRow={(record) => ({
            onClick: () => handleRowClick(record),
            style: { cursor: 'pointer' },
          })}
          pagination={{
            current: page,
            pageSize: pageSize,
            total: total,
            showSizeChanger: true,
            showTotal: (t) => `共 ${t} 个数据包`,
            onChange: (p, ps) => { setPage(p); setPageSize(ps) },
          }}
        />
      </Card>

      {/* 详情抽屉 */}
      <PacketDetailDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        packet={selectedPacket}
        loading={detailLoading}
      />
    </div>
  )
}
