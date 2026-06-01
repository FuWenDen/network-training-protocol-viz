import { Drawer, Descriptions, Tag, Space, Typography, Divider, Alert } from 'antd'
import { WarningOutlined, CloseOutlined } from '@ant-design/icons'
import type { PacketDetail } from '../api'
import { getProtocolColor } from '../utils/constants'

const { Text } = Typography

interface Props {
  open: boolean
  onClose: () => void
  packet: PacketDetail | null
  loading: boolean
}

export default function PacketDetailDrawer({ open, onClose, packet, loading }: Props) {
  if (!packet) {
    return (
      <Drawer open={open} onClose={onClose} title="数据包详情" width={600} loading={loading}>
        <Text type="secondary">暂无数据</Text>
      </Drawer>
    )
  }

  const rawData = (packet.raw_data || {}) as Record<string, any>

  // 格式化原始数据为可读 JSON
  const rawDataStr = JSON.stringify(rawData, null, 2)

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={`数据包 #${packet.id} 详情`}
      width={640}
      loading={loading}
      extra={<CloseOutlined onClick={onClose} />}
    >
      {/* 异常提示 */}
      {packet.is_anomaly && (
        <Alert
          type="error"
          icon={<WarningOutlined />}
          message={`异常: ${packet.anomaly_type}`}
          style={{ marginBottom: 16 }}
          showIcon
        />
      )}

      {/* 基本信息 */}
      <Descriptions column={2} size="small" bordered>
        <Descriptions.Item label="时间戳">{packet.timestamp.toFixed(6)}s</Descriptions.Item>
        <Descriptions.Item label="协议">
          <Tag color={getProtocolColor(packet.protocol)}>{packet.protocol}</Tag>
        </Descriptions.Item>
        <Descriptions.Item label="包长度">{packet.length} 字节</Descriptions.Item>
        <Descriptions.Item label="TAG">
          {packet.flags ? <Space size={4}>{packet.flags.split(',').map(f => <Tag key={f}>{f}</Tag>)}</Space> : '-'}
        </Descriptions.Item>
      </Descriptions>

      <Divider orientation="left">MAC 地址</Divider>
      <Descriptions column={2} size="small" bordered>
        <Descriptions.Item label="源 MAC">{packet.src_mac || '-'}</Descriptions.Item>
        <Descriptions.Item label="目的 MAC">{packet.dst_mac || '-'}</Descriptions.Item>
      </Descriptions>

      <Divider orientation="left">IP 地址</Divider>
      <Descriptions column={2} size="small" bordered>
        <Descriptions.Item label="源 IP">{packet.src_ip || '-'}</Descriptions.Item>
        <Descriptions.Item label="目的 IP">{packet.dst_ip || '-'}</Descriptions.Item>
        <Descriptions.Item label="源端口">{packet.src_port || '-'}</Descriptions.Item>
        <Descriptions.Item label="目的端口">{packet.dst_port || '-'}</Descriptions.Item>
      </Descriptions>

      <Divider orientation="left">摘要</Divider>
      <Text>{packet.info || '无'}</Text>

      {/* HTTP 头部分析（进阶） */}
      {rawData.http_headers && Object.keys(rawData.http_headers).length > 0 && (
        <>
          <Divider orientation="left">HTTP 头部分析</Divider>
          {rawData.http_method && (
            <Descriptions column={2} size="small" bordered>
              <Descriptions.Item label="方法">{String(rawData.http_method || '-')}</Descriptions.Item>
              <Descriptions.Item label="URL">{String(rawData.http_url || '-')}</Descriptions.Item>
            </Descriptions>
          )}
          {rawData.http_status && (
            <Descriptions column={2} size="small" bordered>
              <Descriptions.Item label="状态码">{String(rawData.http_status)}</Descriptions.Item>
            </Descriptions>
          )}
          <Descriptions column={1} size="small" bordered style={{ marginTop: 8 }}>
            {Object.entries(rawData.http_headers as Record<string, string>).map(([k, v]) => (
              <Descriptions.Item key={k} label={k}>{String(v)}</Descriptions.Item>
            ))}
          </Descriptions>
        </>
      )}

      {/* DNS 分析 */}
      {rawData.dns_query_name && (
        <>
          <Divider orientation="left">DNS 分析</Divider>
          <Descriptions column={1} size="small" bordered>
            <Descriptions.Item label="查询域名">{String(rawData.dns_query_name)}</Descriptions.Item>
            <Descriptions.Item label="查询类型">
              {rawData.dns_query_name ? String(rawData.dns_is_query ? 'Query' : 'Response') : '-'}
            </Descriptions.Item>
            {rawData.dns_answers && Array.isArray(rawData.dns_answers) && rawData.dns_answers.length > 0 && (
              <Descriptions.Item label="应答 IP">
                {String(rawData.dns_answers.join(', '))}
              </Descriptions.Item>
            )}
          </Descriptions>
        </>
      )}

      {/* DHCP 分析 */}
      {rawData.dhcp_msg_type && (
        <>
          <Divider orientation="left">DHCP 分析</Divider>
          <Descriptions column={1} size="small" bordered>
            <Descriptions.Item label="消息类型">{String(rawData.dhcp_msg_type)}</Descriptions.Item>
            <Descriptions.Item label="分配的 IP">{String(rawData.dhcp_yiaddr || '-')}</Descriptions.Item>
          </Descriptions>
        </>
      )}

      {/* 完整原始字段 */}
      <Divider orientation="left">完整协议字段</Divider>
      <pre
        style={{
          background: '#f5f5f5',
          padding: 12,
          borderRadius: 8,
          fontSize: 12,
          maxHeight: 400,
          overflow: 'auto',
        }}
      >
        {rawDataStr}
      </pre>
    </Drawer>
  )
}
