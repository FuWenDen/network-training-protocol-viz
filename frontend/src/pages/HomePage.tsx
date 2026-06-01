import { useState, useEffect, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Card,
  Upload,
  Button,
  Table,
  message,
  Space,
  Popconfirm,
  Tag,
  Typography,
  Row,
  Col,
  Statistic,
} from 'antd'
import {
  UploadOutlined,
  InboxOutlined,
  FileOutlined,
  DeleteOutlined,
  EyeOutlined,
  ThunderboltOutlined,
  WarningOutlined,
} from '@ant-design/icons'
import type { UploadProps, TableColumnsType } from 'antd'
import {
  uploadFile,
  getFileList,
  deleteFile,
  type FileInfo,
} from '../api'

const { Dragger } = Upload
const { Title, Text } = Typography

export default function HomePage() {
  const navigate = useNavigate()
  const [files, setFiles] = useState<FileInfo[]>([])
  const [loading, setLoading] = useState(false)
  const [uploading, setUploading] = useState(false)

  const fetchFiles = useCallback(async () => {
    setLoading(true)
    try {
      const data = await getFileList()
      setFiles(data.items)
    } catch (e: any) {
      message.error('获取文件列表失败: ' + e.message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchFiles()
  }, [fetchFiles])

  const handleUpload: UploadProps['customRequest'] = async (options) => {
    const file = options.file as File
    setUploading(true)
    try {
      const result = await uploadFile(file)
      message.success(`文件解析成功！${result.packet_count} 个数据包，${result.session_count} 个会话`)
      fetchFiles()
      if (options.onSuccess) options.onSuccess(result)
    } catch (e: any) {
      message.error('上传失败: ' + e.message)
      if (options.onError) options.onError(e)
    } finally {
      setUploading(false)
    }
  }

  const handleDelete = async (id: number) => {
    try {
      await deleteFile(id)
      message.success('文件已删除')
      fetchFiles()
    } catch (e: any) {
      message.error('删除失败: ' + e.message)
    }
  }

  const columns: TableColumnsType<FileInfo> = [
    {
      title: '文件名',
      dataIndex: 'filename',
      key: 'filename',
      render: (name: string) => <Space><FileOutlined />{name}</Space>,
    },
    {
      title: '大小',
      dataIndex: 'file_size',
      key: 'file_size',
      width: 100,
      render: (size: number) => {
        if (size > 1024 * 1024) return `${(size / 1024 / 1024).toFixed(2)} MB`
        if (size > 1024) return `${(size / 1024).toFixed(1)} KB`
        return `${size} B`
      },
    },
    {
      title: '数据包数',
      dataIndex: 'packet_count',
      key: 'packet_count',
      width: 100,
    },
    {
      title: '协议',
      dataIndex: 'protocols_found',
      key: 'protocols_found',
      render: (val: string) => {
        try {
          const protocols: string[] = JSON.parse(val)
          return (
            <Space size={4} wrap>
              {protocols.map((p) => (
                <Tag key={p} color="blue">{p}</Tag>
              ))}
            </Space>
          )
        } catch {
          return <span>-</span>
        }
      },
    },
    {
      title: '上传时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 180,
      render: (val: string) => val ? new Date(val).toLocaleString('zh-CN') : '-',
    },
    {
      title: '操作',
      key: 'action',
      width: 180,
      render: (_: any, record: FileInfo) => (
        <Space>
          <Button
            type="link"
            icon={<EyeOutlined />}
            onClick={() => navigate(`/packets?fileId=${record.id}`)}
          >
            查看
          </Button>
          <Popconfirm
            title="确定删除该文件？"
            onConfirm={() => handleDelete(record.id)}
          >
            <Button type="link" danger icon={<DeleteOutlined />}>
              删除
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div className="page-container">
      <Title level={3} style={{ marginBottom: 24 }}>
        网络协议可视化学习平台
      </Title>

      {/* 上传区域 */}
      <Card style={{ marginBottom: 24 }}>
        <Dragger
          customRequest={handleUpload}
          accept=".pcap,.pcapng"
          showUploadList={false}
          disabled={uploading}
        >
          <p className="ant-upload-drag-icon">
            <InboxOutlined />
          </p>
          <p className="ant-upload-text">点击或拖拽 .pcap / .pcapng 文件到此区域上传</p>
          <p className="ant-upload-hint">
            支持 Wireshark / tcpdump 抓包文件，自动解析协议并生成可视化分析
          </p>
        </Dragger>
      </Card>

      {/* 统计卡片 */}
      {files.length > 0 && (
        <Row gutter={16} style={{ marginBottom: 24 }}>
          <Col span={8}>
            <Card>
              <Statistic
                title="上传文件数"
                value={files.length}
                prefix={<FileOutlined />}
              />
            </Card>
          </Col>
          <Col span={8}>
            <Card>
              <Statistic
                title="数据包总数"
                value={files.reduce((sum, f) => sum + f.packet_count, 0)}
                prefix={<ThunderboltOutlined />}
              />
            </Card>
          </Col>
          <Col span={8}>
            <Card>
              <Statistic
                title="支持协议数"
                value={7}
                prefix={<WarningOutlined />}
              />
            </Card>
          </Col>
        </Row>
      )}

      {/* 文件列表 */}
      <Card title="已上传文件">
        <Table
          rowKey="id"
          columns={columns}
          dataSource={files}
          loading={loading}
          locale={{ emptyText: '暂无上传文件，请先上传 .pcap 抓包文件' }}
        />
      </Card>
    </div>
  )
}
