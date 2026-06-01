import { useRef, useEffect, useState, useCallback } from 'react'
import { Tooltip, Tag, Space } from 'antd'
import { WarningOutlined } from '@ant-design/icons'
import type { SequenceData } from '../api'
import { getProtocolColor } from '../utils/constants'

interface Props {
  data: SequenceData
  onPacketClick?: (packetId: number) => void
}

const NODE_WIDTH = 160
const NODE_SPACING = 60
const TOP_MARGIN = 40
const BOTTOM_MARGIN = 40
const LINE_HEIGHT = 48
const ARROW_SIZE = 6

export default function SequenceDiagram({ data, onPacketClick }: Props) {
  const containerRef = useRef<HTMLDivElement>(null)
  const [hoveredMsg, setHoveredMsg] = useState<number | null>(null)

  const { nodes, messages, phases, time_range } = data

  if (!nodes.length || !messages.length) {
    return (
      <div style={{ padding: 40, textAlign: 'center', color: '#999' }}>
        暂无时序数据
      </div>
    )
  }

  // 计算每条消息的 Y 坐标
  const timeSpan = time_range[1] - time_range[0] || 1
  const msgYs = messages.map((m) => {
    const ratio = (m.timestamp - time_range[0]) / timeSpan
    return TOP_MARGIN + ratio * (messages.length * LINE_HEIGHT * 0.75)
  })

  const totalHeight = Math.max(
    msgYs[msgYs.length - 1] + BOTTOM_MARGIN,
    messages.length * LINE_HEIGHT + BOTTOM_MARGIN
  )

  // 为减少重叠，使用索引均匀分布
  const useIndexBased = messages.length > 10
  const getY = (index: number) => {
    if (useIndexBased) {
      return TOP_MARGIN + index * LINE_HEIGHT
    }
    return msgYs[index] || TOP_MARGIN + index * LINE_HEIGHT
  }

  // 获取节点 X 坐标
  const getX = (ip: string): number => {
    const idx = nodes.findIndex((n) => n.id === ip)
    if (idx >= 0) {
      return 60 + idx * (NODE_WIDTH + NODE_SPACING)
    }
    // 未知节点放在末尾
    return 60 + nodes.length * (NODE_WIDTH + NODE_SPACING)
  }

  // 构建 phase 区间映射
  const phaseRanges = phases.map((phase) => {
    const startIdx = messages.findIndex((m) => m.id === phase.start_id)
    const endIdx = messages.findIndex((m) => m.id === phase.end_id)
    return { ...phase, startIdx, endIdx }
  }).filter(p => p.startIdx >= 0 && p.endIdx >= 0)

  const svgWidth = 60 + nodes.length * (NODE_WIDTH + NODE_SPACING) + 60
  const svgHeight = useIndexBased
    ? TOP_MARGIN + messages.length * LINE_HEIGHT + BOTTOM_MARGIN
    : totalHeight

  return (
    <div
      ref={containerRef}
      style={{
        width: '100%',
        overflow: 'auto',
        maxHeight: 'calc(100vh - 300px)',
        background: '#fafafa',
      }}
    >
      <svg
        width={Math.max(svgWidth, 800)}
        height={Math.max(svgHeight, 400)}
        style={{ minWidth: '100%' }}
      >
        {/* Phase 背景标注 */}
        {phaseRanges.map((phase, i) => {
          const y1 = getY(phase.startIdx)
          const y2 = getY(phase.endIdx) + 20
          return (
            <g key={`phase-${i}`}>
              <rect
                x={10}
                y={y1 - 10}
                width={svgWidth - 20}
                height={y2 - y1 + 10}
                fill={phase.color}
                opacity={0.08}
                rx={4}
              />
              <text
                x={20}
                y={y1 + 14}
                fontSize={12}
                fill={phase.color}
                fontWeight="bold"
              >
                {phase.name}
              </text>
            </g>
          )
        })}

        {/* 节点标题 */}
        {nodes.map((node) => {
          const x = getX(node.id)
          return (
            <g key={`node-${node.id}`}>
              <rect
                x={x}
                y={8}
                width={NODE_WIDTH}
                height={24}
                rx={4}
                fill="#1677ff"
                opacity={0.9}
              />
              <text
                x={x + NODE_WIDTH / 2}
                y={24}
                textAnchor="middle"
                fontSize={11}
                fill="#fff"
                fontWeight="bold"
              >
                {node.label}
              </text>
            </g>
          )
        })}

        {/* 节点生命线 */}
        {nodes.map((node) => {
          const x = getX(node.id) + NODE_WIDTH / 2
          return (
            <line
              key={`lifeline-${node.id}`}
              x1={x}
              y1={38}
              x2={x}
              y2={svgHeight}
              stroke="#d9d9d9"
              strokeWidth={1}
              strokeDasharray="4,4"
            />
          )
        })}

        {/* 消息箭头 */}
        {messages.map((msg, index) => {
          const y = getY(index)
          const fromX = getX(msg.from_id) + NODE_WIDTH / 2
          const toX = getX(msg.to_id) + NODE_WIDTH / 2
          const isRight = toX > fromX
          const color = getProtocolColor(msg.protocol)
          const isHovered = hoveredMsg === msg.id
          const isAnomaly = msg.is_anomaly

          // 箭头端点
          const arrowTipX = isRight ? toX - 8 : toX + 8
          const arrowBaseX = isRight ? toX - 14 : toX + 14

          return (
            <g
              key={`msg-${msg.id}`}
              onMouseEnter={() => setHoveredMsg(msg.id)}
              onMouseLeave={() => setHoveredMsg(null)}
              onClick={() => onPacketClick?.(msg.id)}
              style={{ cursor: 'pointer' }}
            >
              {/* 消息线 */}
              <line
                x1={fromX}
                y1={y}
                x2={arrowTipX}
                y2={y}
                stroke={isAnomaly ? '#ff4d4f' : color}
                strokeWidth={isHovered ? 2.5 : 1.5}
                opacity={isHovered ? 1 : 0.8}
              />
              {/* 箭头 */}
              <polygon
                points={
                  isRight
                    ? `${arrowTipX},${y} ${arrowBaseX},${y - ARROW_SIZE} ${arrowBaseX},${y + ARROW_SIZE}`
                    : `${arrowTipX},${y} ${arrowBaseX},${y - ARROW_SIZE} ${arrowBaseX},${y + ARROW_SIZE}`
                }
                fill={isAnomaly ? '#ff4d4f' : color}
              />
              {/* 协议标签 */}
              <rect
                x={Math.min(fromX, toX) + Math.abs(toX - fromX) / 2 - 20}
                y={y - 9}
                width={40}
                height={16}
                rx={3}
                fill={color}
                opacity={0.9}
              />
              <text
                x={Math.min(fromX, toX) + Math.abs(toX - fromX) / 2}
                y={y + 2}
                textAnchor="middle"
                fontSize={9}
                fill="#fff"
                fontWeight="bold"
              >
                {msg.protocol}
              </text>
              {/* 异常标记 */}
              {isAnomaly && (
                <text
                  x={Math.min(fromX, toX) + Math.abs(toX - fromX) / 2 + 24}
                  y={y + 3}
                  fontSize={12}
                  fill="#ff4d4f"
                >
                  ⚠
                </text>
              )}

              {/* Hover 提示 */}
              {isHovered && (
                <g>
                  <rect
                    x={Math.min(fromX, toX) + Math.abs(toX - fromX) / 2 - 60}
                    y={y - 32}
                    width={140}
                    height={20}
                    rx={4}
                    fill="rgba(0,0,0,0.75)"
                  />
                  <text
                    x={Math.min(fromX, toX) + Math.abs(toX - fromX) / 2 + 10}
                    y={y - 18}
                    fontSize={10}
                    fill="#fff"
                  >
                    {msg.info?.slice(0, 25) || `${msg.from_id} → ${msg.to_id}`}
                    {msg.flags ? ` [${msg.flags}]` : ''}
                  </text>
                </g>
              )}
            </g>
          )
        })}
      </svg>

      {/* 图例 */}
      <div style={{ padding: '8px 16px', borderTop: '1px solid #f0f0f0', display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <span style={{ fontSize: 12, color: '#999' }}>图例:</span>
        {['TCP', 'UDP', 'HTTP', 'DNS', 'DHCP', 'ARP', 'ICMP'].map((proto) => (
          <Tag key={proto} color={getProtocolColor(proto)} style={{ fontSize: 11 }}>{proto}</Tag>
        ))}
        <Tag color="#ff4d4f" style={{ fontSize: 11 }}>⚠ 异常</Tag>
      </div>
    </div>
  )
}
