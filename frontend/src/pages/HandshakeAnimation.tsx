import { useState, useCallback } from 'react'
import { Card, Typography, Button, Space, Tag, Steps, Segmented } from 'antd'
import {
  PlayCircleOutlined, PauseCircleOutlined,
  ReloadOutlined, SwapOutlined, SendOutlined,
  LaptopOutlined, CloudServerOutlined,
} from '@ant-design/icons'

const { Title, Text, Paragraph } = Typography

type AnimType = 'handshake' | 'wave'

interface StepInfo {
  name: string
  from: 'client' | 'server'
  to: 'client' | 'server'
  flags: string
  description: string
}

const HANDSHAKE_STEPS: StepInfo[] = [
  {
    name: 'Step 1: SYN',
    from: 'client',
    to: 'server',
    flags: 'SYN',
    description: '客户端发送 SYN 包，seq=x，请求建立连接',
  },
  {
    name: 'Step 2: SYN+ACK',
    from: 'server',
    to: 'client',
    flags: 'SYN, ACK',
    description: '服务端回复 SYN+ACK，seq=y, ack=x+1，确认收到请求',
  },
  {
    name: 'Step 3: ACK',
    from: 'client',
    to: 'server',
    flags: 'ACK',
    description: '客户端发送 ACK，seq=x+1, ack=y+1，连接建立完成',
  },
]

const WAVE_STEPS: StepInfo[] = [
  {
    name: 'Step 1: FIN',
    from: 'client',
    to: 'server',
    flags: 'FIN',
    description: '客户端发送 FIN 包，请求关闭连接',
  },
  {
    name: 'Step 2: ACK',
    from: 'server',
    to: 'client',
    flags: 'ACK',
    description: '服务端回复 ACK，确认收到关闭请求',
  },
  {
    name: 'Step 3: FIN',
    from: 'server',
    to: 'client',
    flags: 'FIN',
    description: '服务端发送 FIN 包，同意关闭连接',
  },
  {
    name: 'Step 4: ACK',
    from: 'client',
    to: 'server',
    flags: 'ACK',
    description: '客户端回复 ACK，连接完全关闭',
  },
]

const CLIENT_X = 80
const SERVER_X = 500
const TOP_Y = 60
const STEP_GAP = 100

export default function HandshakeAnimation() {
  const [animType, setAnimType] = useState<AnimType>('handshake')
  const [currentStep, setCurrentStep] = useState(-1)
  const [animating, setAnimating] = useState(false)
  const [animPaused, setAnimPaused] = useState(false)

  const steps = animType === 'handshake' ? HANDSHAKE_STEPS : WAVE_STEPS
  const svgHeight = steps.length * STEP_GAP + TOP_Y + 40

  const startAnimation = useCallback(async () => {
    setAnimating(true)
    setAnimPaused(false)
    setCurrentStep(-1)

    for (let i = 0; i < steps.length; i++) {
      setCurrentStep(i)
      await new Promise((resolve) => setTimeout(resolve, 1200))
    }

    setCurrentStep(steps.length)
    setAnimating(false)
  }, [steps])

  const pauseAnimation = () => {
    setAnimPaused(!animPaused)
  }

  const resetAnimation = () => {
    setAnimating(false)
    setAnimPaused(false)
    setCurrentStep(-1)
  }

  const getArrowColor = (animType: AnimType, stepIndex: number) => {
    if (animType === 'handshake') {
      return ['#1677ff', '#52c41a', '#fa8c16'][stepIndex]
    }
    return ['#722ed1', '#fa8c16', '#13c2c2', '#52c41a'][stepIndex]
  }

  return (
    <div className="page-container">
      <Title level={4}>
        {animType === 'handshake' ? 'TCP 三次握手' : 'TCP 四次挥手'} 动画演示
      </Title>

      <Space style={{ marginBottom: 24 }}>
        <Segmented
          value={animType}
          onChange={(v) => { setAnimType(v as AnimType); resetAnimation() }}
          options={[
            { label: '三次握手', value: 'handshake', icon: <SwapOutlined /> },
            { label: '四次挥手', value: 'wave', icon: <SwapOutlined /> },
          ]}
        />
        <Button
          type="primary"
          icon={animating && !animPaused ? <PauseCircleOutlined /> : <PlayCircleOutlined />}
          onClick={animating ? pauseAnimation : startAnimation}
          disabled={animating && animPaused}
        >
          {animating && !animPaused ? '暂停' : '播放动画'}
        </Button>
        <Button icon={<ReloadOutlined />} onClick={resetAnimation}>
          重置
        </Button>
      </Space>

      <div style={{ display: 'flex', gap: 24 }}>
        {/* SVG 动画区域 */}
        <Card style={{ flex: 1 }}>
          <svg width={640} height={Math.max(svgHeight, 400)}>
            {/* 标题 */}
            <text
              x={300}
              y={24}
              textAnchor="middle"
              fontSize={16}
              fontWeight="bold"
              fill="#333"
            >
              {animType === 'handshake' ? 'TCP 三次握手动画' : 'TCP 四次挥手动画'}
            </text>

            {/* 客户端 */}
            <g>
              <rect x={CLIENT_X - 30} y={TOP_Y - 30} width={60} height={30} rx={6} fill="#1677ff" />
              <text x={CLIENT_X} y={TOP_Y - 12} textAnchor="middle" fontSize={11} fill="#fff" fontWeight="bold">
                客户端
              </text>
              <LaptopOutlined
                style={{
                  position: 'absolute' as any,
                  // SVG内联用 circle 表示
                }}
              />
              {/* Client lifeline */}
              <line
                x1={CLIENT_X} y1={TOP_Y}
                x2={CLIENT_X} y2={TOP_Y + steps.length * STEP_GAP}
                stroke="#1677ff"
                strokeWidth={2}
                strokeDasharray="6,4"
              />
            </g>

            {/* 服务端 */}
            <g>
              <rect x={SERVER_X - 30} y={TOP_Y - 30} width={60} height={30} rx={6} fill="#52c41a" />
              <text x={SERVER_X} y={TOP_Y - 12} textAnchor="middle" fontSize={11} fill="#fff" fontWeight="bold">
                服务端
              </text>
              {/* Server lifeline */}
              <line
                x1={SERVER_X} y1={TOP_Y}
                x2={SERVER_X} y2={TOP_Y + steps.length * STEP_GAP}
                stroke="#52c41a"
                strokeWidth={2}
                strokeDasharray="6,4"
              />
            </g>

            {/* 步骤动画 */}
            {steps.map((step, i) => {
              const y = TOP_Y + (i + 1) * STEP_GAP - 30
              const visible = currentStep >= i
              const arrowColor = getArrowColor(animType, i)

              if (!visible) return null

              const isLeftToRight = step.from === 'client'
              const fromX = isLeftToRight ? CLIENT_X : SERVER_X
              const toX = isLeftToRight ? SERVER_X : CLIENT_X
              const tipX = isLeftToRight ? toX - 36 : toX + 36
              const baseX = isLeftToRight ? toX - 44 : toX + 44

              return (
                <g key={`step-${i}`} opacity={currentStep >= i ? 1 : 0.3}>
                  {/* 箭头线 */}
                  <line
                    x1={fromX}
                    y1={y}
                    x2={tipX}
                    y2={y}
                    stroke={arrowColor}
                    strokeWidth={3}
                  />
                  {/* 箭头 */}
                  <polygon
                    points={
                      isLeftToRight
                        ? `${tipX},${y} ${baseX},${y - 6} ${baseX},${y + 6}`
                        : `${tipX},${y} ${baseX},${y - 6} ${baseX},${y + 6}`
                    }
                    fill={arrowColor}
                  />

                  {/* Flags 标签 */}
                  <rect
                    x={(fromX + toX) / 2 - 45}
                    y={y - 22}
                    width={90}
                    height={18}
                    rx={4}
                    fill={arrowColor}
                    opacity={0.9}
                  />
                  <text
                    x={(fromX + toX) / 2}
                    y={y - 8}
                    textAnchor="middle"
                    fontSize={10}
                    fill="#fff"
                    fontWeight="bold"
                  >
                    {step.flags}
                  </text>

                  {/* 步骤描述 */}
                  {currentStep === i && (
                    <g>
                      <text
                        x={fromX}
                        y={y + 24}
                        textAnchor={isLeftToRight ? 'start' : 'end'}
                        fontSize={11}
                        fill={arrowColor}
                        fontWeight="bold"
                      >
                        {step.name}
                      </text>
                      <text
                        x={fromX}
                        y={y + 40}
                        textAnchor={isLeftToRight ? 'start' : 'end'}
                        fontSize={10}
                        fill="#666"
                      >
                        {step.description}
                      </text>
                    </g>
                  )}
                </g>
              )
            })}

            {/* 连接建立/关闭状态 */}
            {currentStep >= steps.length && (
              <g>
                <rect
                  x={250}
                  y={TOP_Y + steps.length * STEP_GAP - 10}
                  width={100}
                  height={28}
                  rx={14}
                  fill={animType === 'handshake' ? '#52c41a' : '#ff4d4f'}
                  opacity={0.15}
                />
                <text
                  x={300}
                  y={TOP_Y + steps.length * STEP_GAP + 8}
                  textAnchor="middle"
                  fontSize={12}
                  fontWeight="bold"
                  fill={animType === 'handshake' ? '#52c41a' : '#ff4d4f'}
                >
                  {animType === 'handshake' ? 'ESTABLISHED ✅' : 'CLOSED 🔒'}
                </text>
              </g>
            )}
          </svg>
        </Card>

        {/* 步骤说明 */}
        <Card title="步骤说明" style={{ width: 300 }}>
          <Steps
            direction="vertical"
            size="small"
            current={currentStep}
            status={currentStep >= steps.length ? 'finish' : 'process'}
            items={steps.map((s) => ({
              title: s.name,
              description: (
                <div>
                  <Space size={4} style={{ marginBottom: 4 }}>
                    <Tag color="blue">{s.from === 'client' ? '客户端' : '服务端'}</Tag>
                    <SendOutlined />
                    <Tag color="green">{s.to === 'client' ? '客户端' : '服务端'}</Tag>
                  </Space>
                  <br />
                  <Text type="secondary" style={{ fontSize: 12 }}>{s.description}</Text>
                </div>
              ),
            }))}
          />
        </Card>
      </div>

      {/* 知识卡片 */}
      <Card style={{ marginTop: 24 }}>
        <Title level={5}>
          {animType === 'handshake' ? '📚 三次握手知识点' : '📚 四次挥手知识点'}
        </Title>
        {animType === 'handshake' ? (
          <Paragraph>
            三次握手（Three-Way Handshake）是 TCP 协议建立可靠连接的过程：
            <ol>
              <li><Text strong>第一次握手 (SYN)</Text>：客户端发送 SYN 报文，进入 SYN_SENT 状态。</li>
              <li><Text strong>第二次握手 (SYN+ACK)</Text>：服务端回复 SYN+ACK 报文，进入 SYN_RCVD 状态。</li>
              <li><Text strong>第三次握手 (ACK)</Text>：客户端发送 ACK 报文，双方进入 ESTABLISHED 状态。</li>
            </ol>
            即使网络不可靠，三次握手也能保证通信双方都能确认自己与对方的收发能力正常。
          </Paragraph>
        ) : (
          <Paragraph>
            四次挥手（Four-Way Wavehand）是 TCP 协议优雅关闭连接的过程：
            <ol>
              <li><Text strong>第一次挥手 (FIN)</Text>：主动关闭方发送 FIN 报文。</li>
              <li><Text strong>第二次挥手 (ACK)</Text>：被动关闭方回复 ACK，确认收到关闭请求。</li>
              <li><Text strong>第三次挥手 (FIN)</Text>：被动关闭方发送 FIN 报文，同意关闭。</li>
              <li><Text strong>第四次挥手 (ACK)</Text>：主动关闭方回复 ACK，连接关闭。</li>
            </ol>
            需要四次挥手是因为 TCP 是全双工的，每个方向都需要单独关闭。
          </Paragraph>
        )}
      </Card>
    </div>
  )
}
