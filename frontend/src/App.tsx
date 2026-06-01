import { Routes, Route, Link, useLocation } from 'react-router-dom'
import { Layout, Menu } from 'antd'
import {
  UploadOutlined,
  UnorderedListOutlined,
  ApartmentOutlined,
  BarChartOutlined,
  PlayCircleOutlined,
  HomeOutlined,
} from '@ant-design/icons'
import HomePage from './pages/HomePage'
import PacketListPage from './pages/PacketListPage'
import SessionPage from './pages/SessionPage'
import AnalysisReport from './pages/AnalysisReport'
import HandshakeAnimation from './pages/HandshakeAnimation'

const { Header, Content } = Layout

const menuItems = [
  { key: '/', icon: <HomeOutlined />, label: <Link to="/">首页</Link> },
  { key: '/packets', icon: <UnorderedListOutlined />, label: <Link to="/packets">数据包</Link> },
  { key: '/sessions', icon: <ApartmentOutlined />, label: <Link to="/sessions">时序图</Link> },
  { key: '/report', icon: <BarChartOutlined />, label: <Link to="/report">分析报告</Link> },
  { key: '/animation', icon: <PlayCircleOutlined />, label: <Link to="/animation">TCP动画</Link> },
]

export default function App() {
  const location = useLocation()

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Header
        style={{
          display: 'flex',
          alignItems: 'center',
          background: '#001529',
          padding: '0 24px',
          position: 'sticky',
          top: 0,
          zIndex: 100,
        }}
      >
        <div
          style={{
            color: '#fff',
            fontSize: 18,
            fontWeight: 'bold',
            marginRight: 40,
            whiteSpace: 'nowrap',
          }}
        >
          🌐 网络协议可视化平台
        </div>
        <Menu
          theme="dark"
          mode="horizontal"
          selectedKeys={[location.pathname]}
          items={menuItems}
          style={{ flex: 1, minWidth: 0 }}
        />
      </Header>
      <Content style={{ padding: 0 }}>
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/packets" element={<PacketListPage />} />
          <Route path="/sessions" element={<SessionPage />} />
          <Route path="/report" element={<AnalysisReport />} />
          <Route path="/animation" element={<HandshakeAnimation />} />
        </Routes>
      </Content>
    </Layout>
  )
}
