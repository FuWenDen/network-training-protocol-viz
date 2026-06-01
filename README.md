# 🌐 网络协议可视化学习与抓包分析平台

基于 Web 的网络协议可视化学习平台，支持上传抓包文件（.pcap/.pcapng），自动解析网络协议并生成可视化通信时序图和分析报告。

## 项目背景

在计算机网络课程中，TCP 三次握手、四次挥手、ARP、DNS、HTTP、ICMP、DHCP 等协议非常重要。但这些协议如果只看教材文字，理解起来比较抽象。本项目通过可视化手段，将网络通信过程直观地展示出来，帮助学习网络协议。

## 功能列表

### 基础功能
- ✅ 上传 .pcap / .pcapng 抓包文件
- ✅ 解析 ARP、ICMP、DNS、TCP、UDP、HTTP、DHCP 等 7+ 种协议
- ✅ 按会话展示通信过程
- ✅ 数据包列表展示（分页、过滤、搜索）
- ✅ 通信时序图（SVG 可视化）
- ✅ 数据包详情查看（源/目的 IP、端口、协议类型、完整字段）
- ✅ 协议分析报告自动生成

### 进阶功能
- ✅ TCP 三次握手动画演示
- ✅ TCP 四次挥手动画演示
- ✅ HTTP 请求头/响应头分析
- ✅ DNS 解析链路展示
- ✅ 异常流量标记（重传、RST、握手失败）
- ✅ 知识卡片讲解

## 技术栈

| 层面 | 技术 |
|------|------|
| **前端框架** | React 18 + TypeScript |
| **前端 UI** | Ant Design 5 |
| **构建工具** | Vite 6 |
| **可视化** | 自定义 SVG 时序图组件 |
| **后端框架** | Python FastAPI |
| **抓包解析** | 纯手动二进制解析（零依赖） |
| **数据库** | SQLite + SQLAlchemy |
| **API 文档** | Swagger UI（自动生成） |

## 项目结构

```
network-training-protocol-viz/
├── README.md                 # 项目说明
├── LICENSE                   # MIT 开源协议
├── docs/                     # 文档
│   ├── PRD.md               # 需求文档
│   ├── API.md               # 接口文档
│   ├── DATABASE.md          # 数据库设计
│   ├── DESIGN.md            # 系统设计
│   └── TEST_REPORT.md       # 测试报告
├── backend/                  # 后端 (FastAPI)
│   ├── main.py              # 应用入口
│   ├── models.py            # 数据库模型
│   ├── schemas.py           # Pydantic 模型
│   ├── routers/             # API 路由
│   └── services/            # 核心服务
├── frontend/                 # 前端 (React)
│   ├── src/pages/           # 页面组件
│   └── src/components/      # 通用组件
├── test/                     # 测试
├── screenshots/              # 项目截图
└── deploy/                   # 部署说明
```

## 安装与运行

### 环境要求
- Python 3.10+
- Node.js 18+
- npm 9+

### 后端启动

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

启动后访问：
- API 文档: http://localhost:8000/api/docs
- 健康检查: http://localhost:8000/api/health

### 前端启动

```bash
cd frontend
npm install
npm run dev
```

启动后访问: http://localhost:3000

## 使用说明

1. **上传抓包文件**：在首页拖拽或点击上传 .pcap/.pcapng 文件
2. **查看数据包列表**：点击文件进入数据包列表，可按协议过滤、关键词搜索
3. **查看数据包详情**：点击数据包行查看完整协议字段（含 HTTP 头、DNS 记录等）
4. **查看通信时序图**：在时序图页面直观查看通信双方的消息交互
5. **查看分析报告**：自动生成协议分析报告，含流量统计、会话分析、异常标记
6. **TCP 动画演示**：在 TCP 动画页面观看三次握手和四次挥手的动画过程

## 支持解析的协议

| 协议 | 解析内容 |
|------|----------|
| **TCP** | 端口、序列号、确认号、Flags(SYN/FIN/RST/ACK)、窗口大小 |
| **UDP** | 端口、长度 |
| **HTTP** | 请求方法、URL、状态码、请求头、响应头 |
| **DNS** | 查询域名、应答 IP、查询/响应类型 |
| **DHCP** | 消息类型(Discover/Offer/Request/ACK)、分配 IP |
| **ARP** | 操作类型(请求/响应)、MAC-IP 映射 |
| **ICMP** | 类型(Echo Request/Reply、不可达等) |

## API 统一返回格式

```json
// 成功
{ "code": 200, "message": "success", "data": {} }

// 失败
{ "code": 400, "message": "文件格式错误", "data": null }
```

## 开源协议

MIT License - 详见 [LICENSE](LICENSE)
