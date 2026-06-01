# 系统设计文档

## 1. 系统架构

```
┌────────────────────────────────────────────────────────────┐
│                      用户浏览器                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │       React 18 SPA (Vite + TypeScript)               │  │
│  │  ┌─────────┐ ┌─────────┐ ┌───────────┐ ┌────────┐  │  │
│  │  │ HomePage│ │PacketList│ │SessionView│ │Report  │  │  │
│  │  └────┬────┘ └────┬────┘ └─────┬─────┘ └───┬────┘  │  │
│  │       └───────────┴────────────┴─────────────┘       │  │
│  │                     │ HTTP REST API                   │  │
│  └─────────────────────┼────────────────────────────────┘  │
└────────────────────────┼────────────────────────────────────┘
                         │
┌────────────────────────┼────────────────────────────────────┐
│                   FastAPI Server (port 8000)                 │
│  ┌─────────────────────┼──────────────────────────────────┐ │
│  │               Routers Layer                             │ │
│  │  /files   /packets   /sessions   /analysis   /upload   │ │
│  └─────────────────────┼──────────────────────────────────┘ │
│  ┌─────────────────────┼──────────────────────────────┐    │
│  │              Services Layer                          │    │
│  │  PcapParser → SessionBuilder → ProtocolAnalyzer    │    │
│  │                      ↘ AnomalyDetector              │    │
│  └─────────────────────┼──────────────────────────────┘    │
│  ┌─────────────────────┼──────────────────────────────┐    │
│  │              Data Layer                              │    │
│  │         SQLAlchemy ORM → SQLite                      │    │
│  └─────────────────────────────────────────────────────┘    │
│                      │ 文件系统                              │
│                   uploads/                                   │
└──────────────────────────────────────────────────────────────┘
```

## 2. 前后端交互流程

```
1. 上传流程：
   用户选择文件 → POST /api/upload
   → 后端保存文件 → PcapParser 解析
   → 数据包入库 → SessionBuilder 构建会话
   → ProtocolAnalyzer 分析 → AnomalyDetector 检测
   → 返回解析结果

2. 查看流程：
   前端请求 GET /api/files/{id}/packets
   → 后端分页查询 SQLite → 返回 JSON 数据
   → 前端 Ant Design Table 渲染

3. 时序图流程：
   前端请求 GET /api/files/{id}/sequence
   → 后端收集 nodes + messages + phases
   → 前端 SequenceDiagram 组件渲染 SVG

4. 报告流程：
   前端请求 GET /api/files/{id}/analysis
   → 后端聚合流量统计 + 会话分析 + 异常汇总
   → 前端 AnalysisReport 多卡片展示
```

## 3. 核心模块设计

### 3.1 抓包解析引擎（pcap_parser.py）
**设计思路**：纯手动二进制解析，无需 scapy/wireshark 运行时依赖。

解析链路：
```
文件头识别 (magic number)
  → PCAP/PCAPNG 格式判断
  → 逐包解析: Packet Header → Ethernet Frame → IP Header → TCP/UDP/ICMP
  → 应用层识别: HTTP/DNS/DHCP（基于端口 + 内容特征）
  → 统一输出 dict 格式
```

### 3.2 会话构建器（session_builder.py）
**设计思路**：按 5 元组 `(src_ip, dst_ip, src_port, dst_port, protocol)` 分组。

- TCP/UDP 会话合并双向（交换 src/dst 的会话归为一组）
- ARP/DNS/DHCP 按 ip 对分组
- 计算会话的起止时间和包数量

### 3.3 协议分析器（protocol_analyzer.py）
**设计思路**：在每个会话内部识别通信模式。

TCP 会话识别：
- 前 10 个包中匹配 SYN → SYN+ACK → ACK 模式 → 三次握手
- 后 10 个包中匹配 FIN → ACK → FIN → ACK 模式 → 四次挥手
- 计算 RTT（握手往返时延）

DNS 会话识别：
- 匹配 query → response 对
- 提取域名和解析结果

### 3.4 异常检测器（anomaly_detector.py）
- TCP 重传：同连接中相同 sequence 号重复
- RST 包标记
- ICMP 目标不可达标记

## 4. 时序图设计

时序图使用 SVG 渲染，由后端提供结构化数据：
- **nodes**: 参与通信的 IP 端点列表
- **messages**: 数据包抽象为端点间的消息（箭头）
- **phases**: 协议阶段标注（握手、数据传输、挥手）

不同协议用不同颜色区分（见 constants.ts）。

## 5. 前端路由设计

| 路径 | 页面 | 功能 |
|------|------|------|
| `/` | HomePage | 文件上传 + 文件列表 |
| `/packets?fileId=X` | PacketListPage | 数据包列表 + 过滤 |
| `/sessions?fileId=X` | SessionPage | 时序图 + 会话 |
| `/report?fileId=X` | AnalysisReport | 分析报告 |
| `/animation` | HandshakeAnimation | TCP 动画 |

fileId 通过 URL 参数传递，各页面独立加载数据。

## 6. 技术决策

| 决策 | 选择 | 原因 |
|------|------|------|
| 抓包解析方式 | 纯手动二进制解析 | 零外部依赖，不需要安装 scapy/Npcap/WinPcap |
| 文件存储 | 本地文件系统 | 简单，无外部存储依赖 |
| 数据库 | SQLite | 零配置，适合单机部署 |
| 可视化 | 自定义 SVG | 完全可控，不依赖第三方库，轻量 |
| 动画 | SVG + JS 定时器 | 适合步骤化演示，兼容性好 |
| TypeScript | 是 | 更好的代码提示，减少运行时错误 |
