# API 接口文档

Base URL: `http://localhost:8000/api`

Swagger 文档: `http://localhost:8000/api/docs`

## 统一返回格式

所有接口统一返回以下格式：

```json
{
  "code": 200,
  "message": "success",
  "data": {}
}
```

- `code`: 状态码（200 成功，400/404/500 失败）
- `message`: 提示信息
- `data`: 响应数据（可为 null）

## 接口列表

### 1. 健康检查
```
GET /api/health
```
响应：
```json
{ "code": 200, "message": "success", "data": { "status": "ok" } }
```

---

### 2. 上传文件
```
POST /api/upload
Content-Type: multipart/form-data

参数:
  file: File (.pcap 或 .pcapng)
```
成功响应：
```json
{
  "code": 200,
  "message": "success",
  "data": {
    "id": 1,
    "filename": "example.pcap",
    "file_size": 12345,
    "packet_count": 100,
    "protocols_found": ["TCP", "DNS", "HTTP", "ARP"],
    "session_count": 5,
    "anomaly_count": 2
  }
}
```

---

### 3. 获取文件列表
```
GET /api/files
```
响应：
```json
{
  "code": 200,
  "data": {
    "total": 3,
    "items": [
      {
        "id": 1,
        "filename": "example.pcap",
        "file_size": 12345,
        "packet_count": 100,
        "protocols_found": "[\"TCP\",\"DNS\"]",
        "created_at": "2024-01-01T12:00:00"
      }
    ]
  }
}
```

---

### 4. 获取文件详情
```
GET /api/files/{file_id}
```

---

### 5. 删除文件
```
DELETE /api/files/{file_id}
```

---

### 6. 获取数据包列表
```
GET /api/files/{file_id}/packets

查询参数:
  page        int    (默认 1)
  page_size   int    (默认 50, 最大 200)
  protocol    string (可选, 协议过滤)
  keyword     string (可选, 关键词搜索)
  anomaly_only bool  (可选, 仅异常)
  src_ip      string (可选, 源 IP 过滤)
  dst_ip      string (可选, 目的 IP 过滤)
```
响应：
```json
{
  "code": 200,
  "data": {
    "total": 100,
    "page": 1,
    "page_size": 50,
    "items": [
      {
        "id": 1,
        "file_id": 1,
        "session_id": 1,
        "timestamp": 0.001234,
        "src_mac": "00:50:56:c0:00:01",
        "dst_mac": "00:0c:29:ab:cd:ef",
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 80,
        "protocol": "HTTP",
        "length": 1500,
        "info": "192.168.1.10:54321 > 93.184.216.34:80 HTTP",
        "flags": "ACK",
        "is_anomaly": false,
        "anomaly_type": ""
      }
    ]
  }
}
```

---

### 7. 获取数据包详情
```
GET /api/files/{file_id}/packets/{pkt_id}
```
响应 data 中额外包含 `raw_data` 字段（完整协议字段 JSON）：
```json
{
  "protocol": "HTTP",
  "raw_data": {
    "seq": 1001,
    "ack": 5001,
    "flags_raw": 16,
    "window": 65535,
    "http_method": "GET",
    "http_url": "/index.html",
    "http_headers": {
      "Host": "example.com",
      "User-Agent": "Mozilla/5.0"
    }
  }
}
```

---

### 8. 获取协议列表（用于过滤器）
```
GET /api/files/{file_id}/protocols
```
响应：
```json
{
  "code": 200,
  "data": [
    { "protocol": "TCP", "count": 45 },
    { "protocol": "HTTP", "count": 30 },
    { "protocol": "DNS", "count": 10 }
  ]
}
```

---

### 9. 获取异常包列表
```
GET /api/files/{file_id}/anomalies
```

---

### 10. 获取会话列表
```
GET /api/files/{file_id}/sessions
```
响应：
```json
{
  "code": 200,
  "data": {
    "total": 5,
    "items": [
      {
        "id": 1,
        "file_id": 1,
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 80,
        "protocol": "TCP",
        "app_protocol": "HTTP",
        "start_time": 0.001,
        "end_time": 5.234,
        "packet_count": 45
      }
    ]
  }
}
```

---

### 11. 获取会话详情
```
GET /api/files/{file_id}/sessions/{session_id}
```
响应 data 中额外包含 `packet_ids` 和 `packets` 字段。

---

### 12. 获取时序图数据
```
GET /api/files/{file_id}/sequence
```
响应：
```json
{
  "code": 200,
  "data": {
    "nodes": [
      { "id": "192.168.1.10", "label": "192.168.1.10", "type": "host" },
      { "id": "93.184.216.34", "label": "93.184.216.34", "type": "host" }
    ],
    "messages": [
      {
        "id": 1,
        "from_id": "192.168.1.10",
        "to_id": "93.184.216.34",
        "timestamp": 0.001234,
        "protocol": "TCP",
        "info": "SYN 握手",
        "flags": "SYN",
        "is_anomaly": false
      }
    ],
    "phases": [
      {
        "name": "TCP 三次握手",
        "start_id": 1,
        "end_id": 3,
        "color": "#52c41a"
      }
    ],
    "time_range": [0.0, 5.234]
  }
}
```

---

### 13. 获取分析报告
```
GET /api/files/{file_id}/analysis
```
响应：
```json
{
  "code": 200,
  "data": {
    "file_id": 1,
    "filename": "example.pcap",
    "traffic_stats": {
      "total_packets": 100,
      "total_bytes": 50000,
      "protocol_distribution": { "TCP": 45, "HTTP": 30 },
      "byte_distribution": { "TCP": 30000, "HTTP": 20000 }
    },
    "sessions": [
      {
        "session_id": 1,
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "protocol": "TCP",
        "app_protocol": "HTTP",
        "packet_count": 45,
        "summary": "TCP 连接: 192.168.1.10:54321 - 93.184.216.34:80",
        "details": ["握手完成", "HTTP GET /index.html", "HTTP 200 OK"],
        "key_events": [{"type": "handshake", "name": "三次握手"}],
        "is_complete": true
      }
    ],
    "anomalies": [],
    "overview": "本次抓包共捕获 100 个数据包...",
    "generated_at": "2024-01-01T12:00:00"
  }
}
```
