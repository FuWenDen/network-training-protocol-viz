# 数据库设计文档

## 数据库选型
- **数据库**: SQLite 3
- **ORM**: SQLAlchemy 2.0
- **文件位置**: `backend/protocol_viz.db`

## ER 图说明
```
uploaded_files (1) ─────< (N) packets (N) >───── (1) sessions
                          │
                          └── file_id (FK)
                          └── session_id (FK, nullable)
```

## 表结构

### 表 1: uploaded_files（上传文件记录）

| 字段 | 类型 | 约束 | 说明 |
|------|------|------|------|
| id | INTEGER | PK, AUTOINCREMENT | 主键 |
| filename | VARCHAR(255) | NOT NULL | 原始文件名 |
| file_path | VARCHAR(512) | NOT NULL | 服务端存储路径 |
| file_size | INTEGER | DEFAULT 0 | 文件大小（字节） |
| packet_count | INTEGER | DEFAULT 0 | 数据包总数 |
| protocols_found | VARCHAR(512) | DEFAULT '[]' | 发现的协议列表（JSON） |
| created_at | DATETIME | DEFAULT NOW | 上传时间 |

### 表 2: sessions（通信会话）

| 字段 | 类型 | 约束 | 说明 |
|------|------|------|------|
| id | INTEGER | PK, AUTOINCREMENT | 主键 |
| file_id | INTEGER | FK → uploaded_files.id, ON DELETE CASCADE | 关联文件 |
| src_ip | VARCHAR(45) | NOT NULL | 源 IP |
| dst_ip | VARCHAR(45) | NOT NULL | 目的 IP |
| src_port | INTEGER | DEFAULT 0 | 源端口 |
| dst_port | INTEGER | DEFAULT 0 | 目的端口 |
| protocol | VARCHAR(10) | | 传输层协议（TCP/UDP） |
| app_protocol | VARCHAR(20) | | 应用层协议（HTTP/DNS/DHCP） |
| packet_ids | TEXT | DEFAULT '[]' | 会话中的包 ID 列表（JSON） |
| start_time | FLOAT | | 会话开始时间戳 |
| end_time | FLOAT | | 会话结束时间戳 |
| packet_count | INTEGER | | 会话中的包数量 |

### 表 3: packets（数据包详情）

| 字段 | 类型 | 约束 | 说明 |
|------|------|------|------|
| id | INTEGER | PK, AUTOINCREMENT | 主键 |
| file_id | INTEGER | FK → uploaded_files.id, ON DELETE CASCADE | 关联文件 |
| session_id | INTEGER | FK → sessions.id, ON DELETE SET NULL, NULLABLE | 关联会话 |
| timestamp | FLOAT | DEFAULT 0 | 相对时间戳（秒） |
| src_mac | VARCHAR(17) | DEFAULT '' | 源 MAC 地址 |
| dst_mac | VARCHAR(17) | DEFAULT '' | 目的 MAC 地址 |
| src_ip | VARCHAR(45) | DEFAULT '' | 源 IP 地址 |
| dst_ip | VARCHAR(45) | DEFAULT '' | 目的 IP 地址 |
| src_port | INTEGER | DEFAULT 0 | 源端口 |
| dst_port | INTEGER | DEFAULT 0 | 目的端口 |
| protocol | VARCHAR(20) | DEFAULT '' | 协议类型 |
| length | INTEGER | DEFAULT 0 | 包长度（字节） |
| info | VARCHAR(512) | DEFAULT '' | 摘要信息 |
| raw_data | TEXT | DEFAULT '{}' | 完整协议字段（JSON） |
| flags | VARCHAR(20) | DEFAULT '' | TCP Flags |
| is_anomaly | BOOLEAN | DEFAULT FALSE | 是否异常 |
| anomaly_type | VARCHAR(50) | DEFAULT '' | 异常类型 |

## 索引建议

```sql
-- 提升查询性能的索引
CREATE INDEX idx_packets_file_id ON packets(file_id);
CREATE INDEX idx_packets_session_id ON packets(session_id);
CREATE INDEX idx_packets_protocol ON packets(protocol);
CREATE INDEX idx_sessions_file_id ON sessions(file_id);
```

## 级联删除
- 删除 `uploaded_files` 记录时，自动级联删除关联的 `packets` 和 `sessions` 记录
- `packets.session_id` 在 `sessions` 被删除时设为 NULL

## 数据量估算
- 每个数据包约 1KB 存储空间
- 10 万包的抓包文件约需 100MB 数据库空间
- 建议定期清理旧文件或使用文件大小限制（当前 50MB）
