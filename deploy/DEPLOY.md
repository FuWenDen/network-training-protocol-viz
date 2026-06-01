# 部署运行说明

## 环境要求

| 软件 | 最低版本 |
|------|----------|
| Python | 3.10+ |
| Node.js | 18+ |
| npm | 9+ |
| 操作系统 | Windows / macOS / Linux |

## 快速启动（开发模式）

### 1. 启动后端

```bash
cd backend

# 安装 Python 依赖
pip install -r requirements.txt

# 启动 FastAPI 服务（开发模式，自动重载）
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

启动后访问：
- http://localhost:8000/api/docs — Swagger API 文档
- http://localhost:8000/api/health — 健康检查

### 2. 启动前端

```bash
cd frontend

# 安装 npm 依赖
npm install

# 启动 Vite 开发服务器（热更新）
npm run dev
```

启动后访问：http://localhost:3000

### 3. 使用平台

1. 准备一个 .pcap 抓包文件
   - 可以用 Wireshark 抓包
   - 可以从 [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures) 下载示例
2. 打开浏览器访问 http://localhost:3000
3. 上传抓包文件即可开始分析

## 生产部署

### 前端构建

```bash
cd frontend
npm run build
# 构建产物在 dist/ 目录
```

### 部署选项 A：一体化部署（推荐）

将前端构建产物放到后端 static 目录，由 FastAPI 统一提供服务：

```bash
# 1. 构建前端
cd frontend && npm run build

# 2. 复制到后端
cp -r dist/* ../backend/static/

# 3. 取消 main.py 中静态文件服务的注释
# app.mount("/", StaticFiles(directory="static", html=True), name="static")

# 4. 启动
cd ../backend
uvicorn main:app --host 0.0.0.0 --port 8000
```

访问 http://localhost:8000 即可。

### 部署选项 B：前后端分离部署

使用 Nginx 反向代理：

```nginx
server {
    listen 80;
    server_name your-domain.com;

    # 前端静态文件
    location / {
        root /path/to/frontend/dist;
        try_files $uri $uri/ /index.html;
    }

    # 后端 API 代理
    location /api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

后端使用 gunicorn 启动：
```bash
cd backend
pip install gunicorn
gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000
```

## 示例抓包文件

可以从以下地址获取测试用抓包文件：
- Wireshark Sample Captures: https://wiki.wireshark.org/SampleCaptures
- 推荐下载 `http.cap` 或 `dns.cap` 进行测试

## 故障排除

### 后端无法启动
- 确保 Python 版本 >= 3.10
- 确保已安装 requirements.txt 中所有依赖
- 检查 8000 端口是否被占用

### 前端无法启动
- 确保 Node.js 版本 >= 18
- 删除 node_modules 后重新 `npm install`
- 检查 3000 端口是否被占用

### 上传文件解析失败
- 确认文件格式为 .pcap 或 .pcapng
- 文件大小不超过 50MB
- 尝试用 Wireshark 打开文件确认文件完整性
