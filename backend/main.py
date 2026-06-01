"""FastAPI 应用入口"""
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from database import init_db
from config import UPLOAD_DIR
from routers import files, packets, sessions, analysis

# 创建上传目录
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = FastAPI(
    title="网络协议可视化学习平台 API",
    description="网络协议可视化学习与抓包分析平台后端接口",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# CORS 跨域配置
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 注册路由
app.include_router(files.router, prefix="/api", tags=["文件管理"])
app.include_router(packets.router, prefix="/api", tags=["数据包查询"])
app.include_router(sessions.router, prefix="/api", tags=["会话分析"])
app.include_router(analysis.router, prefix="/api", tags=["协议分析"])

# 静态文件服务（用于前端构建产物部署）
# 如果前端构建了，取消下面的注释
# if os.path.exists("static"):
#     app.mount("/", StaticFiles(directory="static", html=True), name="static")


@app.on_event("startup")
def startup():
    """应用启动时初始化数据库"""
    init_db()
    print("数据库已初始化")


@app.get("/api/health")
def health_check():
    """健康检查"""
    return {"code": 200, "message": "success", "data": {"status": "ok"}}
