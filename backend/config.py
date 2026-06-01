"""应用配置"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# 上传文件存储目录
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

# 数据库路径
DATABASE_URL = f"sqlite:///{os.path.join(BASE_DIR, 'protocol_viz.db')}"

# 允许的文件扩展名
ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}

# 最大文件大小 50MB
MAX_FILE_SIZE = 50 * 1024 * 1024

# 分页默认值
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
