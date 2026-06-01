"""后端 parser 单元测试（从 test 目录运行）"""
import os
import sys

# 添加 backend 到 path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

# 直接导入 backend 中的测试
from test_parser import test_parse_pcap, test_parse_arp, test_empty_file

if __name__ == "__main__":
    test_parse_pcap()
    test_parse_arp()
    test_empty_file()
    print("\n=== test/ 目录测试通过! ===")
