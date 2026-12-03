import sys
sys.path.insert(0, r"D:\vm\arpzebra\arpzebra")
import arzebra_v2 as core
for t in ["www.baidu.com", "bilibili.com", "172.20.149.52"]:
    print(f"  {t:20} -> {core.resolve_target_ip(t)}")