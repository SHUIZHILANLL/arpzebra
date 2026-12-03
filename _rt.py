import sys
sys.path.insert(0, r"D:\vm\arpzebra\arpzebra")
import arzebra_v2 as core

print("=== resolve_target_ip 测试 ===")
tests = [
    "172.20.149.52",
    "1.2.3.4",
    "www.baidu.com",
    "bilibili.com",
    "不存在的域名.xyz",
    "",
]
for t in tests:
    r = core.resolve_target_ip(t)
    print(f"  {t!r:26} -> {r}")