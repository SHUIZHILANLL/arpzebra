import sys, os
sys.path.insert(0, r"D:\vm\arpzebra\arpzebra")
import arzebra_v2 as core
for ip in ["172.20.0.1", "172.20.199.185"]:
    mac = core.resolve_mac("\\Device\\NPF_{FC6B70EE-5041-4089-A96F-DF4D882D794A}", ip, tries=1, timeout=2)
    print(f"  {ip:<18} -> {mac}")