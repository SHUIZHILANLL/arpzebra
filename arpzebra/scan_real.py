#!/usr/bin/env python3
"""
扫描并过滤网关代答，只显示真实设备
用法: python scan_real.py <网段> [更多网段]    例: python scan_real.py 192.168.1.0/24
"""
import sys
import time

from scapy.all import ARP, Ether, srp
from scapy.arch.windows import get_windows_if_list

GATEWAYS = {"f8:53:29:7e:f4:7f", "ce:5e:bb:0c:b7:c6"}


def pick_wlan():
    for i in get_windows_if_list():
        d = i.get("description", "")
        if "WiFi" in d or "Wireless" in d:
            v4 = [x for x in i.get("ips", []) if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", d, i.get("mac", ""), v4[0]
    return None, None, None, None


def main():
    segs = sys.argv[1:] or ["172.20.152.0/24"]
    npf, desc, mymac, myip = pick_wlan()
    print(f"网卡: {desc}  ({myip})")
    print(f"本机 MAC: {mymac}")
    print(f"网关 MAC: f8:53:29:7e:f4:7f")
    print()

    real = []
    for seg in segs:
        print(f"--- 扫描 {seg} ---")
        try:
            ans, _u = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=seg),
                          iface=npf, timeout=4, verbose=0)
        except Exception as e:
            print(f"  失败: {e}")
            continue

        gw_count = 0
        for _s, r in ans:
            mac = r.hwsrc.lower()
            if mac in GATEWAYS:
                gw_count += 1
                continue
            real.append((r.psrc, r.hwsrc))
        print(f"  响应 {len(ans)} 个，其中网关代答 {gw_count} 个，真实设备 {len(real)} 个")
        print()

    if real:
        print("=" * 60)
        print(f"  真实设备（{len(real)} 台）")
        print("=" * 60)
        real.sort(key=lambda x: tuple(int(p) for p in x[0].split(".")))
        for ip, mac in real:
            tag = ""
            if mac.lower().startswith(("2e:", "da:", "02:", "3e:", "4a:", "6a:")):
                tag = "  <-- 手机随机 MAC"
            elif mac.lower() == mymac.lower():
                tag = "  <-- 本机"
            print(f"  {ip:<16} {mac}{tag}")
    else:
        print("=" * 60)
        print("  没有发现真实设备")
        print("  可能: 手机休眠 / 不在这个网段 / WiFi 断开")
        print("=" * 60)


if __name__ == "__main__":
    main()
