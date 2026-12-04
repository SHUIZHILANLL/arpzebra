#!/usr/bin/env python3
"""扫描指定网段的 ARP 设备
用法: python scan_seg.py <网段> [更多网段...]    例: python scan_seg.py 192.168.1.0/24
"""
import sys
from scapy.all import ARP, Ether, srp
from scapy.arch.windows import get_windows_if_list


def pick_wlan():
    for i in get_windows_if_list():
        desc = i.get("description", "")
        if "WiFi" in desc or "Wireless" in desc:
            v4 = [x for x in i.get("ips", []) if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", desc, v4[0]
    return None, None, None


def main():
    segs = sys.argv[1:] or ["172.20.192.0/24"]
    npf, desc, myip = pick_wlan()
    if not npf:
        print("[!] 找不到 WLAN")
        return
    print(f"网卡: {desc}  ({myip})")
    print()

    total = 0
    for seg in segs:
        print(f"--- {seg} ---")
        try:
            ans, _u = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=seg),
                          iface=npf, timeout=4, verbose=0)
            print(f"  {len(ans)} 台")
            rows = sorted(ans, key=lambda x: tuple(int(p) for p in x[1].psrc.split(".")))
            for _s, r in rows:
                print(f"    {r.psrc:<16} {r.hwsrc}")
            total += len(ans)
        except Exception as e:
            print(f"  失败: {e}")
        print()

    print(f"合计 {total} 台")
    print("提示: 2e:/da:/02: 开头的是手机随机 MAC")


if __name__ == "__main__":
    main()
