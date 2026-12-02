#!/usr/bin/env python3
"""
被动 ARP 监听 - 收集局域网内所有活动设备
用法（管理员）: python arp_watch.py [秒数]
"""
import sys
import time
from collections import OrderedDict

from scapy.all import ARP, Ether, sniff
from scapy.arch.windows import get_windows_if_list


def pick_wlan():
    for i in get_windows_if_list():
        desc = i.get("description", "")
        ips = i.get("ips", [])
        if "WiFi" in desc or "Wireless" in desc or "802.11" in desc:
            v4 = [x for x in ips if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", desc, i.get("mac", ""), v4[0]
    return None, None, None, None


def main():
    dur = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    npf, desc, mac, ip = pick_wlan()
    if not npf:
        print("[!] 找不到 WLAN 网卡")
        return

    print("=" * 56)
    print(f"  被动 ARP 监听  {dur} 秒")
    print(f"  网卡: {desc}")
    print(f"  本机: {ip}  {mac}")
    print("=" * 56)
    print("  让目标设备产生一点网络活动（刷微信/开网页）")
    print()

    seen = OrderedDict()

    def handle(pkt):
        if ARP not in pkt:
            return
        arp = pkt[ARP]
        # 只记录可信的源（sender）
        pairs = [(arp.psrc, arp.hwsrc)]
        if arp.op == 2:  # ARP reply 里 psrc/hwsrc 是回复方
            pairs = [(arp.psrc, arp.hwsrc), (arp.pdst, arp.hwdst)]
        for ipx, macx in pairs:
            if not ipx or not macx or macx == "00:00:00:00:00:00":
                continue
            if ipx.startswith("0.") or ipx.endswith(".255") or ipx == ip:
                continue
            if macx not in [v for v in seen.values()]:
                if ipx not in seen:
                    seen[ipx] = macx
                    tag = " <-- 可能是你的手机" if macx.lower().startswith("2e:") or macx.lower().startswith("da:") else ""
                    print(f"  [+] {ipx:<16} {macx}{tag}")

    t0 = time.time()
    try:
        sniff(iface=npf, filter="arp", prn=handle, store=False,
              timeout=dur, promisc=True)
    except KeyboardInterrupt:
        pass

    print()
    print("=" * 56)
    print(f"  共发现 {len(seen)} 台设备（用时 {int(time.time()-t0)} 秒）")
    print("=" * 56)
    for ipx, macx in seen.items():
        print(f"  {ipx:<16} {macx}")
    print()
    print("提示：MAC 以 2e: / da: / 02: 开头的是「随机 MAC」（手机隐私地址）")


if __name__ == "__main__":
    main()
