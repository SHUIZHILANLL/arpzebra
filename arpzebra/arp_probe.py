#!/usr/bin/env python3
"""
验证 ARP 响应来源：对指定 IP 发 ARP 请求，抓所有 ARP 回复
用法: python arp_probe.py <目标IP>    例: python arp_probe.py 192.168.1.100
"""
import sys
import threading
import time

from scapy.all import ARP, Ether, srp1, sniff
from scapy.arch.windows import get_windows_if_list

VICTIM = sys.argv[1] if len(sys.argv) > 1 else "172.20.152.35"


def pick_wlan():
    for i in get_windows_if_list():
        d = i.get("description", "")
        if "WiFi" in d or "Wireless" in d:
            v4 = [x for x in i.get("ips", []) if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", d, i.get("mac", ""), v4[0]
    return None, None, None, None


npf, desc, mymac, myip = pick_wlan()
if not npf:
    print("[!] 找不到 WLAN")
    sys.exit(1)

print("=" * 60)
print(f"  网卡: {desc}  ({myip}, {mymac})")
print(f"  目标: {VICTIM}")
print("=" * 60)

replies = []


def sniffer():
    def h(pkt):
        if ARP not in pkt:
            return
        a = pkt[ARP]
        if a.op == 2:  # ARP reply
            replies.append({
                "src_ip": a.psrc, "src_mac": a.hwsrc,
                "dst_ip": a.pdst, "dst_mac": a.hwdst,
                "ether_src": pkt[Ether].src if Ether in pkt else "?",
            })
    sniff(iface=npf, filter="arp", prn=h, store=False, timeout=6)


t = threading.Thread(target=sniffer, daemon=True)
t.start()
time.sleep(0.8)

print("\n[发送] ARP 请求：谁的 IP 是", VICTIM)
ans = srp1(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=VICTIM),
           iface=npf, timeout=3, verbose=0)
if ans:
    print(f"[立即回复] MAC = {ans.hwsrc}")
else:
    print("[立即回复] 无")

time.sleep(1)
print("\n[抓到的所有 ARP 回复]")
if not replies:
    print("  一条都没有")
else:
    seen = set()
    for r in replies:
        key = (r["src_ip"], r["src_mac"])
        if key in seen:
            continue
        seen.add(key)
        flag = ""
        if r["src_mac"].lower() == "f8:53:29:7e:f4:7f":
            flag = "  <-- 网关 MAC（代答）"
        elif r["src_mac"].lower() == mymac.lower():
            flag = "  <-- 本机"
        elif r["src_mac"].lower().startswith("2e:"):
            flag = "  <-- 手机随机 MAC（真实设备）"
        print(f"  源IP={r['src_ip']:<16} 源MAC={r['src_mac']:<20} 目的IP={r['dst_ip']}{flag}")

print("\n" + "=" * 60)
print("判读：")
print("  如果回复的 MAC 是 f8:53:29:7e:f4:7f → 网关代答（Proxy ARP / 客户端隔离）")
print("  如果回复的是目标真实 MAC → 直接二层可达")
print("=" * 60)
