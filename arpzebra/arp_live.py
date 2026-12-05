#!/usr/bin/env python3
"""
实时 ARP 监听 - 显示每一个 ARP 包
用法: python arp_live.py [秒数]
"""
import re
import subprocess
import sys
import time
from collections import OrderedDict

from scapy.all import ARP, Ether, sniff
from scapy.arch.windows import get_windows_if_list

DUR = int(sys.argv[1]) if len(sys.argv) > 1 else 60


def _ps(cmd, timeout=10):
    try:
        o = subprocess.check_output(cmd, shell=True, timeout=timeout,
                                    stderr=subprocess.DEVNULL)
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                return o.decode(enc).strip()
            except Exception:
                continue
    except Exception:
        pass
    return ""


def get_gw_mac():
    """从系统读网关 MAC（不硬编码）"""
    gw_ip = _ps('powershell -NoProfile -Command '
                '"(Get-NetRoute -DestinationPrefix \'0.0.0.0/0\' '
                '-ErrorAction SilentlyContinue | Sort-Object RouteMetric | '
                'Select-Object -First 1).NextHop"')
    gw_ip = gw_ip.splitlines()[0].strip() if gw_ip else ""
    if not gw_ip or not re.match(r"^\d+\.\d+\.\d+\.\d+$", gw_ip):
        return ""
    out = _ps('powershell -NoProfile -Command '
              '"(Get-NetNeighbor -AddressFamily IPv4 -IPAddress \'%s\' '
              '-ErrorAction SilentlyContinue).LinkLayerAddress"' % gw_ip)
    m = re.search(r"(?:[0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}", out)
    return m.group(0).replace("-", ":").lower() if m else ""


GATEWAY_MAC = get_gw_mac()


def pick_wlan():
    for i in get_windows_if_list():
        d = i.get("description", "")
        if "WiFi" in d or "Wireless" in d:
            v4 = [x for x in i.get("ips", []) if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", d, i.get("mac", ""), v4[0]
    return None, None, None, None


npf, desc, mymac, myip = pick_wlan()
print("=" * 70)
print(f"  实时 ARP 监听  {DUR} 秒")
print(f"  本机 {myip}  {mymac}")
print("=" * 70)
print("  >>> 现在请操作手机：打开微信/浏览器/刷新页面 <<<")
print()

devices = OrderedDict()   # (ip, mac) -> count
pkts = []


def handle(pkt):
    if ARP not in pkt:
        return
    a = pkt[ARP]
    ether_src = pkt[Ether].src if Ether in pkt else "?"
    ether_dst = pkt[Ether].dst if Ether in pkt else "?"

    kind = "请求" if a.op == 1 else ("应答" if a.op == 2 else f"op{a.op}")

    # 记录发送方
    src_ip, src_mac = a.psrc, a.hwsrc
    if src_ip and src_mac and src_mac != "00:00:00:00:00:00":
        key = (src_ip, src_mac.lower())
        devices[key] = devices.get(key, 0) + 1

        # 应答包的被问方也算
        if a.op == 2 and a.pdst and a.hwdst != "00:00:00:00:00:00":
            k2 = (a.pdst, a.hwdst.lower())
            devices[k2] = devices.get(k2, 0) + 1

    # 实时打印（只打印非网关的，避免刷屏）
    if src_mac.lower() != GATEWAY_MAC and src_ip != myip:
        tag = ""
        if src_mac.lower().startswith(("2e:", "da:", "02:", "3e:", "4a:", "6a:")):
            tag = " ★手机"
        print(f"  [{time.strftime('%H:%M:%S')}] {kind}  {src_ip:<16} {src_mac}{tag}")


try:
    sniff(iface=npf, filter="arp", prn=handle, store=False, timeout=DUR)
except KeyboardInterrupt:
    pass

print()
print("=" * 70)
print(f"  共发现 {len(devices)} 个 IP-MAC 对")
print("=" * 70)
for (ip, mac), cnt in sorted(devices.items(), key=lambda x: -x[1]):
    tag = ""
    if mac == GATEWAY_MAC.lower():
        tag = "  [网关]"
    elif mac == mymac.lower():
        tag = "  [本机]"
    elif mac.startswith(("2e:", "da:", "02:", "3e:", "4a:", "6a:")):
        tag = "  <-- 手机随机 MAC"
    print(f"  {ip:<16} {mac:<20} 出现 {cnt} 次{tag}")
