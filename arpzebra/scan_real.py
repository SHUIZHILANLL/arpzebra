#!/usr/bin/env python3
"""
扫描并过滤网关代答，只显示真实设备
用法: python scan_real.py <网段> [更多网段]    例: python scan_real.py 192.168.1.0/24
"""
import re
import subprocess
import sys
import time

from scapy.all import ARP, Ether, srp
from scapy.arch.windows import get_windows_if_list

# 网关 MAC 集合，运行时从系统读取后填充（不硬编码）
GATEWAYS = set()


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
    """从系统读网关 MAC"""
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


def pick_wlan():
    for i in get_windows_if_list():
        d = i.get("description", "")
        if "WiFi" in d or "Wireless" in d:
            v4 = [x for x in i.get("ips", []) if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", d, i.get("mac", ""), v4[0]
    return None, None, None, None


def main():
    segs = sys.argv[1:] or ["192.168.1.0/24"]
    npf, desc, mymac, myip = pick_wlan()
    print(f"网卡: {desc}  ({myip})")
    print(f"本机 MAC: {mymac}")

    gw_mac = get_gw_mac()
    if gw_mac:
        GATEWAYS.add(gw_mac)
        print(f"网关 MAC: {gw_mac}（来自系统，将被过滤）")
    else:
        print("网关 MAC: 未解析（无法过滤网关代答）")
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
