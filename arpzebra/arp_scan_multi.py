#!/usr/bin/env python3
"""
扫描（multi=True 收集所有 ARP 响应，过滤网关代答）
用法（管理员）: python arp_scan_multi.py [网段...]
"""
import sys
from scapy.all import ARP, Ether, srp
from scapy.arch.windows import get_windows_if_list


def pick_wlan():
    for i in get_windows_if_list():
        d = i.get("description", "")
        if "WiFi" in d or "Wireless" in d:
            v4 = [x for x in i.get("ips", []) if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", d, i.get("mac", ""), v4[0]
    return None, None, None, None


def gateway():
    import re
    import subprocess
    try:
        cmd = ('powershell -NoProfile -Command '
               '"(Get-NetIPConfiguration -InterfaceAlias \'WLAN\').IPv4DefaultGateway.NextHop"')
        o = subprocess.check_output(cmd, shell=True, timeout=15)
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                t = o.decode(enc)
                break
            except Exception:
                continue
        else:
            t = ""
        for ln in t.splitlines():
            ln = ln.strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ln):
                return ln
    except Exception:
        pass
    return None


def resolve_gw_mac(npf, gw):
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=gw),
                 iface=npf, timeout=2, verbose=0)
    for _s, r in ans:
        return r.hwsrc
    return None


def main():
    segs = sys.argv[1:] or ["172.20.149.0/24"]
    npf, desc, mymac, myip = pick_wlan()
    gw = gateway()
    gwmac = resolve_gw_mac(npf, gw) if gw else None

    print("=" * 66)
    print(f"  网卡     {desc}  ({myip})")
    print(f"  本机MAC  {mymac}")
    print(f"  网关     {gw}")
    print(f"  网关MAC  {gwmac}")
    print("=" * 66)

    total_real = 0
    for seg in segs:
        print(f"\n--- 扫描 {seg}（multi=True + 包间隔 25ms）---")
        try:
            ans, _u = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=seg),
                          iface=npf, timeout=3, verbose=0, multi=True, inter=0.025)
        except Exception as e:
            print(f"  失败: {e}")
            continue

        # multi=True 时 ans 是 SndRcvList，同一请求可能有多条响应
        found = {}      # ip -> set(mac)
        for _s, r in ans:
            if r.psrc not in found:
                found[r.psrc] = set()
            found[r.psrc].add(r.hwsrc.lower())

        real, spoofed, multi_hit = [], 0, 0
        for ip, macs in found.items():
            if len(macs) > 1:
                multi_hit += 1
                print(f"  [多响应] {ip}: {', '.join(sorted(macs))}")
            real_macs = [m for m in macs if not (gwmac and m == gwmac.lower())]
            if not real_macs:
                spoofed += 1
                continue
            for m in real_macs:
                if m == (mymac or "").lower():
                    continue
                real.append((ip, m))

        print(f"  响应 {len(ans)} 条 / 唯一IP {len(found)} 个 / "
              f"网关代答 {spoofed} / 多响应 {multi_hit} / 真实设备 {len(real)}")
        for ip, m in sorted(real, key=lambda x: tuple(int(p) for p in x[0].split("."))):
            tag = "  <-- 手机" if m.startswith(("2e:", "da:", "02:", "3e:", "4a:", "6a:")) else ""
            print(f"    {ip:<16} {m}{tag}")
        total_real += len(real)

    print(f"\n{'='*66}")
    print(f"  合计真实设备 {total_real} 台")


if __name__ == "__main__":
    main()
