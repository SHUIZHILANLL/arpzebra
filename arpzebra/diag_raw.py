#!/usr/bin/env python3
"""
纯监听诊断：不做任何欺骗，只统计网卡上能看到什么

目的: 判断「手机的帧到底在不在网卡上」
不欺骗、不拦截、不转发，只 count

用法: python diag_raw.py <秒数> <目标MAC>    例: python diag_raw.py 30 AA:BB:CC:DD:EE:FF
"""
import os
import sys
import time
import threading
from collections import Counter

from scapy.all import Ether, ARP, IP, IPv6, TCP, UDP, ICMP, sniff
from scapy.arch.windows import get_windows_if_list


def pick_wlan():
    for i in get_windows_if_list():
        d = i.get("description", "")
        if "WiFi" in d or "Wireless" in d:
            ips = i.get("ips", [])
            v4 = [x for x in ips if ":" not in x and not x.startswith("169.254")]
            if v4:
                return f"\\Device\\NPF_{i['guid']}", d, i.get("mac", ""), v4[0]
    return None, None, None, None


def main():
    dur = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    tgt_mac = sys.argv[2].lower().replace("-", ":") if len(sys.argv) > 2 else None

    iface, desc, mymac, myip = pick_wlan()
    if not iface:
        print("[X] 找不到 WLAN")
        return

    print("=" * 78)
    print("  纯监听诊断（不欺骗、不转发）")
    print("=" * 78)
    print("  网卡      %s" % desc)
    print("  本机 MAC  %s" % mymac)
    print("  本机 IP   %s" % myip)
    print("  目标 MAC  %s" % (tgt_mac or "(未指定，统计全部)"))
    print("  时长      %d 秒" % dur)
    print("=" * 78)
    print()

    src_cnt = Counter()          # 源MAC统计
    tgt_frames = []              # 目标发的帧
    type_cnt = Counter()         # 帧类型
    tgt_detail = Counter()       # 目标帧的详细分类
    all_cnt = {"n": 0}

    def handle(pkt):
        all_cnt["n"] += 1
        if Ether not in pkt:
            return
        esrc = (pkt[Ether].src or "").lower()
        edst = (pkt[Ether].dst or "").lower()
        src_cnt[esrc] += 1

        # 帧类型
        if ARP in pkt:
            type_cnt["ARP"] += 1
        elif IPv6 in pkt:
            type_cnt["IPv6"] += 1
        elif IP in pkt:
            type_cnt["IPv4"] += 1
        else:
            type_cnt["OTHER"] += 1

        if tgt_mac and esrc == tgt_mac:
            tgt_frames.append(pkt)
            if ARP in pkt:
                a = pkt[ARP]
                tgt_detail["ARP op=%d" % a.op] += 1
            elif IPv6 in pkt:
                tgt_detail["IPv6"] += 1
                if UDP in pkt and pkt[UDP].dport == 3544:
                    tgt_detail["IPv6/Teredo(UDP3544)"] += 1
            elif IP in pkt:
                kind = "IPv4"
                if TCP in pkt:
                    kind = "IPv4/TCP"
                elif UDP in pkt:
                    kind = "IPv4/UDP"
                elif ICMP in pkt:
                    kind = "IPv4/ICMP"
                tgt_detail[kind] += 1

    print("  抓包中... (%d秒，请在手机上刷视频)" % dur)
    print()
    t = threading.Thread(target=lambda: sniff(iface=iface, prn=handle,
                                              store=False, timeout=dur))
    t.start()

    t0 = time.time()
    while t.is_alive() and time.time() - t0 < dur + 3:
        time.sleep(5)
        el = int(time.time() - t0)
        print("    [%02ds] 总帧=%d 目标帧=%d" % (el, all_cnt["n"], len(tgt_frames)))

    print()
    print("=" * 78)
    print("  结果")
    print("=" * 78)
    print("  网卡上总帧数        %d" % all_cnt["n"])
    print()
    print("  帧类型分布:")
    for k, v in type_cnt.most_common():
        print("    %-10s %d" % (k, v))
    print()
    print("  源 MAC Top 8:")
    for mac, c in src_cnt.most_common(8):
        tag = ""
        if mac == (mymac or "").lower():
            tag = " [本机]"
        elif tgt_mac and mac == tgt_mac:
            tag = " [目标]"
        elif mac == "ff:ff:ff:ff:ff:ff":
            tag = " [广播]"
        elif mac.startswith("33:33"):
            tag = " [IPv6组播]"
        elif mac.startswith("01:00:5e"):
            tag = " [IPv4组播]"
        print("    %-20s %-6d%s" % (mac, c, tag))

    print()
    if tgt_mac:
        print("  目标设备（%s）的帧: %d" % (tgt_mac, len(tgt_frames)))
        if tgt_detail:
            for k, v in tgt_detail.most_common():
                print("    %-26s %d" % (k, v))
        else:
            print("    无")
        print()
        print("=" * 78)
        if len(tgt_frames) == 0:
            print("  结论: 目标的帧完全不在网卡上")
            print("        -> 不同广播域 / 完全隔离 / 或手机没在用网")
        else:
            arp_n = sum(v for k, v in tgt_detail.items() if k.startswith("ARP"))
            data_n = len(tgt_frames) - arp_n
            if data_n == 0:
                print("  结论: 只能看到目标的 ARP，看不到数据帧")
                print("        -> AP 允许广播、拦截单播（部分隔离）")
            else:
                print("  结论: 能看到目标的数据帧（%d 个）" % data_n)
                print("        -> 单播可达，欺骗失败另有原因")
        print("=" * 78)


if __name__ == "__main__":
    main()
