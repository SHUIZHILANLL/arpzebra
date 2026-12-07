# -*- coding: utf-8 -*-
"""平台层回归。

  解析器：喂固定的命令输出 / /proc 文件样例，Windows 和 Linux 上都能跑
  系统读取：对着一台真实的机器查，只看形状和自洽性；会改动系统的东西（提权、内核转发开关）不碰
"""
import ast
import inspect
import io
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import http.server

import harness
from harness import check, finish, free_port
import plat
import plat_linux
import plat_win

WIN = plat.NAME == "win"
STUBS = []           # 换掉的函数，进真实系统那一节之前全部换回来


def stub(mod, name, fn):
    if not any(m is mod and n == name for m, n, _orig in STUBS):
        STUBS.append((mod, name, getattr(mod, name)))
    setattr(mod, name, fn)


def unstub():
    while STUBS:
        mod, name, orig = STUBS.pop()
        setattr(mod, name, orig)


# ======================= Linux：解析器 =======================
print("\n== 1. /proc/net/route ==")
ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "\teth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "\teth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
    "\twg0\t00000000\t00000000\t0003\t0\t0\t32767\t00000000\t0\t0\t0\n"
    "\ttun0\t00000000\t0A0A0A0A\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
)
rows = plat_linux.parse_route(ROUTE)
check("4 条路由，十六进制小端 → 点分十进制", len(rows) == 4 and rows[1][1:4] == ("192.0.2.0", "0.0.0.0", "255.255.255.0"), rows)
check("默认路由按 metric 排序，跳过没有网关的（wg0）",
      plat_linux.parse_default_routes(ROUTE) == [("tun0", "10.10.10.10"), ("eth0", "192.0.2.1")],
      plat_linux.parse_default_routes(ROUTE))
check("空表 / 坏行不崩", plat_linux.parse_default_routes("") == [] and
      plat_linux.parse_default_routes("Iface\tDestination\nx\n1.2.3.4\tzz\tqw\t1\t0\t0\t5\tzz") == [])

print("\n== 2. /proc/net/arp ==")
ARP = (
    "IP address       HW type     Flags       HW address            Mask     Iface\n"
    "198.18.0.1       0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n"
    "198.18.0.9       0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    "198.18.0.5       0x1         0x2         AA:BB:CC:DD:EE:05     *        eth1\n"
    "198.18.0.7       0x1         0x6         *                     *        eth0\n"
)
check("未解析的条目标出来", plat_linux.parse_arp(ARP)[1][2] is False and plat_linux.parse_arp(ARP)[0][2] is True)
stub(plat_linux, "_read", lambda p: ARP if p.endswith("/net/arp") else "")
check("neighbors4：只要已解析出 MAC 的", plat_linux.neighbors4() == [("198.18.0.1", "aa:bb:cc:dd:ee:01"), ("198.18.0.5", "aa:bb:cc:dd:ee:05")], plat_linux.neighbors4())
check("neighbors4(eth0)：只看这张网卡", plat_linux.neighbors4("eth0") == [("198.18.0.1", "aa:bb:cc:dd:ee:01")])
check("neighbor_mac4：按 IP 取，MAC 统一成小写冒号写法", plat_linux.neighbor_mac4("198.18.0.5", "eth1") == "aa:bb:cc:dd:ee:05")
check("neighbor_mac4：查不到 / 未解析 → None",
      plat_linux.neighbor_mac4("198.18.0.9") is None and plat_linux.neighbor_mac4("10.9.9.9") is None)

print("\n== 3. ip -6 neigh ==")
NEIGH6 = (
    "fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:01 ref 1 used 0/0/0 probes 4 REACHABLE\n"
    "fe80::2 dev eth0  FAILED\n"
    "2001:db8::5 dev eth0 lladdr bb:bb:bb:bb:bb:05 router ref 1 used 0/0/0 probes 1 STALE\n"
    "fe80::9 dev eth1 lladdr aa:bb:cc:dd:ee:09 ref 1 used 0/0/0 probes 4 REACHABLE\n"
    "fe80::bad dev eth0 lladdr 00:00:00:00:00:00 ref 1 used 0/0/0 probes 4 FAILED\n"
    "\n"
)
check("没有 lladdr 的条目（FAILED）不出现", len(plat_linux.parse_neigh6(NEIGH6)) == 4, plat_linux.parse_neigh6(NEIGH6))
stub(plat_linux, "_run", lambda cmd, timeout=6: NEIGH6)
check("neighbors6(eth0)：已解析的邻居，全零 MAC 除外",
      plat_linux.neighbors6("eth0") == [("fe80::1", "aa:bb:cc:dd:ee:01"), ("2001:db8::5", "bb:bb:bb:bb:bb:05")],
      plat_linux.neighbors6("eth0"))
check("neighbors6()：不限网卡", len(plat_linux.neighbors6()) == 3)
check("ip 命令不存在 → 空表", (stub(plat_linux, "_run", lambda cmd, timeout=6: ""), plat_linux.neighbors6() == [])[1])

print("\n== 4. ip -6 route show default ==")
ROUTE6 = (
    "default via fe80::1 dev eth0 proto ra metric 1024 expires 1799sec pref medium\n"
    "default via FE80::9 dev eth1 proto ra metric 512 mtu 1500 pref high\n"
    "::1 dev lo proto kernel metric 256 pref medium\n"
)
check("只看 default，按 metric 排序，地址转小写",
      plat_linux.parse_route6_default(ROUTE6) == [("fe80::9", "eth1", 512), ("fe80::1", "eth0", 1024)],
      plat_linux.parse_route6_default(ROUTE6))
check("旧版 iproute2 的输出（没有 pref、metric 后多一个空格）也认",
      plat_linux.parse_route6_default("default via fe80::1 dev eth0 proto ra metric 1024  expires 1795sec") == [("fe80::1", "eth0", 1024)])
stub(plat_linux, "_run", lambda cmd, timeout=6: ROUTE6)
stub(plat_linux, "_route6_from_scapy", lambda: [])
check("default_gateway6(eth0)：取这张网卡的下一跳", plat_linux.default_gateway6("eth0") == "fe80::1")
check("default_gateway6()：metric 最低的那条", plat_linux.default_gateway6() == "fe80::9")
check("default_gateway6(wlan0)：这张网卡没有 → None", plat_linux.default_gateway6("wlan0") is None)
stub(plat_linux, "_run", lambda cmd, timeout=6: "")
stub(plat_linux, "_route6_from_scapy", lambda: [("fe80::7", "eth0", 1024)])
check("没有 iproute2 → 退回 scapy 的路由表", plat_linux.default_gateway6("eth0") == "fe80::7")

print("\n== 5. ip -o -6 addr show dev ==")
ADDR6 = (
    "2: eth0    inet6 fe80::1234:5678:9abc:def0/64 scope link \\       valid_lft forever preferred_lft forever\n"
    "2: eth0    inet6 2001:db8:1::5/64 scope global temporary dynamic mngtmpaddr \\       valid_lft 86400sec preferred_lft 14400sec\n"
    "2: eth0    inet6 2001:db8:1::a4/64 scope global dynamic mngtmpaddr \\       valid_lft 86400sec preferred_lft 86400sec\n"
    "2: eth0    inet6 fd00::1/64 scope global \\       valid_lft forever preferred_lft forever\n"
    "2: eth0    inet6 2001:db8:1::6/64 scope global tentative dynamic \\       valid_lft 86400sec preferred_lft 86400sec\n"
    "2: eth0    inet 198.18.0.3/24 brd 198.18.0.255 scope global eth0\n"
)
check("5 条 inet6，标志切到反斜杠前；inet 的不进", len(plat_linux.parse_ip6_addr(ADDR6)) == 5, plat_linux.parse_ip6_addr(ADDR6))
stub(plat_linux, "_run", lambda cmd, timeout=6: ADDR6)
check("链路本地 1 个；全局地址里稳定的在前、临时的在后；ULA 和 tentative 的不要",
      plat_linux.my_ipv6("eth0") == ("fe80::1234:5678:9abc:def0", ["2001:db8:1::a4", "2001:db8:1::5"]),
      plat_linux.my_ipv6("eth0"))
stub(plat_linux, "_run", lambda cmd, timeout=6: "")


class FakeIface:
    ips = {4: ["198.18.0.3"], 6: ["fe80::abcd", "2001:db8::3", "fd00::3"]}


stub(plat_linux, "_scapy_ifaces", lambda: {"eth0": FakeIface()})
check("没有 iproute2 → 退回 scapy 的网卡表", plat_linux.my_ipv6("eth0") == ("fe80::abcd", ["2001:db8::3"]), plat_linux.my_ipv6("eth0"))
check("网卡不存在 → 空", plat_linux.my_ipv6("eth9") == (None, []))

print("\n== 6. /proc/net/tcp{,6} 与 inode → pid ==")
TCP = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:1395 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0 0 100 0 0 10 0\n"
    "   1: 0100007F:14D3 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 234567 1 0 0 100 0 0 10 0\n"
    "   2: 0100007F:14D4 0100007F:CB30 01 00000000:00000000 00:00000000 00000000     0        0 345678 1 0 0 20 4 30 10 -1\n"
)
TCP6 = (
    "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 00000000000000000000000000000000:138D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 456789 1 0 0 100 0 0 10 0\n"
    "   1: 0000000000000000FFFF00000100007F:138D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 456790 1 0 0 100 0 0 10 0\n"
)
check("IPv4：小端十六进制 → 地址，只留 LISTEN", plat_linux.parse_tcp_listen(TCP, 5013) == [("127.0.0.1:5013", "123456")], plat_linux.parse_tcp_listen(TCP, 5013))
check("IPv6：每 32 位一个字、字内小端（127.0.0.1 的映射地址在内核里印成 …0100007F）",
      plat_linux.parse_tcp_listen(TCP6, 5005) == [("[::]:5005", "456789"), ("[::ffff:127.0.0.1]:5005", "456790")],
      plat_linux.parse_tcp_listen(TCP6, 5005))
proc = {"/proc/net/tcp": TCP, "/proc/net/tcp6": TCP6}
stub(plat_linux, "_read", lambda p: proc.get(p, ""))
stub(plat_linux, "_inode_pids", lambda inodes: {i: {"123456": 111, "234567": 222, "456789": 333}.get(i) for i in inodes})
check("port_owner：IPv4 + IPv6，查不到 pid 的不列",
      plat_linux.port_owner(5013) == [("127.0.0.1:5013", "111")] and
      plat_linux.port_owner(5005) == [("[::]:5005", "333")] and plat_linux.port_owner(5332) == [],
      (plat_linux.port_owner(5013), plat_linux.port_owner(5005), plat_linux.port_owner(5332)))

print("\n== 7. 内核转发开关 ==")
P4, P6 = "/proc/sys/net/ipv4/conf/%s/forwarding", "/proc/sys/net/ipv6/conf/%s/forwarding"
vals = {P4 % "all": "1", P4 % "eth0": "1", P6 % "eth0": "0"}
writes = []
stub(plat_linux, "_read", lambda p: vals.get(p, ""))
stub(plat_linux, "_write", lambda p, v: (writes.append((p, v)), True)[1])
saved = plat_linux.forwarding_off("eth0")
check("v4 的 all 和本网卡是开的 → 都关掉；v6 本来关着不动",
      writes == [(P4 % "all", "0"), (P4 % "eth0", "0")] and saved == {"iface": "eth0", "v4_all": "1", "v4_if": "1"}, (writes, saved))
plat_linux.forwarding_restore(saved)
check("还原到原值", writes[2:] == [(P4 % "all", "1"), (P4 % "eth0", "1")], writes)
writes.clear()
stub(plat_linux, "_write", lambda p, v: (p != P4 % "all" and writes.append((p, v)), p != P4 % "all")[1])
saved = plat_linux.forwarding_off("eth0")
check("有开关关不掉（只读的 /proc）：只记关掉了的", saved == {"iface": "eth0", "v4_if": "1"} and writes == [(P4 % "eth0", "0")], (saved, writes))
writes.clear()
vals.clear()
stub(plat_linux, "_write", lambda p, v: (writes.append((p, v)), True)[1])
check("本来就关着 → None", plat_linux.forwarding_off("wlan0") is None)
check("没给网卡 → None", plat_linux.forwarding_off("") is None and plat_linux.forwarding_off(None) is None)
check("forwarding_restore(None) 不报错", plat_linux.forwarding_restore(None) is None)

print("\n== 8. list_stale：哪些 python 进程算本工具的实例 ==")
fake = tempfile.mkdtemp(prefix="arpz_proc_")
cmdlines = {
    "10": b"/usr/bin/python3\0/home/u/arpzebra/tests/test_plat.py\0",        # 自己：不算
    "11": b"/usr/bin/python3\0/home/u/arpzebra/tests/run_all.py\0",         # 父进程：不算
    "12": b"/home/u/arpzebra/.venv/bin/python\0/home/u/arpzebra/arpzebra/launch.py\0--no-browser\0",
    "13": b"sudo\0/home/u/arpzebra/.venv/bin/python\0/home/u/arpzebra/arpzebra/launch.py\0",   # sudo 父进程
    "14": b"/usr/bin/python3\0-c\0import time; time.sleep(60)\0",            # 无关 python
    "15": b"/usr/bin/python3\0/home/u/arpzebra/arpzebra/arzebra_v3.py\0",    # 在别的网络命名空间里
    "16": b"/usr/bin/python3.12\0/opt/arpzebra/arpzebra/arzebra_v2.py\0",    # 装到系统里的实例
    "17": b"",                                                              # 刚退出的进程
    "18": b"vim\0/home/u/arpzebra/arpzebra/launch.py\0",                     # 编辑器，不是 python
    # 虚拟环境建在仓库里：解释器自己的路径带本工具的名字，但参数里没有 → 不是本工具的实例
    "19": b"/home/u/arpzebra/.venv/bin/python\0-c\0import time; time.sleep(60)\0",
    "20": b"/home/u/arpzebra/.venv/bin/python\0tests/run_all.py\0",
    "21": b"/home/u/arpzebra/.venv/bin/python\0-m\0arzebra_v3\0",             # 按模块名启动的实例
}
for pid, data in cmdlines.items():
    os.mkdir(os.path.join(fake, pid))
    with open(os.path.join(fake, pid, "cmdline"), "wb") as f:
        f.write(data)
open(os.path.join(fake, "cpuinfo"), "w").close()          # 非数字条目
ns = {15: "net:[4026532222]"}                             # 15 号在别的命名空间，其余都在本命名空间
stub(plat_linux, "_netns", lambda pid, proc="/proc": ns.get(pid, "net:[4026531956]"))
stale = plat_linux.list_stale(fake, self_pid=10, parent_pid=11)
check("只认「argv[0] 是 python、参数里含本工具、同命名空间」的进程（虚拟环境的解释器路径不算）",
      sorted(p for p, _c in stale) == [12, 16, 21], stale)
cmd12 = [c for p, c in stale if p == 12]
check("命令行是拼好的一行", cmd12 and cmd12[0].endswith("launch.py --no-browser"), cmd12)

print("\n== 9. 杂项 ==")
check("_valid_mac：格式 + 全零 / 全 FF", plat_linux._valid_mac("aa:bb:cc:dd:ee:ff") and not plat_linux._valid_mac("aa-bb-cc-dd-ee") and
      not plat_linux._valid_mac("ff:ff:ff:ff:ff:ff") and not plat_linux._valid_mac("") and not plat_linux._valid_mac(None))
check("_is_gua：2000::/3", plat_linux._is_gua("2001:db8::1") and plat_linux._is_gua("3fff::1") and
      not plat_linux._is_gua("fd00::1") and not plat_linux._is_gua("fe80::1"))
check("提示语非空", all(x for x in (plat_linux.admin_hint(), plat_linux.port_hint(5005), plat_linux.start_cmd())))

# ======================= Windows：解析器与网卡表 =======================
if WIN:
    print("\n== 10. PowerShell 网卡表 ==")
    TABLE = (
        "A|21|{11111111-2222-3333-4444-555555555555}|WLAN|192.0.2.1|fe80::1%21|30\n"
        "A|4|{aaaaaaaa-0000-0000-0000-000000000004}|Radmin VPN|26.0.0.1||9257\n"
        "A|9|{bbbbbbbb-0000-0000-0000-000000000009}|以太网|||\n"
        "A|x|bad\n"
        "6|21|fe80::1234%21\n"
        "6|21|2001:db8:1::5%21\n"
        "6|4|fe80::9%4\n"
        "6|y|bad\n"
    )
    adapters, addrs = plat_win.parse_table(TABLE)
    check("GUID 去掉花括号统一小写，作键", set(adapters) == {"11111111-2222-3333-4444-555555555555", "aaaaaaaa-0000-0000-0000-000000000004", "bbbbbbbb-0000-0000-0000-000000000009"}, list(adapters))
    a = adapters["11111111-2222-3333-4444-555555555555"]
    check("网关 / IPv6 下一跳（去 %zone）/ metric", (a["idx"], a["gw4"], a["gw6"], a["m4"]) == (21, "192.0.2.1", "fe80::1", 30), a)
    a = adapters["bbbbbbbb-0000-0000-0000-000000000009"]
    check("没有默认路由的网卡：gw4 / gw6 为 None，metric 兜底", (a["gw4"], a["gw6"], a["m4"]) == (None, None, 10 ** 9), a)
    check("IPv6 地址按接口索引归类，去掉 %zone，坏行丢弃", addrs == [(21, "fe80::1234"), (21, "2001:db8:1::5"), (4, "fe80::9")], addrs)
    check("空输出 → 空表", plat_win.parse_table("") == ({}, []))

    tb = {"t": 0, "ok": True, "by_guid": adapters, "v6": {}}
    for idx, addr in addrs:
        tb["v6"].setdefault(idx, []).append(addr)
    tb["by_idx"] = {a["idx"]: a for a in adapters.values()}
    stub(plat_win, "_table", lambda: tb)
    NPF_W = "\\Device\\NPF_{11111111-2222-3333-4444-555555555555}"
    NPF_E = "\\Device\\NPF_{bbbbbbbb-0000-0000-0000-000000000009}"
    check("default_gateway：按所选网卡；没有默认路由 → None；不指定 → metric 最低的",
          plat_win.default_gateway(NPF_W) == "192.0.2.1" and plat_win.default_gateway(NPF_E) is None
          and plat_win.default_gateway() == "192.0.2.1")
    stub(plat_win, "_gw_by_alias", lambda alias: "10.9.9.1")
    check("网卡不在表里 → 退回按别名查", plat_win.default_gateway("\\Device\\NPF_{DEADBEEF-0000-0000-0000-000000000001}") == "10.9.9.1")
    check("my_ipv6：链路本地 + 2000::/3 的全局地址；别的网卡没有 → 空",
          plat_win.my_ipv6(NPF_W) == ("fe80::1234", ["2001:db8:1::5"]) and plat_win.my_ipv6(NPF_E) == (None, []), plat_win.my_ipv6(NPF_W))
    check("default_gateway6", plat_win.default_gateway6(NPF_W) == "fe80::1" and plat_win.default_gateway6(NPF_E) is None)

    import scapy.arch.windows as sw
    real_iflist = sw.get_windows_if_list
    sw.get_windows_if_list = lambda: [
        {"guid": "{11111111-2222-3333-4444-555555555555}", "description": "Realtek WiFi", "mac": "AABBCCDDEEFF", "ips": ["192.0.2.9", "fe80::1"]},
        {"guid": "{11111111-0000-0000-0000-000000000001}", "description": "WAN Miniport (IP) LightWeight Filter", "mac": "001122334455", "ips": ["10.0.0.1"]},
        {"guid": "{22222222-0000-0000-0000-000000000002}", "description": "No IPv4 here", "mac": "001122334466", "ips": ["fe80::2"]},
        {"guid": "{33333333-0000-0000-0000-000000000003}", "description": "Link-local only", "mac": "001122334477", "ips": ["169.254.1.1"]},
        {"guid": "{bbbbbbbb-0000-0000-0000-000000000009}", "description": "VMware VMnet1", "mac": "001122334488", "ips": ["192.168.137.1", "fe80::3"]},
        {"guid": "", "description": "No guid", "mac": "001122334499", "ips": ["10.1.1.1"]},
    ]
    try:
        ifs = plat_win.list_ifaces()
    finally:
        sw.get_windows_if_list = real_iflist
    check("过滤掉过滤器驱动、没有 IPv4、没有 GUID 的；字段与旧版一致",
          [(x["desc"], x["ip"]) for x in ifs] == [("Realtek WiFi", "192.0.2.9"), ("VMware VMnet1", "192.168.137.1")]
          and ifs[0]["npf"] == NPF_W and ifs[0]["mac"] == "AABBCCDDEEFF" and set(ifs[0]) == {"npf", "desc", "mac", "ip", "default"}, ifs)
    check("default 只标在默认路由最优的那张上", ifs[0]["default"] is True and ifs[1]["default"] is False, ifs)

    print("\n== 11. PowerShell 邻居表 / netstat / 进程列表 ==")
    NB4 = ("192.0.2.5|AA-BB-CC-DD-EE-05|21\n192.0.2.1|00-00-00-00-00-00|21\n192.0.2.99|AA-BB-CC-DD-EE-99|9\n")
    NB6 = "fe80::1|AA-BB-CC-DD-EE-01|21\nfe80::2|AA-BB-CC-DD-EE-02|9\n"
    check("parse_neigh：没有 MAC 的行、全零 MAC 的行都不出现；地址 / MAC 转小写",
          plat_win.parse_neigh(NB4 + "fe80::1|AA-BB-CC-DD-EE-01|21\nx|AA-BB-CC-DD-EE-77\n") ==
          [("192.0.2.5", "aa:bb:cc:dd:ee:05", 21), ("192.0.2.99", "aa:bb:cc:dd:ee:99", 9),
           ("fe80::1", "aa:bb:cc:dd:ee:01", 21), ("x", "aa:bb:cc:dd:ee:77", None)],
          plat_win.parse_neigh(NB4 + "fe80::1|AA-BB-CC-DD-EE-01|21\nx|AA-BB-CC-DD-EE-77\n"))
    check("WMI 查询脚本：'python%.exe' 里的 % 不被格式化吃掉",
          "%d" in plat_win._PS_STALE and "python%.exe" in (plat_win._PS_STALE % 4242) and "ProcessId -ne 4242" in (plat_win._PS_STALE % 4242))
    stub(plat_win, "_ps", lambda cmd, timeout=15: NB4 if "-AddressFamily IPv4" in cmd else NB6)
    check("neighbors4 / neighbors6：只留本网卡的（别的网卡和没有索引的都不要）",
          plat_win.neighbors4(NPF_W) == [("192.0.2.5", "aa:bb:cc:dd:ee:05")]
          and plat_win.neighbors6(NPF_W) == [("fe80::1", "aa:bb:cc:dd:ee:01")],
          (plat_win.neighbors4(NPF_W), plat_win.neighbors6(NPF_W)))
    check("neighbor_mac4：连字符写法 → 冒号小写", plat_win.neighbor_mac4("192.0.2.5", NPF_W) == "aa:bb:cc:dd:ee:05")
    stub(plat_win, "_ps", lambda cmd, timeout=15: "00-00-00-00-00-00")
    check("neighbor_mac4：全零 → None", plat_win.neighbor_mac4("192.0.2.1") is None)
    stub(plat_win, "_ps", lambda cmd, timeout=15: "")
    check("neighbor_mac4：查不到 / IP 格式不对 → None（不发起查询）", plat_win.neighbor_mac4("1.2.3.4") is None and plat_win.neighbor_mac4("'; rm -rf /") is None)
    check("parse_netstat：只要 LISTENING 且端口匹配的",
          plat_win.parse_netstat("  TCP    127.0.0.1:5005    0.0.0.0:0    LISTENING    4242\n  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1\n  TCP    [::]:5005    [::]:0    LISTENING    4242\n  UDP    0.0.0.0:5005    *:*    4242\n", 5005)
          == [("127.0.0.1:5005", "4242"), ("[::]:5005", "4242")])
    ROWS = (
        "100|C:\\Python312\\python.exe \"C:\\Tools\\arpzebra\\arpzebra\\launch.py\" --no-browser\n"   # 自己
        "101|\"C:\\Tools\\arpzebra\\.venv\\Scripts\\python.exe\" -X utf8 tests\\run_all.py\n"       # 参数里没有本工具
        "102|\"C:\\Tools\\arpzebra\\.venv\\Scripts\\python.exe\" \"C:\\Tools\\arpzebra\\arpzebra\\launch.py\"\n"
        "103|python.exe old\\run5003.py\n"                                                       # 旧版界面
        "104|C:\\Python312\\pythonw.exe C:\\x\\other.py\n"                                       # 无关 python
        "105|C:\\Python312\\python3.12.exe -c \"import time\"\n"
        "106|\n"                                                                                # 读不到命令行
    )
    check("parse_stale：去掉自己和解释器路径，只在参数里认本工具（虚拟环境的解释器路径不算）",
          plat_win.parse_stale(ROWS, 100) == [(102, '"C:\\Tools\\arpzebra\\arpzebra\\launch.py"'), (103, "old\\run5003.py")],
          plat_win.parse_stale(ROWS, 100))
    check("parse_stale：空输出", plat_win.parse_stale("", 100) == [])

# ======================= 对着真实系统查 =======================
unstub()
print("\n== 12. 真实系统（只读） ==")
check("is_admin 返回布尔值", isinstance(plat.is_admin(), bool))
ifs = plat.list_ifaces()
check("网卡列表的形状", isinstance(ifs, list) and all(set(x) >= {"npf", "desc", "mac", "ip", "default"} for x in ifs), ifs and ifs[:1])
defaults = [x for x in ifs if x["default"]]
check("default 最多只标一张", len(defaults) <= 1, [x["desc"] for x in defaults])
import re
if defaults:
    gw = plat.default_gateway(defaults[0]["npf"])
    check("默认路由网卡的网关是点分十进制", bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gw or "")), gw)
    check("网关不是本机自己的 IP", bool(gw) and gw != defaults[0]["ip"], (gw, defaults[0]["ip"]))
    ll, guas = plat.my_ipv6(defaults[0]["npf"])
    check("本机 IPv6：链路本地以 fe80 开头或为空，全局地址都是 2000::/3",
          (ll is None or ll.startswith("fe80")) and all(g[:1] in "23" for g in guas), (ll, guas))
    check("邻居表读得出来（没有就是空表）", isinstance(plat.neighbors4(defaults[0]["npf"]), list) and isinstance(plat.neighbors6(defaults[0]["npf"]), list))
    check("查一个没人用的 IP 的 MAC → None", plat.neighbor_mac4("240.0.0.1", defaults[0]["npf"]) is None)

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


p = free_port()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", p), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    owner = plat.port_owner(p)
    check("port_owner 找到监听进程（就是本测试进程）", any(pid == str(os.getpid()) for _a, pid in owner), owner)
    check("proc_cmdline 取到本进程的命令行", "python" in plat.proc_cmdline(os.getpid()).lower(), plat.proc_cmdline(os.getpid())[:60])
finally:
    srv.shutdown(); srv.server_close()

sleeper = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(120)"])
try:
    plat.terminate(sleeper.pid)
    check("terminate 能结束一个普通进程", sleeper.wait(10) is not None)
finally:
    if sleeper.poll() is None:
        sleeper.kill()

if not WIN:
    me_tag = os.path.join(harness.HERE, "..", "arpzebra", "launch.py")      # 命令行里带本工具路径
    ours = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(120)", me_tag])
    try:
        time.sleep(0.3)
        pids = [pid for pid, _c in plat.list_stale()]
        check("list_stale：命令行含本工具路径的 python 被认出来，无关的不算",
              ours.pid in pids and sleeper.pid not in pids, (ours.pid, pids[-5:]))
    finally:
        ours.kill(); ours.wait(10)

real_stdin, real_stdout = sys.stdin, sys.stdout
sys.stdin = io.StringIO("")
sys.stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)
try:
    check("ask_restart：非控制台 → False", plat.ask_restart(0.2) is False)
    check("set_title：非终端不报错", plat.set_title("arpZebra test") is None)
    if not WIN:
        check("elevate：非 root 且没有终端 → 只提示，不执行 sudo", plat.elevate(["/x/launch.py"]) is False)
finally:
    sys.stdin, sys.stdout = real_stdin, real_stdout

opened = []
import webbrowser
real_open = webbrowser.open
webbrowser.open = lambda url, *a, **k: (opened.append(url), True)[1]
# 「非 sudo 场景」：sudo -E 以 root 跑测试时（CI 的 e2e job）SUDO_USER 在环境里，
# plat_linux.open_browser 会正确地走「以原用户身份 xdg-open」分支——这里剥掉它，测默认分支
_su = os.environ.pop("SUDO_USER", None)
try:
    check("open_browser（非 sudo 场景）走 webbrowser.open", plat.open_browser("http://127.0.0.1:1/v3") is True and opened == ["http://127.0.0.1:1/v3"], opened)
finally:
    webbrowser.open = real_open
    if _su is not None:
        os.environ["SUDO_USER"] = _su
check("can_pip_install 返回布尔值；提示语非空",
      isinstance(plat.can_pip_install(), bool) and all(x for x in (plat.admin_hint(), plat.port_hint(5005), plat.start_cmd())))
check("平台层接口齐全", all(callable(getattr(plat, n)) for n in (
    "is_admin", "list_ifaces", "default_gateway", "default_gateway6", "my_ipv6", "neighbor_mac4", "neighbors4",
    "neighbors6", "port_owner", "proc_cmdline", "list_stale", "terminate", "elevate", "ask_restart", "set_title",
    "can_pip_install", "admin_hint", "port_hint", "start_cmd", "open_browser", "forwarding_off", "forwarding_restore")))


def _public(mod):
    return {n for n in dir(mod) if not n.startswith("_") and callable(getattr(mod, n))}


common = _public(plat_linux) & _public(plat_win)
exported = {n for n in _public(plat) if getattr(plat, n).__module__ in ("plat_linux", "plat_win")}
check("两个实现共有的函数全部被 plat 导出（没有漏掉的接口）", common == exported,
      (sorted(common - exported), sorted(exported - common)))

# 调用点 ↔ 签名：业务代码里每一处 plat.xxx(...) 的实参，都要能绑到两个平台的实现上。
# 两个实现是分开写的，一端多个参数另一端就崩（Linux 上第一次跑 ./start.sh 就栽在 elevate 上）
shapes, unknown = {}, []
for fn in sorted(os.listdir(os.path.join(harness.HERE, "..", "arpzebra"))):
    if not fn.endswith(".py") or fn.startswith("plat"):
        continue
    with open(os.path.join(harness.HERE, "..", "arpzebra", fn), "rb") as f:
        src = f.read()
    try:
        tree = ast.parse(src, fn)        # 按字节读：和 import 一样认编码声明和 BOM
    except SyntaxError as e:
        unknown.append("%s 语法错误：%s" % (fn, e.msg))
        continue
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "plat"):
            continue
        name = node.func.attr
        if name not in exported:
            unknown.append("%s:%d plat.%s" % (fn, node.lineno, name))
        # 带 *args / **kw 的调用点看不出实际实参，跳过
        if any(isinstance(a, ast.Starred) for a in node.args):
            continue
        shapes.setdefault(name, []).append(
            (fn, node.lineno, [None] * len(node.args), {k.arg: None for k in node.keywords if k.arg}))
bad = []
for name, uses in sorted(shapes.items()):
    for impl, tag in ((plat_linux, "Linux"), (plat_win, "Windows")):
        sig = inspect.signature(getattr(impl, name))
        for fn, line, args, kw in uses:
            try:
                sig.bind(*args, **kw)
            except TypeError as e:
                bad.append("%s:%d plat.%s（%s）：%s" % (fn, line, name, tag, e))
check("业务代码只调用平台层导出的函数", not unknown, unknown)
check("每一处 plat.xxx(...) 的实参都能绑到 Linux 和 Windows 两个实现上（%d 处调用，%d 个函数）"
      % (sum(len(u) for u in shapes.values()), len(shapes)), not bad, bad)

finish("平台层")
