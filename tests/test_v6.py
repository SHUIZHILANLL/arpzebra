# -*- coding: utf-8 -*-
"""IPv6 模块回归：目标 MAC 解析 / 网关查找 / 下行转发范围 / NS 抢答（不发包、不提权）
系统查询（plat 模块）全部换成桩"""
import socket
import subprocess
import sys
import time
import urllib.request

import harness
from harness import check, finish
import scapy.all as sa
from scapy.all import (ARP, Ether, IPv6, UDP, ICMPv6ND_NS, ICMPv6ND_NA,
                       ICMPv6NDOptDstLLAddr)
import arzebra_v2 as core

MY, GW, PHONE = "cc:cc:cc:cc:cc:0c", "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02"
MY_LL, GW_LL, PHONE_LL = "fe80::c", "fe80::a", "fe80::4e5f:6cff:fe12:3456"
MY_GUA = "2001:db8:aaaa::c"
PHONE_GUA = "2001:db8:bbbb:1111:2222:3333:4444:5555"
NET = "2001:4860:4860::8888"

sent = []
P = core.plat


def rec(packets, iface=None, verbose=0, **kw):
    for p in (packets if isinstance(packets, list) else [packets]):
        sent.append(p)


def stub(name, fn):
    setattr(P, name, fn)


core.sendp = rec
sa.sendp = rec


def reset():
    core._V6.update({"running": True, "stop": False, "my_ll": MY_LL, "gw_ll": GW_LL,
                     "gw_mac": GW, "target_mac": PHONE, "target_ll": PHONE_LL,
                     "learned": set(), "up": 0, "down": 0, "fwd_up": 0, "fwd_down": 0})
    core.S.update({"npf": "fake-npf", "mymac": MY, "gateway": "10.0.0.1", "myip": "10.0.0.9"})


core.S.update({"npf": "fake-npf", "mymac": MY, "gateway": "10.0.0.1", "myip": "10.0.0.9"})
core._V6["running"] = False

print("\n== 1. resolve_mac：不能把本机的伪造应答当成答案 ==")
probes = {"n": 0}


def arp_reply(hwsrc):
    return Ether(src=hwsrc, dst=MY) / ARP(op=2, psrc="10.0.0.50", hwsrc=hwsrc,
                                          pdst="10.0.0.1", hwdst=MY)


seq = {"n": 0, "only_own": False}


def fake_srp(*a, **k):
    probes["n"] += 1
    if seq["only_own"]:
        return ([(None, arp_reply(MY))], None)                         # 只看得到自己的伪造包
    if seq["n"] == 1:
        seq["n"] += 1
        return ([(None, arp_reply(MY))], None)                         # 第一轮只看到自己的伪造包
    return ([(None, arp_reply(MY)), (None, arp_reply(PHONE))], None)   # 第二轮夹着真机应答


core.srp = fake_srp
stub("neighbor_mac4", lambda ip, iface=None: None)     # 系统表查不到 → 走 scapy

mac = core.resolve_mac("fake-npf", "10.0.0.50", tries=3, timeout=0.01)
check("伪造包里夹着真机应答 → 返回手机的 MAC", mac == PHONE, mac)
seq["only_own"] = True
mac = core.resolve_mac("fake-npf", "10.0.0.50", tries=2, timeout=0.01)
check("只看得到本机的伪造包 → None（绝不返回本机 MAC）", mac is None, mac)
probes["n"] = 0
stub("neighbor_mac4", lambda ip, iface=None: PHONE)
check("系统 ARP 表里有 → 直接用，不发探测包",
      core.resolve_mac("fake-npf", "10.0.0.50") == PHONE and probes["n"] == 0, probes)
stub("neighbor_mac4", lambda ip, iface=None: MY)       # 表里是本机伪造出来的记录
probes["n"] = 0
check("系统表里是本机 MAC → 不采信，改用探测",
      core.resolve_mac("fake-npf", "10.0.0.50", tries=1, timeout=0.01) is None and probes["n"] == 1, probes)

print("\n== 2. _v6_start：目标 MAC 解析成本机时拒绝启动 ==")
REAL = {"get_gw": core._v6_get_gw, "get_ll": core._v6_get_ll}     # 第 7、9 节要测真函数
core._v6_get_ll = lambda: MY_LL
core._v6_get_gw = lambda: (GW_LL, GW)
core.resolve_mac = lambda npf, ip, tries=2, timeout=2: MY
core._V6["running"] = False
core.S["watching"] = False
okk, msg = core._v6_start("10.0.0.50")
check("拒绝启动，提示是本机干扰", okk is False and "本机" in msg, (okk, msg))
check("没有起线程（running 仍为 False）", core._V6["running"] is False)

print("\n== 3. _v6_dst_mac：目标是本机/网关 MAC 时不能直接用 ==")
stub("neighbor_mac4", lambda ip, iface=None: None)     # 系统表都查不到
stub("neighbors4", lambda iface=None: [])
core._v6_arp_cache.update({"mac": None, "t": 0, "miss": 0})
core._V6.update({"target_mac": MY, "gw_mac": GW})
check("target_mac=本机 → 不用", core._v6_dst_mac() is None)
core._V6["target_mac"] = GW
check("target_mac=网关 → 不用", core._v6_dst_mac() is None)
core._V6["target_mac"] = PHONE
check("target_mac=手机 → 用", core._v6_dst_mac() == PHONE)

print("\n== 3b. 没指定目标时：从系统 ARP 表挑同网段的邻居 ==")
core._V6.update({"target_mac": None, "gw_mac": GW})
core.S.update({"target": None, "myip": "10.0.0.9", "gateway": "10.0.0.1", "mymac": MY})
stub("neighbors4", lambda iface=None: [
    ("10.0.0.9", MY), ("10.0.0.1", GW), ("10.0.0.1", "aa:aa:aa:aa:aa:09"),
    ("10.0.1.5", "dd:dd:dd:dd:dd:01"), ("10.0.0.50", PHONE)])
core._v6_arp_cache.update({"mac": None, "t": 0, "miss": 0})
check("跳过本机 / 网关 / 别的网段，取到同网段的手机", core._v6_dst_mac() == PHONE)
core.S["target"] = "10.0.0.50"
n = {"n": 0}
stub("neighbors4", lambda iface=None: [])
stub("neighbor_mac4", lambda ip, iface=None: (n.__setitem__("n", n["n"] + 1), None)[1])
core._v6_arp_cache.update({"mac": None, "t": 0, "miss": 0})
check("系统表里查不到 → None", core._v6_dst_mac() is None)
for _ in range(5):
    core._v6_dst_mac()
check("查不到后 2 秒内不再反复查系统（原来每个下行包查一次）", n["n"] == 1, n["n"])

print("\n== 4. 地址比较不看文本写法 ==")
core._V6["learned"] = {"2001:db8:bbbb:1111::1234"}
check("系统表的写法 vs scapy 的写法 → 认得出是同一个地址",
      core._v6_known("2001:db8:bbbb:1111:0:0:0:1234") and core._v6_known("2001:db8:bbbb:1111::1234"))
check("不是手机的地址 → False", not core._v6_known(MY_GUA))
core._V6["target_ll"] = "FE80::4E5F:6CFF:FE12:3456"
check("目标链路本地地址（大小写不同）→ 认得出", core._v6_known("fe80::4e5f:6cff:fe12:3456"))

print("\n== 5. IPv6 转发：只转手机的流量，电脑自己的流量不外泄 ==")
reset(); sent.clear()
pkts = [
    # 手机 → 互联网（上行，要转给网关）
    Ether(src=PHONE, dst=MY) / IPv6(src=PHONE_GUA, dst=NET) / UDP(sport=40000, dport=40001),
    # 网关 → 本机自己的地址：电脑自己的下载流量，不能转
    Ether(src=GW, dst=MY) / IPv6(src=NET, dst=MY_GUA) / UDP(sport=40001, dport=40000),
    # 网关 → 手机的地址（要转给手机的下行）
    Ether(src=GW, dst=MY) / IPv6(src=NET, dst=PHONE_GUA) / UDP(sport=40001, dport=40000),
    # 网关 → 手机的链路本地地址
    Ether(src=GW, dst=MY) / IPv6(src=GW_LL, dst=PHONE_LL) / UDP(sport=40001, dport=40002),
    # 网关问「手机的地址在哪儿」→ 抢答
    Ether(src=GW, dst="33:33:ff:00:00:01") / IPv6(src=GW_LL, dst="ff02::1:ff00:1")
    / ICMPv6ND_NS(tgt=PHONE_GUA),
]


def fake_sniff(iface=None, prn=None, store=False, filter=None, timeout=None, **kw):
    for p in pkts:
        prn(p)
    core._V6["stop"] = True


sa.sniff = fake_sniff
core._v6_sniff_loop()
v = core._V6
eth_dst = [(p[Ether].dst if Ether in p else None) for p in sent]
check("共转发 4 个包（电脑自己的流量没有被转出去）", len(sent) == 4, (len(sent), eth_dst))
check("上行 → 转给网关", len(sent) > 0 and sent[0][Ether].dst == GW and sent[0][IPv6].src == PHONE_GUA)
check("下行（手机的全局地址）→ 转给手机", len(sent) > 1 and sent[1][Ether].dst == PHONE and sent[1][IPv6].dst == PHONE_GUA)
check("下行（手机的链路本地地址）→ 转给手机", len(sent) > 2 and sent[2][Ether].dst == PHONE and sent[2][IPv6].dst == PHONE_LL)
na = sent[3] if len(sent) > 3 else None
check("网关问手机地址 → 抢答，称它在我们的 MAC",
      na is not None and ICMPv6ND_NA in na and na[ICMPv6ND_NA].tgt == PHONE_GUA
      and na[ICMPv6NDOptDstLLAddr].lladdr.lower() == MY and na[Ether].dst == GW,
      na.summary() if na is not None else None)
check("学到了手机的上行源地址", any(core._v6_key(a) == core._v6_key(PHONE_GUA) for a in v["learned"]))
check("计数：上行 1 / 下行 2 / 转发 1、2", (v["up"], v["down"], v["fwd_up"], v["fwd_down"]) == (1, 2, 1, 2),
      (v["up"], v["down"], v["fwd_up"], v["fwd_down"]))
check("线程结束时 running 复位", v["running"] is False)

print("\n== 6. 没学过手机的地址时：下行不乱转 ==")
reset(); sent.clear()
pkts = [Ether(src=GW, dst=MY) / IPv6(src=NET, dst=PHONE_GUA) / UDP(sport=40001, dport=40002)]
core._v6_sniff_loop()
check("发往手机但还没学到的地址 → 不转发（避免把电脑流量发给手机）", sent == [], len(sent))

print("\n== 7. IPv6 网关查找：三层 fallback（第 2 节换掉的桩在这里换回真函数）==")
core._v6_get_gw = REAL["get_gw"]
core.S.update({"npf": "fake-npf", "mymac": MY, "gateway": "10.0.0.1"})
stub("default_gateway6", lambda iface=None: GW_LL)
stub("neighbors6", lambda iface=None: [("fe80::a", GW), ("fe80::dead", "ee:ee:ee:ee:ee:01")])
stub("neighbor_mac4", lambda ip, iface=None: None)
check("路由的下一跳在邻居表里 → 直接拿到网关 MAC", core._v6_get_gw() == (GW_LL, GW), core._v6_get_gw())
stub("neighbors6", lambda iface=None: [])
stub("neighbor_mac4", lambda ip, iface=None: GW if ip == "10.0.0.1" else None)
check("邻居表没有 → 用 IPv4 网关的 MAC", core._v6_get_gw() == (GW_LL, GW), core._v6_get_gw())
stub("neighbor_mac4", lambda ip, iface=None: None)
stub("neighbors6", lambda iface=None: [("fe80::c", MY), ("fe80::dead", "ee:ee:ee:ee:ee:01")])
check("再没有 → 任一 fe80 邻居，跳过本机", core._v6_get_gw() == (GW_LL, "ee:ee:ee:ee:ee:01"), core._v6_get_gw())
stub("default_gateway6", lambda iface=None: "fe80:0:0:0:0:0:0:a")
stub("neighbors6", lambda iface=None: [("fe80::a", GW)])
check("下一跳和邻居表的写法不一样 → 按 16 字节比较", core._v6_get_gw()[1] == GW, core._v6_get_gw())

print("\n== 8. 按 MAC 查目标的 IPv6 地址 ==")
stub("neighbors6", lambda iface=None: [
    ("fe80::4e5f:6cff:fe12:3456", PHONE), (PHONE_GUA, PHONE), (GW_LL, GW),
    ("ff02::1", "33:33:00:00:00:01")])
check("拿到目标的链路本地 + 全局地址，不含组播",
      core._v6_lookup_target_addrs(PHONE.upper()) == (PHONE_LL, [PHONE_GUA]), core._v6_lookup_target_addrs(PHONE))
check("别的设备不混进来", core._v6_lookup_target_addrs(GW) == (GW_LL, []))
check("没给 MAC → 空", core._v6_lookup_target_addrs("") == (None, []))

print("\n== 9. 本机 IPv6 地址来自 plat.my_ipv6（第 2 节换掉的桩换回真函数）==")
core._v6_get_ll = REAL["get_ll"]
stub("my_ipv6", lambda iface: (MY_LL, [MY_GUA]))
check("链路本地 / 全局地址", core._v6_get_ll() == MY_LL and core._v6_get_my_gua() == MY_GUA)
stub("my_ipv6", lambda iface: (MY_LL, []))
check("没有全局地址 → None（AAAA 回空应答）", core._v6_get_my_gua() is None)

print("\n== 10. IPv4 网关：按网卡取、带缓存 ==")
seen = []


def fake_gw(iface=None):
    seen.append(iface)
    return {"eth0": "10.0.0.1", "wlan0": "10.1.0.1"}.get(iface)


stub("default_gateway", fake_gw)
core._GW_CACHE.clear()
core.S["npf"] = "eth0"
check("按所选网卡取网关", core.get_gateway() == "10.0.0.1", seen)
core.S["npf"] = "wlan0"
check("换网卡后不会沿用上一张的网关", core.get_gateway() == "10.1.0.1", seen)
core.get_gateway()
check("同一张网卡 60 秒内只查一次系统", seen.count("wlan0") == 1, seen)
core._GW_CACHE.clear(); seen.clear()
core.S["npf"] = "eth9"
check("查不到 → None", core.get_gateway() is None, seen)
core.get_gateway()
check("查不到也缓存一会儿，不会每个请求都起子进程", seen == ["eth9"], seen)

print("\n== 11. 内核转发开关：两个会话共用，都停了才还原 ==")
calls = []
stub("forwarding_off", lambda iface: (calls.append(("off", iface)), {"iface": iface})[1])
stub("forwarding_restore", lambda saved: calls.append(("restore", saved)))
core._FWD["saved"] = None
core.kernel_fwd_on(); core.kernel_fwd_on()
check("只关一次", calls == [("off", "eth9")], calls)
core.S["running"] = True
core.kernel_fwd_off()
check("还有会话在跑时不还原", calls == [("off", "eth9")], calls)
core.S["running"] = False; core._V6["running"] = True
core.kernel_fwd_off()
check("IPv6 会话还在跑时也不还原", len(calls) == 1, calls)
core._V6["running"] = False
core.kernel_fwd_off()
check("都停了 → 还原", calls[-1] == ("restore", {"iface": "eth9"}), calls)
core.kernel_fwd_off()
check("只还原一次", len(calls) == 2, calls)
stub("forwarding_off", lambda iface: None)
core.kernel_fwd_on()
check("转发本来就关着 → 不留待还原的状态", core._FWD["saved"] is None)

print("\n== 12. 劫持服务器：端口被占的识别（Windows / Linux 通用） ==")


def hold_in_subprocess(addr, port):
    """让另一个进程在这个地址上监听，等它真的开始监听了才返回
    （Windows 上按常见服务器的做法设 SO_EXCLUSIVEADDRUSE）"""
    code = ("import socket, sys, time\n"
            "s = socket.socket()\n"
            "if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):\n"
            "    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)\n"
            "s.bind((%r, %d)); s.listen(1)\n"
            "print('ok', flush=True)\n"           # 管道是整块缓冲的，不 flush 父进程要等到它退出
            "time.sleep(120)\n" % (addr, port))
    proc = subprocess.Popen([sys.executable, "-I", "-X", "utf8", "-c", code], stdout=subprocess.PIPE)
    ready = proc.stdout.readline().strip()
    if ready != b"ok":
        proc.kill()
        raise AssertionError("占端口的子进程没起来（%r, %d）：%r" % (addr, port, ready))
    return proc


def release(proc):
    proc.kill()
    proc.wait(10)
    core.stop_hijack_server()


p = harness.free_port()
holder = hold_in_subprocess("0.0.0.0", p)         # 在所有地址上通配监听：最常见的「80 端口已有服务」
try:
    okk, msg = core.start_hijack_server(port=p)
    # Windows 上绑定能成功，靠绑定后再查占用者才发现；Linux 上内核直接拒绝绑定，再回头查占用者。
    # 两个平台的出口一样：失败、报出占用者的 PID、不留半启动的服务器
    check("别的进程在端口上通配监听 → 返回失败、指出占用者，不留下半启动的状态",
          okk is False and not core._HTTPD["running"] and str(holder.pid) in msg, (okk, msg))
finally:
    release(holder)

# 只占 127.0.0.1：手机连的是本机的局域网地址，和它互不影响。
# Windows 允许通配地址与它并存，所以照常启动；Linux 的内核则直接拒绝绑定，按「被占用」处理
p = harness.free_port()
holder = hold_in_subprocess("127.0.0.1", p)
try:
    okk, msg = core.start_hijack_server(port=p)
    if P.NAME == "win":
        check("只有 127.0.0.1 被别的进程占着 → Windows 上照常启动", okk is True, msg)
    else:
        check("只有 127.0.0.1 被占 → Linux 上内核拒绝绑定，按「被占用」处理并指出占用者",
              okk is False and not core._HTTPD["running"] and str(holder.pid) in msg, (okk, msg))
finally:
    release(holder)

p = harness.free_port()
okk, msg = core.start_hijack_server(port=p)
check("空闲端口能起来", okk is True, msg)
if okk:
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/" % p, timeout=5) as r:
            body, status = r.read(), r.status
        check("假页面能取到（HTTP 200）", status == 200 and len(body) > 20, (status, len(body)))
    finally:
        core.stop_hijack_server()
    check("停止后可以在同一个端口重新启动", core.start_hijack_server(port=p)[0] is True, core._HTTPD["error"])
    core.stop_hijack_server()

finish("IPv6 模块")
