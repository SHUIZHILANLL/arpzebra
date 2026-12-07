# -*- coding: utf-8 -*-
"""统一事件流回归：emit / 环形缓冲 / 游标语义、埋点（设备上线、DNS 捕获与伪造）、
/api/events 的形状与增量拉取（对真服务器）。
Windows 和 Linux 都能跑；不提权、不发真包（sendp / sniff 全部替换）"""
import json
import re
import subprocess
import sys
import time
import urllib.request

import harness
from harness import check, finish, free_port, wait_health
import scapy.all as sa
from scapy.all import Ether, IP, UDP, DNS, DNSQR

import arzebra_v2 as core

# ---------------- A. emit / 缓冲 / 游标 ----------------
check("导入模块即有 session.start（模块底部发出）",
      len(core._EV) >= 1 and core._EV[-1]["tag"] == "session.start"
      and isinstance(core._EV[-1]["data"].get("pid"), int))

seq0 = core._EV_SEQ
core.emit("test.evt", k="v", n=2)
last = core._EV[-1]
check("emit：游标 +1、进缓冲、带 id / t / tag / data",
      core._EV_SEQ == seq0 + 1 and last["id"] == seq0 + 1
      and bool(last["t"]) and last["tag"] == "test.evt"
      and last["data"] == {"k": "v", "n": 2})

# ---------------- B. device.new 埋点 ----------------
core.S.update({"myip": "198.18.0.3", "mymac": "aa:aa:aa:aa:aa:03",
               "gateway": "198.18.0.1", "gw_mac": "cc:cc:cc:cc:cc:01"})
seq1 = core._EV_SEQ
check("新设备 → add_device 返回 True",
      core.add_device("198.18.0.50", "BB:BB:BB:BB:BB:50", "probe") is True)
newev = [e for e in core._EV if e["id"] > seq1]
check("device.new 事件带 ip / mac（小写）/ source",
      len(newev) == 1 and newev[0]["tag"] == "device.new"
      and newev[0]["data"]["ip"] == "198.18.0.50"
      and newev[0]["data"]["mac"] == "bb:bb:bb:bb:bb:50"
      and newev[0]["data"]["source"] == "probe")
seq2 = core._EV_SEQ
core.add_device("198.18.0.50", "bb:bb:bb:bb:bb:50", "probe")
check("已见设备重复出现不再发事件", core._EV_SEQ == seq2)

# ---------------- C. dns.query / dns.spoofed 埋点 ----------------
core.S.update({"npf": "fake-npf", "running": True, "target": "198.18.0.50",
               "target_mac": "bb:bb:bb:bb:bb:50", "dns_rules": []})
core.sendp = lambda *a, **k: None          # dns_reply 里的发包换成空操作
real_sniff = core.sniff
PKT = (Ether(src="bb:bb:bb:bb:bb:50", dst="aa:aa:aa:aa:aa:03") /
       IP(src="198.18.0.50", dst="198.18.0.3") /
       UDP(sport=53344, dport=53) /
       DNS(id=1, qr=0, qd=DNSQR(qname="real.test")))


def feed_pkt_to_sniff(loop_fn, pkt):
    """把 core.sniff 换成「调一次 prn 然后让循环退出」的假实现，同步跑完 loop"""
    def fake_sniff(**kw):
        prn = kw.get("prn")
        if prn:
            prn(pkt)
        core.S["running"] = False
        return None
    core.sniff = fake_sniff
    try:
        loop_fn()
    finally:
        core.sniff = real_sniff


seq3 = core._EV_SEQ
feed_pkt_to_sniff(core.sniff_loop, PKT)
qev = [e for e in core._EV if e["id"] > seq3 and e["tag"] == "dns.query"]
check("sniff 捕获 → dns.query（hit=False，无规则时不伪造）",
      len(qev) == 1 and qev[0]["data"]["name"] == "real.test"
      and qev[0]["data"]["hit"] is False
      and not any(e["tag"] == "dns.spoofed" for e in core._EV if e["id"] > seq3))

core.S["dns_rules"] = [(re.compile(r"(^|\.)real\.test$"), "198.18.0.3", "real.test")]
core.S["running"] = True
seq4 = core._EV_SEQ
feed_pkt_to_sniff(core.sniff_loop, PKT)
spof = [e for e in core._EV if e["id"] > seq4]
check("命中规则 → dns.query(hit=True) + dns.spoofed（带伪造地址），计数 +1",
      any(e["tag"] == "dns.query" and e["data"]["hit"] is True for e in spof)
      and any(e["tag"] == "dns.spoofed" and e["data"]["name"] == "real.test"
              and e["data"]["addr"] == "198.18.0.3" for e in spof)
      and core.S["dns_spoofed"] >= 1)

# ---------------- D. 真服务器上的 /api/events ----------------
def api_get(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
        return json.loads(r.read())


port = free_port()
proc = subprocess.Popen([sys.executable, "-I", "-X", "utf8",
                         harness.HERE + "/child_srv.py", "quiet", "-", str(port)])
try:
    check("真服务器起来了", wait_health(port))
    d = api_get(port, "/api/events?n=500")
    tags = [e["tag"] for e in d.get("events", [])]
    check("API 形状：ok / cursor(int) / events[]，元素带 id/t/tag/data",
          d.get("ok") is True and isinstance(d.get("cursor"), int)
          and isinstance(d.get("events"), list) and len(d["events"]) > 0
          and all(set(e) == {"id", "t", "tag", "data"} for e in d["events"]))
    check("事件流里有 session.start", "session.start" in tags)
    ids = [e["id"] for e in d["events"]]
    check("id 严格递增", all(a < b for a, b in zip(ids, ids[1:])))

    cur = d["cursor"]
    d2 = api_get(port, f"/api/events?from={cur}")
    check("游标之后没有新事件 → 空列表、cursor 不回退",
          d2["ok"] and d2["events"] == [] and d2["cursor"] >= cur)

    d3 = api_get(port, "/api/events?from=0&n=1")
    check("n=1 上限生效", len(d3["events"]) <= 1 and d3["cursor"] == d["cursor"])
finally:
    proc.kill()
    time.sleep(0.3)

finish("事件流")
