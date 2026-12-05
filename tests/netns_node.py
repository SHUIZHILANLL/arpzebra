#!/usr/bin/env python3
"""端到端测试用的「节点」程序。由 netns_e2e.sh 在指定的网络命名空间里调起。

  router            路由器 + 「互联网」：DNS（198.18.0.1:53）、HTTP（198.18.1.1:80）；
                    IPv6 侧每秒发一个 RA（通告 2001:db8:1::/64），HTTP（[2001:db8:2::1]:80）
  victim dns        受害机发一次 DNS 查询，打印解析到的地址（A / AAAA）
  victim http       受害机发一次 HTTP GET，打印「状态码 正文」
  api               在攻击机上访问 arpZebra 的 Web UI：api <GET|POST> <路径> [JSON]

受害机的动作故意每次只做一下就退出：这样每个动作都是一次新的连接和新的解析，
不会被上一次的结果缓存住。
"""
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.client import HTTPConnection

R_IP, S_IP = "198.18.0.1", "198.18.1.1"        # 路由器 / 「互联网」上的服务器
R6 = "2001:db8:2::1"
BASE = "http://127.0.0.1:5005"                 # arpZebra 的 Web UI（在攻击机的命名空间里访问）


# ---------- 攻击机：访问 Web UI ----------
def api(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            sys.stdout.write(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        sys.stdout.write(e.read().decode("utf-8", "replace"))
        sys.exit(1)


# ---------- 受害机 ----------
def dns(name, qtype="A"):
    """受害机向路由器查一次 DNS，打印解析到的地址（A / AAAA）；没有应答记录就打印 NONE

    用内核的 UDP socket 发，和真实的应用一样：查询发给谁（真路由器还是攻击机）由受害机内核的邻居表决定。
    不能用 scapy 的 sr1：它自带一套 ARP 解析，会广播 ARP 请求，真路由器一应答它就直接发给真路由器了，
    永远绕开攻击机（端到端测试第一次跑的时候 DNS 劫持就是栽在这里的）"""
    from scapy.all import DNS, DNSQR
    q = bytes(DNS(id=1234, rd=1, qd=DNSQR(qname=name, qtype=qtype)))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (R_IP, 53))
        data, _addr = s.recvfrom(4096)
    except OSError:
        print("NONE")
        return
    finally:
        s.close()
    d = DNS(data)
    print(str(d.an.rdata) if d.ancount else "NONE")


def http(host, port=80):
    c = HTTPConnection(host, int(port), timeout=6)
    try:
        c.request("GET", "/", headers={"Host": "real.test"})
        r = c.getresponse()
        body = " ".join(r.read().decode("utf-8", "replace").split())[:8000]
        print("%d %s" % (r.status, body))
    except Exception as e:
        print("ERR %s" % type(e).__name__)


# ---------- 路由器 + 「互联网」 ----------
def router():
    import http.server
    from scapy.all import (DNS, DNSRR, Ether, ICMPv6ND_RA, ICMPv6NDOptPrefixInfo,
                           ICMPv6NDOptSrcLLAddr, IPv6, get_if_hwaddr, sendp)

    REAL = b"arpZebra e2e: this is the REAL server page"
    REAL6 = b"arpZebra e2e: this is the REAL IPv6 server page"

    class H(http.server.BaseHTTPRequestHandler):
        body = REAL

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(self.body)))
            self.end_headers()
            self.wfile.write(self.body)

        def log_message(self, *a):
            pass

    class H6(H):
        body = REAL6

    class S6(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    servers = [http.server.ThreadingHTTPServer((S_IP, 80), H), S6((R6, 80), H6)]
    for s in servers:
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, daemon=True).start()

    # DNS：real.test → 198.18.1.1；AAAA 不答（受害机走 IPv4）；别的名字 NXDOMAIN
    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    usock.bind((R_IP, 53))

    def dns_serve():
        while True:
            data, addr = usock.recvfrom(4096)
            try:
                q = DNS(data)
            except Exception:
                continue
            name = (q.qd.qname.decode(errors="replace") if q.qd else "").rstrip(".")
            an = None
            if name == "real.test" and q.qd.qtype == 1:
                an = DNSRR(rrname=q.qd.qname, type="A", ttl=20, rdata=S_IP)
            resp = DNS(id=q.id, qr=1, aa=1, rd=1, ra=0,
                       rcode=0 if name == "real.test" else 3, qd=q.qd, an=an)
            usock.sendto(bytes(resp), addr)

    threading.Thread(target=dns_serve, daemon=True).start()

    # RA：每秒一个，通告自己（fe80::1）是默认路由，2001:db8:1::/64 可自动配置
    mac = get_if_hwaddr("eth0")
    ra = (Ether(src=mac, dst="33:33:00:00:00:01") /
          IPv6(src="fe80::1", dst="ff02::1", hlim=255) /
          ICMPv6ND_RA(chlim=64, M=0, O=0, routerlifetime=1800, prf=0) /
          ICMPv6NDOptSrcLLAddr(lladdr=mac) /
          ICMPv6NDOptPrefixInfo(prefix="2001:db8:1::", prefixlen=64, L=1, A=1,
                                 validlifetime=1800, preferredlifetime=1800))

    def ra_loop():
        while True:
            try:
                sendp(ra, iface="eth0", verbose=0)
            except Exception:
                pass
            time.sleep(1.0)

    threading.Thread(target=ra_loop, daemon=True).start()
    print("READY", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    # 输出固定成 UTF-8：受害机取回的页面里有中文，netns_e2e.sh 按 UTF-8 去 grep
    for _s in (sys.stdout, sys.stderr):
        _s.reconfigure(encoding="utf-8", errors="replace")
    role = sys.argv[1]
    if role == "router":
        router()
    elif role == "api":
        api(sys.argv[2], sys.argv[3], json.loads(sys.argv[4]) if len(sys.argv) > 4 else None)
    elif role == "victim" and sys.argv[2] == "dns":
        dns(sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "A")
    elif role == "victim" and sys.argv[2] == "http":
        http(sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "80")
    else:
        sys.exit("用法见文件开头的说明")
