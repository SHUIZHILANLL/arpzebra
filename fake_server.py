#!/usr/bin/env python3
"""
DNS 劫持服务器（三种模式）

用法（管理员）:
  python fake_server.py 80                      # 假页面模式（默认）
  python fake_server.py 80 --redirect http://www.baidu.com   # 302 跳转
  python fake_server.py 80 --proxy              # 反向代理（HTTP）

说明:
  --redirect : 任何请求都返回 302，手机浏览器会自动跳到目标站
  --proxy    : 把请求转发给真实网站，返回真实内容（仅 HTTP）
"""
import os
import sys
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 80
MODE = "fake"          # fake / redirect / proxy
REDIRECT_TO = ""
HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "index.html")

args = sys.argv[1:]
if args and args[0].isdigit():
    PORT = int(args[0])
    args = args[1:]
i = 0
while i < len(args):
    if args[i] == "--redirect" and i + 1 < len(args):
        MODE = "redirect"
        REDIRECT_TO = args[i + 1]
        i += 2
    elif args[i] == "--proxy":
        MODE = "proxy"
        i += 1
    else:
        i += 1


def load_html():
    try:
        with open(INDEX, "rb") as f:
            return f.read()
    except Exception:
        return b"<h1>index.html not found</h1>"


HTML = load_html()


class Handler(BaseHTTPRequestHandler):
    server_version = "FakeHTTP/1.0"
    protocol_version = "HTTP/1.1"

    def _log(self, tag):
        client = self.client_address[0]
        host = self.headers.get("Host", "-")
        ua = (self.headers.get("User-Agent") or "")[:40]
        print(f"[{tag:7}] {client:16} {host:34} {self.path[:36]:38} {ua}", flush=True)

    # ---------- 302 跳转 ----------
    def _do_redirect(self):
        try:
            self.send_response(302)
            self.send_header("Location", REDIRECT_TO)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        except Exception:
            pass

    # ---------- 反向代理 ----------
    def _do_proxy(self):
        host = self.headers.get("Host", "")
        if not host:
            self._send_fake()
            return
        url = f"http://{host}{self.path}"
        try:
            req = urllib.request.Request(
                url,
                headers={k: v for k, v in self.headers.items()
                         if k.lower() not in ("host", "connection", "accept-encoding")},
                method=self.command,
            )
            body = None
            if self.command in ("POST", "PUT"):
                ln = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(ln) if ln else b""
                req.data = body
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = resp.read()
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    if k.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
                print(f"  -> proxied {url} ({resp.status}, {len(data)}B)", flush=True)
        except urllib.error.HTTPError as e:
            try:
                data = e.read()
                self.send_response(e.code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            except Exception:
                pass
        except Exception as e:
            print(f"  -> proxy failed {url}: {type(e).__name__}", flush=True)
            self._send_fake()

    # ---------- 假页面 ----------
    def _send_fake(self):
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(HTML)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(HTML)
        except Exception:
            pass

    def _dispatch(self):
        self._log(self.command[:7])
        if MODE == "redirect":
            self._do_redirect()
        elif MODE == "proxy":
            self._do_proxy()
        else:
            self._send_fake()

    do_GET = _dispatch
    do_HEAD = _dispatch
    do_POST = _dispatch
    do_PUT = _dispatch

    def do_CONNECT(self):
        print(f"[CONNECT] {self.client_address[0]:16} {self.path}", flush=True)
        try:
            self.send_response(200)
            self.end_headers()
        except Exception:
            pass

    def log_message(self, fmt, *args):
        pass


def main():
    print("=" * 72)
    print(f"  DNS Hijack Server  port={PORT}  mode={MODE}")
    if MODE == "redirect":
        print(f"  所有请求 -> 302 跳转到 {REDIRECT_TO}")
    elif MODE == "proxy":
        print(f"  反向代理模式：转发请求到真实网站（仅 HTTP）")
    else:
        print(f"  假页面模式：index.html ({len(HTML)} bytes)")
    print("  Ctrl+C 停止")
    print("=" * 72)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n stopped")


if __name__ == "__main__":
    main()
