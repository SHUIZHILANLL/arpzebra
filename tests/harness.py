# -*- coding: utf-8 -*-
"""回归脚本共用的小工具：计数、找空闲端口、等服务就绪"""
import json
import os
import socket
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(os.path.dirname(HERE), "arpzebra")      # 后端代码目录
if REPO not in sys.path:
    sys.path.insert(0, REPO)

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("PASS  " if cond else "FAIL  ") + name + ("" if cond else "   <-- %s" % (detail,)),
          flush=True)


def finish(title):
    print("\n%s：%d PASS, %d FAIL" % (title, len(PASS), len(FAIL)), flush=True)
    for f in FAIL:
        print("  FAILED:", f)
    sys.exit(1 if FAIL else 0)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_health(port, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/api/v3/health" % port, timeout=1) as r:
                if json.loads(r.read()).get("ok"):
                    return True
        except Exception:
            time.sleep(0.3)
    return False
