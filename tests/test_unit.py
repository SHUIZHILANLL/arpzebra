# -*- coding: utf-8 -*-
"""arpZebra 一键启动：单元 + 集成测试（不提权、不真发包、不真开浏览器）
覆盖：退出恢复(Ctrl+C 路径 / 快速路径) / v3.main() 接线 / 端口状态识别 / 残留清理(只动测试自己起的实例) /
      先礼后兵的优雅停止 / 依赖检查 / 未提权阶段的分支 / 就绪后开浏览器 / 端口被占
Windows 和 Linux 都能跑；只在某个系统上有意义的用例会跳到对应分支"""
import contextlib
import http.server
import importlib.util
import io
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser

import harness
from harness import check, finish, free_port, wait_health
import scapy.all as sa
from scapy.all import ARP, ICMPv6ND_NA, ICMPv6ND_RA, ICMPv6NDOptDstLLAddr
import arzebra_v2 as core
import arzebra_v3 as v3
import launch
import plat

WIN = plat.NAME == "win"
WORK = tempfile.mkdtemp(prefix="arpz_t_")
HERE = os.path.dirname(os.path.abspath(__file__))
PY = [sys.executable, "-I", "-X", "utf8"]      # -I：不受用户 site-packages 影响（UTF-8 输出靠 -X utf8）
PORT_STATE = {"free": "空闲", "ours": "本工具已在运行", "other": "被其他程序占用"}

# ---------------- 记录 sendp（不真发包） ----------------
rec = []


def rec_sendp(packets, iface=None, verbose=0, **kw):
    for p in (packets if isinstance(packets, list) else [packets]):
        if ARP in p:
            a = p[ARP]
            rec.append(("ARP", int(a.op), a.psrc, (a.hwsrc or "").lower(), a.pdst))
        elif ICMPv6ND_RA in p:
            rec.append(("RA", int(p[ICMPv6ND_RA].routerlifetime)))
        elif ICMPv6ND_NA in p:
            rec.append(("NA", p[ICMPv6ND_NA].tgt, p[ICMPv6NDOptDstLLAddr].lladdr.lower()))
        else:
            rec.append(("OTHER", p.summary()))


core.sendp = rec_sendp
sa.sendp = rec_sendp          # _v6_stop 在函数内 import sendp，要打在 scapy.all 上
core.is_admin = lambda: True  # 测试 shell 不是管理员
sys.stdin = io.StringIO("")   # 非控制台 stdin

GW, GWM, TG, TGM = "10.0.0.1", "aa:aa:aa:aa:aa:01", "10.0.0.50", "bb:bb:bb:bb:bb:02"


def set_active():
    core.S.update({"npf": "fake-npf", "mymac": "cc:cc:cc:cc:cc:0c", "gateway": GW,
                   "gw_mac": GWM, "target": TG, "target_mac": TGM, "running": True})
    core._V6.update({"running": True, "stop": False, "my_ll": "fe80::c", "gw_ll": "fe80::a",
                     "gw_mac": GWM, "target_mac": TGM, "learned": {"2001:db8::50"}})


def set_idle():
    core.S.update({"running": False, "target_mac": None, "gw_mac": None})
    core._V6.update({"running": False, "my_ll": None, "gw_mac": None})


TO_GW = ("ARP", 2, TG, TGM, GW)
TO_TG = ("ARP", 2, GW, GWM, TG)

print("\n== A. 退出恢复 ==")
set_active(); rec.clear()
t0 = time.time(); active = v3._restore_all(); dt = time.time() - t0
check("Ctrl+C 路径：识别到会话在跑", active is True)
# 恢复要持续 1 秒以上：Linux 内核对 ARP 应答有 1 秒的 locktime，刚被欺骗包更新过的表项会忽略 MAC 不同的应答
check("Ctrl+C 路径：ARP 恢复包 x6 轮，把网关/目标的 MAC 改回真实值",
      rec.count(TO_GW) == 6 and rec.count(TO_TG) == 6, rec)
check("Ctrl+C 路径：RA lifetime=0 x3（撤销假路由器）", rec.count(("RA", 0)) == 3, rec)
check("Ctrl+C 路径：纠正 NA 把目标地址改回目标真实 MAC",
      ("NA", "2001:db8::50", TGM) in rec, rec)
check("Ctrl+C 路径：状态复位（欺骗循环会退出）",
      core.S["running"] is False and core._V6["running"] is False and core._V6["stop"] is True)
check("Ctrl+C 路径：恢复耗时在 4 秒内（%.1fs；ARP 要跨 1 秒以上，IPv6 撤销另有约 1.6 秒）" % dt, dt < 4)

set_active(); rec.clear()
t0 = time.time(); active = v3._restore_all(fast=True); dt = time.time() - t0
check("关窗口快速路径：也发全恢复包（ARP x4 / RA x2 / NA）",
      rec.count(TO_GW) == 4 and rec.count(TO_TG) == 4 and rec.count(("RA", 0)) == 2
      and ("NA", "2001:db8::50", TGM) in rec, rec)
check("关窗口快速路径：跨度超过 1 秒（躲开 locktime），总耗时仍在系统给的 5 秒内（%.2fs）" % dt, 1.4 <= dt < 2.5)

set_idle(); rec.clear()
t0 = time.time(); active = v3._restore_all(); dt = time.time() - t0
check("空闲时退出：不发任何包、不调 v6 停止（无 1 秒等待）", active is False and rec == [] and dt < 0.6, (rec, dt))

set_active(); rec.clear()
real_restore = core.restore_arp


def restore_then_die(fast=False):
    raise RuntimeError("模拟恢复时网卡已拔")


core.restore_arp = restore_then_die
raised = False
try:
    v3._restore_all()
except RuntimeError:
    raised = True
finally:
    core.restore_arp = real_restore
    set_idle()
check("恢复过程抛异常时，「恢复中」标记不会被卡死（之后的信号还能触发恢复）",
      raised and v3._BUSY["restore"] is False, v3._BUSY)

print("\n== B. v3.main() 接线 ==")
check("--port abc -> 返回 2", v3.main(["--no-browser", "--port", "abc"]) == 2)
orig_run = v3.app.run


def run_then_ctrl_c(**kw):
    set_active()
    raise KeyboardInterrupt


v3.app.run = run_then_ctrl_c
rec.clear()
rc = v3.main(["--no-browser", "--port", str(free_port())])   # 不占 5005：真服务可能正在跑
check("app.run 抛 KeyboardInterrupt -> rc 0 且走了恢复", rc == 0 and rec.count(TO_GW) == 6 and rec.count(("RA", 0)) == 3, (rc, rec))
v3.app.run = orig_run

print("\n== C. launch.py：端口状态 / 残留清理 ==")


class Dummy(http.server.BaseHTTPRequestHandler):
    """冒充「别的程序」：任何路径都回 200 {"ok":true}（故意接近 health 的返回）"""
    hits = []

    def _h(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        Dummy.hits.append((self.command, self.path))
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _h

    def log_message(self, *a):
        pass


P1 = free_port()
check("没人监听的端口 -> free", launch.port_state(P1) == "free")

P2 = free_port()
dummy = http.server.ThreadingHTTPServer(("127.0.0.1", P2), Dummy)
threading.Thread(target=dummy.serve_forever, daemon=True).start()
check("别的程序占着端口 -> other（即使它也回 ok:true）", launch.port_state(P2) == "other")
owner = launch.port_owner(P2)
check("port_owner 找到占用者 PID", any(pid == str(os.getpid()) for _a, pid in owner), owner)
check("proc_cmdline 能给出命令行", "python" in plat.proc_cmdline(os.getpid()).lower(), plat.proc_cmdline(os.getpid())[:60])

decoy = subprocess.Popen(PY + ["-c", "import time; time.sleep(120)"])
errf = open(os.path.join(WORK, "srv.err"), "wb")
srv = subprocess.Popen(PY + [os.path.join(HERE, "child_srv.py"), "quiet", "-", str(P1)],
                       stderr=errf)
check("真实 arzebra 实例起来了", wait_health(P1))
check("本工具在跑 -> ours", launch.port_state(P1) == "ours")
owner = launch.port_owner(P1)
check("port_owner 指向该实例的 PID", any(pid == str(srv.pid) for _a, pid in owner), owner)

stale = launch.list_stale()
stale_pids = [p for p, _c in stale]
check("list_stale 认出本工具实例", srv.pid in stale_pids, stale)
check("list_stale 不含测试脚本自己", os.getpid() not in stale_pids, stale)
check("list_stale 不碰无关 python（诱饵进程）", decoy.pid not in stale_pids, stale)

Dummy.hits.clear()
launch.KNOWN_PORTS = (P2,)
launch.graceful_stop_known()
check("优雅停止只认本工具：对「别的程序」只探测、不发停止请求",
      Dummy.hits == [("GET", "/api/stats")], Dummy.hits)

# 清理范围限定在测试自己拉起的那个实例：机器上可能还有用户正在用的真实服务
launch.list_stale = lambda: [x for x in stale if x[0] == srv.pid]
launch.KNOWN_PORTS = (P1,)
n = launch.cleanup_stale()
time.sleep(0.5)
errtxt = open(os.path.join(WORK, "srv.err"), "rb").read().decode("utf-8", errors="replace")
check("cleanup_stale 结束了 1 个残留实例", n == 1 and srv.poll() is not None, (n, srv.poll()))
check("结束前先让它自己走 /api/stop + /api/v6/stop（先礼后兵）",
      "POST /api/stop" in errtxt and "POST /api/v6/stop" in errtxt, errtxt[-600:])
check("无关 python（诱饵）还活着", decoy.poll() is None)
check("结束后端口释放", launch.port_state(P1) == "free")

print("\n== D. launch.py：依赖 / 分支 ==")
check("依赖齐全 -> True", launch.ensure_deps() is True)
real_find = importlib.util.find_spec


def fake_find(name, package=None):
    return None if name == "flask" else real_find(name, package)


cmds = []
real_cc = subprocess.check_call
subprocess.check_call = lambda cmd, **kw: cmds.append(cmd)
importlib.util.find_spec = fake_find
r = launch.ensure_deps()
importlib.util.find_spec = real_find
subprocess.check_call = real_cc
if plat.can_pip_install():
    check("缺依赖 -> pip install -r requirements.txt（装不上就返回 False）",
          r is False and cmds == [[sys.executable, "-m", "pip", "install", "-r", launch.REQUIREMENTS]], cmds)
else:
    check("缺依赖但不该自动装（root 身份 / 系统 Python）-> 不动 pip，返回 False", r is False and cmds == [], cmds)

# Linux 上 scapy 的过滤式要靠 libpcap 编译；Windows 不需要
import ctypes.util
real_find_lib, real_name, real_out = ctypes.util.find_library, plat.NAME, sys.stdout
ctypes.util.find_library = lambda n: None
plat.NAME = "linux"
sys.stdout = io.StringIO()
try:
    r = launch._libpcap_ok()
    out = sys.stdout.getvalue()
    plat.NAME = "win"
    r_win = launch._libpcap_ok()
finally:
    sys.stdout = real_out
    plat.NAME, ctypes.util.find_library = real_name, real_find_lib
check("Linux 上缺 libpcap -> 提示用 apt 装、返回 False", r is False and "libpcap0.8" in out, (r, out))
check("Windows 上不查 libpcap -> True", r_win is True, r_win)

# 真走一次 self_elevate：实参要能绑到当前平台的 elevate 上（Linux 上第一次跑 ./start.sh 就栽在这里：
# launch.py 传两个参数，plat_linux.elevate 只收一个）。Linux 上没有终端 -> 只提示、返回 False，不会真的 sudo；
# Windows 上会弹 UAC，只记录实参
elevate_args = []
real_elevate = plat.elevate


def spy_elevate(*a, **k):
    elevate_args.append((a, k))
    return False if WIN else real_elevate(*a, **k)


plat.elevate = spy_elevate
try:
    r = launch.self_elevate(["--no-browser"])
finally:
    plat.elevate = real_elevate
a, k = elevate_args[0]
check("self_elevate：传给平台层的是「脚本 + 参数」和工作目录，与当前平台的签名对得上",
      a == ([os.path.abspath(launch.__file__), "--no-browser"], launch.ROOT) and k == {}, (a, k))
check("self_elevate 在测试环境里返回 False、不抛异常" + ("（Linux：没有终端，只打印用法）" if not WIN else "（Windows：没弹 UAC）"),
      r is False, r)

elev, opened = [], []
real = {k: getattr(launch, k) for k in ("port_state", "is_admin", "self_elevate", "_ask_restart",
                                        "port_owner", "_headless")}
# 桩打在 plat.open_browser 上（launch 的真实调用点）：用 sudo -E 以 root 跑测试时
# （CI 的 e2e job 就是这么跑的），plat_linux.open_browser 会走「以原用户身份 xdg-open」分支，
# webbrowser.open 不会被调到——桩必须打在 launch 实际用的那层
real_ob = plat.open_browser
plat.open_browser = lambda url, *a, **k: (opened.append(url), True)[1]
launch.is_admin = lambda: False
launch.self_elevate = lambda flags: (elev.append(list(flags)), True)[1]
launch.port_owner = lambda port=5005: [("127.0.0.1:5005", "4242")]
launch._ask_restart = lambda timeout=5: False
launch.port_state = lambda port=5005: "ours"
# 「已在运行」：有图形界面就开浏览器；没有（SSH、服务器）只给访问提示，不去调浏览器
for hl in (False, True):
    opened.clear(); out = io.StringIO()
    launch._headless = lambda: hl
    with contextlib.redirect_stdout(out):
        rc_d = launch.main([])
    check("未提权 + 已在运行 + 不重启 -> 不提权，%s" % ("无界面：给访问提示，不开浏览器" if hl else "直接开浏览器"),
          rc_d == 0 and opened == ([] if hl else ["http://127.0.0.1:5005/v3"]) and elev == []
          and ("ssh -L 5005:127.0.0.1:5005" in out.getvalue()) == hl, (opened, elev, out.getvalue()))
# 在「按 R」的提示上按 Ctrl+C：以 130 退出，不把调用栈甩到终端上
launch._ask_restart = lambda timeout=5: (_ for _ in ()).throw(KeyboardInterrupt())
out = io.StringIO()
with contextlib.redirect_stdout(out):
    rc_e = launch._entry()
check("在「按 R」提示上按 Ctrl+C -> 退出码 130、不抛调用栈", rc_e == 130, (rc_e, out.getvalue()[-200:]))
launch._ask_restart = lambda timeout=5: False
launch._ask_restart = lambda timeout=5: True
check("未提权 + 已在运行 + 按了 R -> 提权并带 --restart", launch.main([]) == 0 and elev == [["--restart"]], elev)
elev.clear(); opened.clear()
check("未提权 + 启动器 --restart -> 不询问，直接提权重启", launch.main(["--restart"]) == 0 and elev == [["--restart"]] and opened == [], (elev, opened))
elev.clear()
launch.port_state = lambda port=5005: "free"
check("未提权 + 端口空闲 -> 提权（--no-browser 透传）", launch.main(["--no-browser"]) == 0 and elev == [["--no-browser"]], elev)
elev.clear()
launch.port_state = lambda port=5005: "other"
check("未提权 + 被别的程序占用 -> rc 1，不提权", launch.main([]) == 1 and elev == [], elev)
elev.clear()
check("未提权 + 被占用 + --restart（可能是卡死的旧实例）-> 仍然提权去清理",
      launch.main(["--restart"]) == 0 and elev == [["--restart"]], elev)
elev.clear()
launch.port_state = lambda port=5005: "free"
check("--status 空闲 -> 0", launch.main(["--status"]) == 0)
launch.port_state = lambda port=5005: "other"
check("--status 被占用 -> 1（打印占用者 PID）", launch.main(["--status"]) == 1)
launch._ask_restart = real["_ask_restart"]
check("_ask_restart 非控制台 -> 不重启（直接开浏览器）", launch._ask_restart() is False)
for k, v in real.items():
    setattr(launch, k, v)
plat.open_browser = real_ob

print("\n== E. 子进程：就绪后才开浏览器 ==")
P3 = free_port()
REC = os.path.join(WORK, "browser.rec")
# 剥掉 SUDO_USER：sudo -E 之下（CI 的 e2e job）子进程会继承它，让
# plat_linux.open_browser 走「以原用户身份 xdg-open」分支，webbrowser 桩永远打不到
env = {k: v for k, v in os.environ.items() if k != "SUDO_USER"}
b = subprocess.Popen(PY + [os.path.join(HERE, "child_srv.py"), "open", REC, str(P3)], env=env)
end = time.time() + 60
got = ""
while time.time() < end:
    if os.path.exists(REC):
        got = open(REC, encoding="utf-8").read().strip()
        if got:
            break
    time.sleep(0.2)
check("真实启动 + --open-browser -> 自动打开 /v3", got == "BROWSER http://127.0.0.1:%d/v3" % P3, got or "(没打开)")
b.terminate(); b.wait(10)

print("\n== F. 端口被别的程序占着时启动 ==")
P4 = free_port()
hold = socket.socket()
if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):        # Windows：常见服务器的占法
    hold.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
hold.bind(("127.0.0.1", P4)); hold.listen(1)
try:
    x = subprocess.run(PY + [os.path.join(HERE, "child_srv.py"), "quiet", "-", str(P4)],
                       capture_output=True, timeout=60)
    out = x.stdout.decode("utf-8", errors="replace")
    check("起不来 -> rc 1 + 明确提示（而不是一行 traceback）",
          x.returncode == 1 and ("netstat" in out if WIN else "ss -ltnp" in out), (x.returncode, out[-300:]))
finally:
    hold.close()

print("\n== G. 一键启动脚本的 --status ==")
if WIN:
    x = subprocess.run(["cmd.exe", "/d", "/c", os.path.join(os.path.dirname(HERE), "START.bat"),
                        "--status"], capture_output=True, timeout=60)
    out = x.stdout.decode("utf-8", errors="replace")
    check("START.bat --status -> rc 0 且输出端口状态",
          x.returncode == 0 and "5005" in out and any(t in out for t in PORT_STATE.values()), (x.returncode, out))
elif os.path.exists(os.path.join(os.path.dirname(HERE), ".venv", "bin", "python")):
    # 只有已经建好虚拟环境时才测：建环境要联网装依赖，不放在回归里
    x = subprocess.run(["bash", os.path.join(os.path.dirname(HERE), "start.sh"), "--status"],
                       capture_output=True, timeout=60)
    out = x.stdout.decode("utf-8", errors="replace")
    check("start.sh --status -> rc 0 且输出端口状态",
          x.returncode == 0 and "5005" in out and any(t in out for t in PORT_STATE.values()), (x.returncode, out))
else:
    print("  (跳过 start.sh：当前目录没有 .venv)")

dummy.shutdown(); dummy.server_close()
decoy.kill()
for p in (srv, b):
    if p.poll() is None:
        p.kill()
finish("一键启动")
