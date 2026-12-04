#!/usr/bin/env python3
"""
arpZebra 一键启动器（由 START.bat 调用）

流程：
  1. 5005 端口上已经是本工具在跑？→ 直接开浏览器（不需要管理员）
  2. 不是管理员 → 自动申请（Npcap 发包需要）
  3. 清理本工具的残留实例：先让它自己恢复 ARP，再结束进程
     （只动命令行里带本工具路径的 python，不碰其他 python）
  4. 缺依赖 → pip 安装
  5. 启动 Web UI，就绪后自动开浏览器；Ctrl+C / 关窗口自动恢复 ARP/NDP

参数（会原样传给提权后的进程）：
  --restart      已在运行也重启（加载新代码）
  --no-browser   不自动打开浏览器
  --status       只显示 5005 端口状态，不启动
"""
import base64
import ctypes
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request

PORT = 5005
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REQUIREMENTS = os.path.join(ROOT, "requirements.txt")
# 本工具历史上用过的端口：arzebra_web / run5001~5004 / v2 / v3
KNOWN_PORTS = tuple(range(5000, PORT + 1))


def _url(port, path):
    return "http://127.0.0.1:%d%s" % (port, path)


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _get_json(port, path, timeout=2):
    try:
        with urllib.request.urlopen(_url(port, path), timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def port_state(port=PORT):
    """端口现状：free=没人监听 / ours=本工具在跑 / other=别的程序占着"""
    import socket
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        return "free"
    d = _get_json(port, "/api/v3/health") or {}
    return "ours" if (d.get("ok") and "iface" in d) else "other"


def port_owner(port=PORT):
    """占用端口的监听进程：[(本地地址, PID)]"""
    try:
        o = subprocess.check_output(["netstat", "-ano", "-p", "tcp"], timeout=10)
    except Exception:
        return []
    out = []
    for ln in o.decode("gbk", errors="replace").splitlines():
        p = ln.split()
        if len(p) >= 5 and p[0].upper() == "TCP" and p[3].upper() == "LISTENING" \
                and p[1].endswith(":%d" % port):
            out.append((p[1], p[4]))
    return out


def _run_ps(script, timeout=20):
    """跑一段 PowerShell。用 -EncodedCommand：中文路径、引号都不用操心转义"""
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        o = subprocess.check_output(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            timeout=timeout, stderr=subprocess.DEVNULL)
    except Exception:
        return ""
    for enc_name in ("utf-8", "gbk"):
        try:
            return o.decode(enc_name)
        except UnicodeDecodeError:
            continue
    return o.decode("utf-8", errors="replace")


def list_stale():
    """命令行里带本工具路径的 python 进程（不含自己）：[(pid, 命令行)]"""
    ps = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n"
          "Get-CimInstance Win32_Process -Filter \"Name LIKE 'python%.exe'\" | "
          "Where-Object { $_.ProcessId -ne " + str(os.getpid()) +
          " -and $_.CommandLine -match 'ar(p)?zebra|run500\\d' } | "
          "ForEach-Object { '{0}|{1}' -f $_.ProcessId, $_.CommandLine }\n")
    out = []
    for ln in _run_ps(ps).splitlines():
        if "|" in ln:
            pid, cmd = ln.split("|", 1)
            if pid.strip().isdigit():
                out.append((int(pid), cmd.strip()))
    return out


def graceful_stop_known():
    """还在跑的本工具实例先走它自己的 /api/stop，让它把 ARP/NDP 恢复完再结束"""
    for port in KNOWN_PORTS:
        st = _get_json(port, "/api/stats", timeout=1)
        if not isinstance(st, dict) or "arp_tx" not in st:
            continue        # 不是本工具的接口，不碰
        for path in ("/api/stop", "/api/v6/stop"):
            req = urllib.request.Request(_url(port, path), data=b"{}", method="POST",
                                         headers={"Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=6).read()
            except Exception:
                pass
        print("  旧实例（端口 %d）已停止，ARP/NDP 已由它自己恢复" % port)


def cleanup_stale():
    """清理本工具的残留实例（多个实例会抢 Npcap 句柄）。返回结束掉的进程数"""
    stale = list_stale()
    if not stale:
        return 0
    print("[i] 发现本工具的残留实例，先让它恢复 ARP 再结束：")
    graceful_stop_known()
    for pid, cmd in stale:
        try:
            os.kill(pid, signal.SIGTERM)      # Windows 下即 TerminateProcess
            print("    已结束 PID %d  %s" % (pid, cmd))
        except Exception as e:
            print("    [!] 结束不了 PID %d：%s" % (pid, e))
    time.sleep(0.5)
    return len(stale)


def ensure_deps():
    """缺 scapy / flask 就按 requirements.txt 装上"""
    need = [m for m in ("scapy", "flask") if importlib.util.find_spec(m) is None]
    if not need:
        return True
    print("[i] 安装缺失的依赖：%s" % ", ".join(need))
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", REQUIREMENTS])
    except Exception as e:
        print("[!] pip 安装出错：%s" % e)
    return all(importlib.util.find_spec(m) is not None for m in ("scapy", "flask"))


def self_elevate(extra):
    """以管理员身份重新启动自己。用户在 UAC 弹窗里点「否」时返回 False"""
    print("[i] 需要管理员权限（Npcap 发包），请在弹窗里点「是」...")
    sys.stdout.flush()
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable,
            '"%s" %s' % (os.path.abspath(__file__), extra), ROOT, 1)
    except Exception:
        return False
    if rc <= 32:
        print("[X] 未获得管理员权限，已取消")
        return False
    return True


def _ask_restart(timeout=5):
    """已在运行时：限时内按 R 重启；超时/其他键 → 不重启（直接开浏览器）"""
    if not sys.stdin.isatty():
        return False
    print("  按 R = 重启并加载新代码    其他键 / %d 秒后 = 直接打开浏览器" % timeout)
    import msvcrt
    end = time.time() + timeout
    while time.time() < end:
        try:
            if msvcrt.kbhit():
                return msvcrt.getch().lower() == b"r"
        except OSError:
            return False
        time.sleep(0.1)
    return False


def _report_other():
    print("[X] 端口 %d 被别的程序占着：" % PORT)
    for addr, pid in port_owner():
        print("    %s    PID %s" % (addr, pid))
    print("    若是本工具卡死的实例，用 START.bat --restart 结束它再启动")


def _passthrough(argv):
    return " ".join(a for a in ("--restart", "--no-browser") if a in argv)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    if "--status" in argv:
        st = port_state()
        print("端口 %d：%s" % (PORT, {"free": "空闲", "ours": "本工具已在运行",
                                     "other": "被其他程序占用"}[st]))
        if st == "other":
            _report_other()
        return 0 if st != "other" else 1

    st = port_state()

    # ---------- 阶段一：未提权 ----------
    if not is_admin():
        extra = _passthrough(argv)
        if st == "ours" and "--restart" not in argv:
            if not _ask_restart():
                import webbrowser
                webbrowser.open(_url(PORT, "/v3"))
                print("[i] 已在运行，已打开浏览器。要重启请用 START.bat --restart")
                return 0
            extra = _passthrough(argv + ["--restart"])
        # --restart 时端口即使被占也继续：占着的可能正是卡死的旧实例，提权后去清理
        if st == "other" and "--restart" not in argv:
            _report_other()
            return 1
        return 0 if self_elevate(extra) else 1

    # ---------- 阶段二：已提权 ----------
    if "--restart" not in argv:
        if st == "ours":
            import webbrowser
            webbrowser.open(_url(PORT, "/v3"))
            print("[i] 已在运行，已打开浏览器")
            return 0
        if st == "other":
            _report_other()
            return 1

    try:
        ctypes.windll.kernel32.SetConsoleTitleW("arpZebra")
    except Exception:
        pass

    try:
        cleanup_stale()
    except Exception as e:
        print("  [!] 残留清理出错（继续启动）：%s" % e)
    if port_state() == "other":       # 清理完还占着 → 是别的程序，不是本工具的残留
        _report_other()
        return 1

    if not ensure_deps():
        print("[X] 依赖装不上，无法启动")
        return 1

    sys.path.insert(0, HERE)
    try:
        import arzebra_v3
    except Exception as e:
        if "pcap" not in str(e).lower():
            raise
        print("[X] 没有可用的 Npcap：")
        print("    %s" % str(e)[:120])
        print("    请安装 https://npcap.com/ ，安装时勾选「WinPcap API-Compatible Mode」")
        return 1

    vargs = [] if "--no-browser" in argv else ["--open-browser"]
    return arzebra_v3.main(vargs)


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(errors="replace")
        except Exception:
            pass
    _rc = main()
    if _rc and sys.stdin.isatty():
        try:
            input("\n按回车退出...")
        except (EOFError, KeyboardInterrupt):
            pass
    sys.exit(_rc)
