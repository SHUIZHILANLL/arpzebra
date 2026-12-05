#!/usr/bin/env python3
"""
arpZebra 一键启动器（Windows 由 START.bat 调用，Linux 由 start.sh 调用）

流程：
  1. 5005 端口上已经是本工具在跑？→ 直接开浏览器（不需要管理员 / root）
  2. 不是管理员 → 自动申请（Windows 弹 UAC；Linux 用 sudo 重新启动自己）
  3. 清理本工具的残留实例：先让它自己恢复 ARP，再结束进程
     （只动命令行里带本工具路径的 python，不碰其他 python）
  4. 缺依赖 → 装上（Linux 上只在虚拟环境里、且不是 root 时才自动装）；
     Linux 上还要有 libpcap（系统库，装不了，缺了就提示用 apt 装）
  5. 启动 Web UI，就绪后自动开浏览器；Ctrl+C / 关终端 / kill 自动恢复 ARP/NDP

参数（会原样传给提权后的进程）：
  --restart      已在运行也重启（加载新代码）
  --no-browser   不自动打开浏览器
  --status       只显示 5005 端口状态，不启动

系统相关的部分（端口占用者、残留进程、提权、读单键、开浏览器）都在 plat 模块里
"""
import importlib.util
import json
import os
import subprocess
import sys
import time
import urllib.request

import plat

PORT = 5005
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REQUIREMENTS = os.path.join(ROOT, "requirements.txt")
# 本工具历史上用过的端口：arzebra_web / run5001~5004 / v2 / v3
KNOWN_PORTS = tuple(range(5000, PORT + 1))


def _url(port, path):
    return "http://127.0.0.1:%d%s" % (port, path)


def is_admin():
    return plat.is_admin()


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
    """占用端口的监听进程：[(本地地址, PID 字符串)]"""
    return plat.port_owner(port)


def list_stale():
    """本工具的其他实例（命令行里带本工具路径的 python）：[(pid, 命令行)]"""
    return plat.list_stale()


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
    """清理本工具的残留实例（多个实例会抢抓包句柄）。返回结束掉的进程数"""
    stale = list_stale()
    if not stale:
        return 0
    print("[i] 发现本工具的残留实例，先让它恢复 ARP 再结束：")
    graceful_stop_known()
    for pid, cmd in stale:
        try:
            plat.terminate(pid)
            print("    已结束 PID %d  %s" % (pid, cmd))
        except Exception as e:
            print("    [!] 结束不了 PID %d：%s" % (pid, e))
    time.sleep(0.5)
    return len(stale)


def _libpcap_ok():
    """Linux 上 scapy 用 libpcap 编译嗅探的过滤式，没有它嗅探线程一起来就报错。
    scapy 自己找不到它时只打一行警告、照样能导入，所以这里单独查（查法与 scapy 一致）"""
    if plat.NAME != "linux":
        return True
    try:
        import ctypes
        import ctypes.util
        name = ctypes.util.find_library("pcap")
        if name:
            ctypes.CDLL(name)
            return True
    except Exception:
        pass
    print("[X] 缺少 libpcap：嗅探要靠它编译过滤式")
    print("    Debian / Ubuntu：sudo apt install libpcap0.8")
    return False


def ensure_deps():
    """缺 scapy / flask 就装上。装不上或不该装（见 plat.can_pip_install）返回 False"""
    need = [m for m in ("scapy", "flask") if importlib.util.find_spec(m) is None]
    if not need:
        return _libpcap_ok()
    if not plat.can_pip_install():
        print("[X] 缺少依赖：%s" % ", ".join(need))
        print("    不要用 sudo 重跑。直接运行 %s，它会在虚拟环境里补装依赖" % plat.start_cmd())
        return False
    print("[i] 安装缺失的依赖：%s" % ", ".join(need))
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", REQUIREMENTS])
    except Exception as e:
        print("[!] pip 安装出错：%s" % e)
    return all(importlib.util.find_spec(m) is not None for m in ("scapy", "flask")) and _libpcap_ok()


def self_elevate(flags):
    """以管理员 / root 身份带着 flags 重新启动自己。用户拒绝时返回 False"""
    return plat.elevate([os.path.abspath(__file__)] + list(flags), ROOT)


def _ask_restart(timeout=5):
    """已在运行时：限时内按 R 重启；超时/其他键 → 不重启（直接开浏览器）"""
    if not sys.stdin.isatty():
        return False
    print("  按 R = 重启并加载新代码    其他键 / %d 秒后 = %s" % (
        timeout, "不重启" if _headless() else "直接打开浏览器"))
    try:
        return plat.ask_restart(timeout)
    except KeyboardInterrupt:
        raise
    except Exception:
        return False


def _report_other():
    print("[X] 端口 %d 被别的程序占着：" % PORT)
    for addr, pid in port_owner():
        cmd = plat.proc_cmdline(pid)
        print("    %s    PID %s    %s" % (addr, pid, cmd[:90]))
    print("    若是本工具卡死的实例，用 %s --restart 结束它再启动" % plat.start_cmd())


def _passthrough(argv):
    return [a for a in ("--restart", "--no-browser") if a in argv]


def _headless():
    """没有图形界面（SSH、容器、WSL 无桌面）：不开浏览器，提示用端口转发"""
    return plat.NAME == "linux" and not (os.environ.get("DISPLAY")
                                          or os.environ.get("WAYLAND_DISPLAY"))


def _headless_hint():
    print("[i] 没有图形界面，不自动开浏览器。在本机打开 http://127.0.0.1:%d/v3 ；" % PORT)
    print("    远程机器用 SSH 端口转发：ssh -L %d:127.0.0.1:%d 用户@这台机器" % (PORT, PORT))


def _open_browser():
    """开浏览器；没有图形界面时只给访问提示"""
    if _headless():
        _headless_hint()
        return
    try:
        plat.open_browser(_url(PORT, "/v3"))
    except Exception:
        pass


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
        flags = _passthrough(argv)
        if st == "ours" and "--restart" not in argv:
            if not _ask_restart():
                _open_browser()
                print("[i] 已在运行%s。要重启请用 %s --restart"
                      % ("，已打开浏览器" if not _headless() else "", plat.start_cmd()))
                return 0
            flags = _passthrough(argv + ["--restart"])
        # --restart 时端口即使被占也继续：占着的可能正是卡死的旧实例，提权后去清理
        if st == "other" and "--restart" not in argv:
            _report_other()
            return 1
        return 0 if self_elevate(flags) else 1

    # ---------- 阶段二：已提权 ----------
    if "--restart" not in argv:
        if st == "ours":
            _open_browser()
            print("[i] 已在运行，已打开浏览器" if not _headless() else "[i] 已在运行")
            return 0
        if st == "other":
            _report_other()
            return 1

    try:
        plat.set_title("arpZebra")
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
        if "pcap" in str(e).lower():
            print("[X] 没有可用的 Npcap：")
            print("    %s" % str(e)[:120])
            print("    请安装 https://npcap.com/ ，安装时勾选「WinPcap API-Compatible Mode」")
            return 1
        if plat.NAME == "linux":
            print("[X] 载入服务出错：%s" % str(e)[:160])
            print("    缺依赖的话，不要用 sudo，直接重跑 ./start.sh（会在虚拟环境里补装）")
            return 1
        raise

    if _headless():
        _headless_hint()
    vargs = [] if "--no-browser" in argv or _headless() else ["--open-browser"]
    return arzebra_v3.main(vargs)


def _entry():
    """命令行入口。在「按 R」的提示上按了 Ctrl+C：换行后以 130 退出，不打印调用栈"""
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(errors="replace")
        except Exception:
            pass
    try:
        rc = main()
    except KeyboardInterrupt:
        print()
        rc = 130
    if rc and rc != 130 and sys.stdin.isatty():
        try:
            input("\n按回车退出...")
        except (EOFError, KeyboardInterrupt):
            pass
    return rc


if __name__ == "__main__":
    sys.exit(_entry())
