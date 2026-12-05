#!/usr/bin/env python3
"""Windows 平台实现：抓包用 Npcap 设备名（\\Device\\NPF_{GUID}），路由和邻居表用 PowerShell 查。

PowerShell 启动一次要一秒左右，所以网卡表、默认路由、IPv6 地址合并成一次查询并缓存 60 秒。
"""
import base64
import ctypes
import os
import re
import signal
import subprocess
import sys
import time

# 过滤器驱动层：不是真的网卡
_SKIP = ["LightWeight", "QoS Packet", "Filter Driver-0000", "WFP", "Wi-Fi Direct"]
_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_ME_RE = re.compile(r"ar(p)?zebra|run500\d")

# 一次查询拿全：网卡（索引 ↔ GUID ↔ 别名）、各网卡的 IPv4 / IPv6 默认路由、所有 IPv6 地址
_PS_TABLE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "$a=@{}; "
    "Get-NetAdapter -IncludeHidden | ForEach-Object { "
    "$a[[int]$_.InterfaceIndex]=@{g=$_.InterfaceGuid;n=$_.Name;v4=$null;v6=$null} }; "
    "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
    "Sort-Object RouteMetric,InterfaceMetric | ForEach-Object { "
    "$e=$a[[int]$_.InterfaceIndex]; if($e -and -not $e.v4){$e.v4=$_.NextHop;"
    "$e.m4=[int]$_.RouteMetric+[int]$_.InterfaceMetric} }; "
    "Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | "
    "Sort-Object RouteMetric,InterfaceMetric | ForEach-Object { "
    "$e=$a[[int]$_.InterfaceIndex]; if($e -and -not $e.v6){$e.v6=$_.NextHop} }; "
    "$a.GetEnumerator() | Sort-Object Name | ForEach-Object { "
    "'A|'+$_.Key+'|'+$_.Value.g+'|'+$_.Value.n+'|'+$_.Value.v4+'|'+$_.Value.v6+'|'+$_.Value.m4 }; "
    "Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | "
    "ForEach-Object { '6|'+$_.InterfaceIndex+'|'+$_.IPAddress }"
)


# ---------- 解析器 ----------

def parse_table(text):
    """解析 _PS_TABLE 的输出：({GUID: {"idx", "name", "gw4", "gw6", "m4"}}, [(接口索引, IPv6 地址)])"""
    adapters, addrs = {}, []
    for ln in text.splitlines():
        p = ln.strip().split("|")[:7]
        if p[0] == "A" and len(p) >= 7:
            idx, guid, name, gw4, gw6, m4 = p[1:]
            if idx.strip().isdigit():
                adapters[_guid(guid)] = {
                    "idx": int(idx), "name": name.strip(),
                    "gw4": gw4.strip() if _IPV4_RE.match(gw4.strip()) else None,
                    "gw6": gw6.strip().split("%")[0].lower() or None,
                    "m4": int(m4) if m4.strip().isdigit() else 10 ** 9,
                }
        elif p[0] == "6" and len(p) >= 3 and p[1].strip().isdigit():
            addrs.append((int(p[1]), p[2].strip().split("%")[0].lower()))
    return adapters, addrs


def parse_neigh(text):
    """解析 Get-NetNeighbor 的输出行（地址|MAC|接口索引）：[(地址, MAC, 接口索引)]。
    只留带 MAC 的行；全零（未解析完）的不要"""
    rows = []
    for ln in text.splitlines():
        p = ln.strip().split("|")
        if len(p) < 2:
            continue
        m = _MAC_RE.match(p[1].strip())
        if not m:
            continue
        mac = m.group(0).replace("-", ":").lower()
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        idx = int(p[2]) if len(p) > 2 and p[2].strip().isdigit() else None
        rows.append((p[0].strip().lower(), mac, idx))
    return rows


def parse_netstat(text, port):
    """解析 netstat -ano -p tcp：监听 port 的 [(本地地址, PID)]"""
    out = []
    for ln in text.splitlines():
        p = ln.split()
        if len(p) >= 5 and p[0].upper() == "TCP" and p[3].upper() == "LISTENING" \
                and p[1].endswith(":%d" % port):
            out.append((p[1], p[4]))
    return out


# 命令行开头的解释器：python.exe / pythonw.exe / python3.12.exe，路径可以带引号
_PY_EXE_RE = re.compile(r'^\s*"?.*?pythonw?[\d.]*\.exe"?\s*', re.I)


def parse_stale(text, self_pid):
    """解析 _PS_STALE 的输出行（PID|命令行），去掉自己和解释器路径：[(pid, 命令行)]

    只在解释器后面的参数里认本工具：虚拟环境建在仓库里时，解释器自己的路径就带本工具的名字，
    按整条命令行认的话，用这个解释器起的任何 python 都会被当成残留实例
    """
    out = []
    for ln in text.splitlines():
        if "|" not in ln:
            continue
        pid, cmd = ln.split("|", 1)
        if not pid.strip().isdigit() or int(pid) == self_pid:
            continue
        cmd = _PY_EXE_RE.sub("", cmd.strip(), count=1).strip()
        if _ME_RE.search(cmd):
            out.append((int(pid), cmd))
    return out


def _guid(s):
    return (s or "").strip().strip("{}").lower()


# ---------- 读取系统 ----------

def _ps(cmd, timeout=15):
    """执行 PowerShell（列表参数，不经 shell 拼接）。按 UTF-8 / GBK 依次尝试解码"""
    try:
        o = subprocess.check_output(["powershell", "-NoProfile", "-Command", cmd],
                                    timeout=timeout, stderr=subprocess.DEVNULL)
    except Exception:
        return ""
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return o.decode(enc).strip()
        except UnicodeDecodeError:
            continue
    return ""


def _run_ps(script, timeout=20):
    """跑一段较长的 PowerShell。用 -EncodedCommand：中文路径、引号都不用操心转义"""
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


_TABLE = {"t": 0, "ok": False, "by_guid": {}, "by_idx": {}, "v6": {}}


def _table():
    """网卡表缓存：查成功缓存 60 秒，查失败 10 秒后再试"""
    now = time.time()
    ttl = 60 if _TABLE["ok"] else 10
    if _TABLE["t"] and now - _TABLE["t"] < ttl:
        return _TABLE
    by_guid, addrs = parse_table(_ps(_PS_TABLE, 20))
    v6 = {}
    for idx, addr in addrs:
        v6.setdefault(idx, []).append(addr)
    _TABLE.update({"t": now, "ok": bool(by_guid), "by_guid": by_guid,
                   "by_idx": {a["idx"]: a for a in by_guid.values()}, "v6": v6})
    return _TABLE


def _entry(npf, tb=None):
    """NPF 设备名 → 网卡表里的条目"""
    if not npf:
        return None
    return (tb or _table())["by_guid"].get(_guid(npf.rsplit("NPF_", 1)[-1]))


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _best_default(tb):
    """默认路由 metric 最低的网卡（自动选网卡时优先选它）。没有返回 None"""
    cands = [a for a in tb["by_guid"].values() if a["gw4"]]
    return min(cands, key=lambda a: a["m4"]) if cands else None


def list_ifaces():
    """有 IPv4 的实体网卡；default 标出默认路由最优的那张"""
    from scapy.arch.windows import get_windows_if_list
    out = []
    try:
        tb = _table()
        best = _best_default(tb)
        for i in get_windows_if_list():
            g, d = i.get("guid", ""), i.get("description", "")
            mac, ips = i.get("mac", ""), i.get("ips", [])
            if not g or not mac:
                continue
            if any(x in d for x in _SKIP):
                continue
            v4 = [x for x in ips if ":" not in x and not x.startswith("169.254")]
            if not v4:
                continue
            e = tb["by_guid"].get(_guid(g))
            out.append({"npf": "\\Device\\NPF_%s" % g, "desc": d, "mac": mac, "ip": v4[0],
                        "default": bool(e and e is best)})
    except Exception:
        pass
    return out


def _gw_by_alias(alias):
    """退路：按网卡别名问网关（PowerShell 网卡表查不出来时用，对应旧版写死 WLAN 的做法）"""
    out = _ps("(Get-NetIPConfiguration -InterfaceAlias '%s' -ErrorAction SilentlyContinue)."
              "IPv4DefaultGateway.NextHop" % alias)
    for ln in out.splitlines():
        ln = ln.strip()
        if _IPV4_RE.match(ln):
            return ln
    return None


def default_gateway(npf=None):
    """IPv4 网关：所选网卡（NPF 设备名）的；没给网卡就取默认路由那张的"""
    tb = _table()
    e = _entry(npf, tb) if npf else None
    if e:
        return e["gw4"]
    if npf or not tb["by_guid"]:
        # 这张网卡不在表里：退回按别名查
        return _gw_by_alias("WLAN") or _gw_by_alias("Wi-Fi")
    best = _best_default(tb)
    return best["gw4"] if best else None


def default_gateway6(npf=None):
    """IPv6 默认路由的下一跳（一般是网关的链路本地地址）"""
    e = _entry(npf) if npf else None
    return e["gw6"] if e else None


def my_ipv6(npf):
    """(链路本地地址, [全局地址])"""
    e = _entry(npf)
    if not e:
        return None, []
    ll, guas = None, []
    for a in _table()["v6"].get(e["idx"], []):
        if a.startswith("fe80"):
            ll = ll or a
        elif a[:1] in ("2", "3"):
            guas.append(a)
    return ll, guas


def _neigh(family, npf):
    """系统邻居表：[(地址, MAC)]。给了网卡就只看这张网卡的"""
    e = _entry(npf)
    flt = " -InterfaceIndex %d" % e["idx"] if e else ""
    out = _ps("Get-NetNeighbor -AddressFamily %s%s -ErrorAction SilentlyContinue | "
              "ForEach-Object { '{0}|{1}|{2}' -f $_.IPAddress,$_.LinkLayerAddress,$_.InterfaceIndex }"
              % (family, flt))
    rows = parse_neigh(out)
    if e:
        return [(a, m) for a, m, idx in rows if idx == e["idx"]]
    return [(a, m) for a, m, _idx in rows]


def neighbors4(npf=None):
    return _neigh("IPv4", npf)


def neighbors6(npf=None):
    return _neigh("IPv6", npf)


def neighbor_mac4(ip, npf=None):
    """系统 ARP 表里这个 IP 的 MAC（单条查询，比起一整张表快）。没有或未解析返回 None"""
    if not _IPV4_RE.match(ip or ""):
        return None
    e = _entry(npf)
    flt = " -InterfaceIndex %d" % e["idx"] if e else ""
    out = _ps("(Get-NetNeighbor -AddressFamily IPv4 -IPAddress %s%s -ErrorAction SilentlyContinue)."
              "LinkLayerAddress" % (ip, flt), 8)
    m = _MAC_RE.search(out)
    mac = m.group(0).replace("-", ":").lower() if m else None
    return mac if mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") else None


def port_owner(port):
    """占用端口的监听进程：[(本地地址, PID)]"""
    try:
        o = subprocess.check_output(["netstat", "-ano", "-p", "tcp"], timeout=10)
    except Exception:
        return []
    return parse_netstat(o.decode("gbk", errors="replace"), port)


def proc_cmdline(pid):
    try:
        return _run_ps("[Console]::OutputEncoding=[Text.Encoding]::UTF8\n"
                       "(Get-CimInstance Win32_Process -Filter 'ProcessId = %d').CommandLine\n"
                       % int(pid)).strip()
    except Exception:
        return ""


# PowerShell 里的 -match 只是粗筛（看的是整条命令行），认不认实例由 parse_stale 决定
_PS_STALE = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n"
             "Get-CimInstance Win32_Process -Filter \"Name LIKE 'python%%.exe'\" | "
             "Where-Object { $_.ProcessId -ne %d -and $_.CommandLine -match 'ar(p)?zebra|run500\\d' } | "
             "ForEach-Object { '{0}|{1}' -f $_.ProcessId, $_.CommandLine }\n")


def list_stale():
    """命令行里带本工具路径的 python 进程（不含自己）：[(pid, 命令行)]"""
    return parse_stale(_run_ps(_PS_STALE % os.getpid()), os.getpid())


def terminate(pid):
    """结束进程（Windows 下 SIGTERM 即 TerminateProcess，立即生效）"""
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass


# ---------- 启动器用 ----------

def elevate(argv, cwd=None):
    """以管理员身份重新启动 argv（argv[0] 是脚本路径）。用户在 UAC 弹窗里点「否」时返回 False"""
    print("[i] 需要管理员权限（Npcap 发包），请在弹窗里点「是」...")
    sys.stdout.flush()
    try:
        fn = ctypes.windll.shell32.ShellExecuteW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                       ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
        fn.restype = ctypes.c_void_p
        rc = int(fn(None, "runas", sys.executable,
                    '"%s" %s' % (argv[0], " ".join(argv[1:])), cwd or os.getcwd(), 1) or 0)
    except Exception:
        return False
    if rc <= 32:
        print("[X] 未获得管理员权限，已取消")
        return False
    return True


def ask_restart(timeout=5):
    """限时等一个按键：R 返回 True，其他键 / 超时返回 False。提示语由调用方打印"""
    if not sys.stdin.isatty():
        return False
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


def set_title(text):
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(text)
    except Exception:
        pass


def can_pip_install():
    return True


def admin_hint():
    return "直接双击 START.bat，或右键 PowerShell -> 以管理员身份运行"


def port_hint(port):
    return "netstat -ano | findstr :%d" % port


def start_cmd():
    return "START.bat"


def open_browser(url):
    try:
        import webbrowser
        return webbrowser.open(url)
    except Exception:
        return False


# ---------- 内核转发 ----------
# Windows 这边不做处理：用户态转发在实测中够用，系统自带的路由（ICS）很少与本工具同时开

def forwarding_off(iface):
    return None


def forwarding_restore(saved):
    pass
