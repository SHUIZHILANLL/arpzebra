#!/usr/bin/env python3
"""Linux 平台实现：网卡用名字（eth0 / wlan0），信息来自 /proc 和 iproute2。

分两层：
  解析器 parse_*：输入是命令输出或 /proc 文件的文本，纯函数，任何系统上都能测
  其余：真正去读系统，读不到返回空值，不抛异常
"""
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time

# 有 IPv4 但不是上游链路的网卡
SKIP_PREFIX = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "zt", "dummy")
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_NEIGH_RE = re.compile(r"^(\S+) dev (\S+)(.*)$")
_ADDR6_RE = re.compile(r"inet6 ([0-9a-fA-F:]+)/\d+ scope (\w+)(.*)")
_ME_RE = re.compile(r"ar(p)?zebra")


# ---------- 解析器 ----------

def parse_route(text):
    """解析 /proc/net/route：[(网卡, 目的网段, 网关, 掩码, metric)]"""
    rows = []
    for ln in text.splitlines()[1:]:
        p = ln.split()
        if len(p) < 8:
            continue
        dest, gw, mask = _hex4(p[1]), _hex4(p[2]), _hex4(p[7])
        try:
            metric = int(p[6])
        except ValueError:
            continue
        if dest and gw and mask:
            rows.append((p[0], dest, gw, mask, metric))
    return rows


def parse_default_routes(text):
    """从 /proc/net/route 里挑出默认路由，metric 从小到大：[(网卡, 网关)]"""
    rows = [r for r in parse_route(text)
            if r[1] == "0.0.0.0" and r[3] == "0.0.0.0" and r[2] != "0.0.0.0"]
    return [(r[0], r[2]) for r in sorted(rows, key=lambda r: r[4])]


def parse_arp(text):
    """解析 /proc/net/arp：[(IP, MAC, 已解析出 MAC, 网卡)]"""
    rows = []
    for ln in text.splitlines()[1:]:
        p = ln.split()
        if len(p) < 6:
            continue
        try:
            done = bool(int(p[2], 16) & 0x2)      # ATF_COM
        except ValueError:
            done = False
        rows.append((p[0], p[3].lower(), done, p[5]))
    return rows


def parse_neigh6(text):
    """解析 `ip -6 -o neigh show`：[(地址, MAC, 网卡)]，只留带 MAC 的条目"""
    rows = []
    for ln in text.splitlines():
        m = _NEIGH_RE.match(ln.strip())
        if not m:
            continue
        mm = re.search(r"\blladdr (\S+)", m.group(3))
        if mm:
            rows.append((m.group(1).split("%")[0].lower(), mm.group(1).lower(), m.group(2)))
    return rows


def parse_route6_default(text):
    """解析 `ip -6 route show default`：[(网关, 网卡, metric)]，metric 从小到大"""
    rows = []
    for ln in text.splitlines():
        p = ln.split()
        if not p or p[0] != "default":
            continue
        gw = dev = None
        metric = 0
        for i, t in enumerate(p):
            if t == "via" and i + 1 < len(p):
                gw = p[i + 1]
            elif t == "dev" and i + 1 < len(p):
                dev = p[i + 1]
            elif t == "metric" and i + 1 < len(p):
                try:
                    metric = int(p[i + 1])
                except ValueError:
                    pass
        if gw:
            rows.append((gw.split("%")[0].lower(), dev, metric))
    return sorted(rows, key=lambda r: r[2])


def parse_ip6_addr(text):
    """解析 `ip -o -6 addr show dev X`：[(地址, scope, [标志])]"""
    rows = []
    for ln in text.splitlines():
        m = _ADDR6_RE.search(ln)
        if not m:
            continue
        flags = m.group(3).split("\\")[0].split()
        rows.append((m.group(1).lower(), m.group(2), flags))
    return rows


def parse_tcp_listen(text, port):
    """解析 /proc/net/tcp 或 tcp6：监听 port 的 [(本地地址, inode)]"""
    rows = []
    for ln in text.splitlines()[1:]:
        p = ln.split()
        if len(p) < 10 or p[3] != "0A":           # 0A = LISTEN
            continue
        addr, _, porthex = p[1].rpartition(":")
        try:
            if int(porthex, 16) != port:
                continue
        except ValueError:
            continue
        shown = _hex6(addr) if len(addr) == 32 else _hex4(addr)
        if shown:
            rows.append((_show(shown, port), p[9]))
    return rows


def _hex4(h):
    """/proc 里的 IPv4 写法（小端十六进制）→ 点分十进制"""
    try:
        return socket.inet_ntoa(struct.pack("<I", int(h, 16)))
    except Exception:
        return None


def _hex6(h):
    """/proc/net/tcp6 里的 IPv6 写法（每 32 位一个字，字内小端）→ 地址文本"""
    try:
        raw = b"".join(struct.pack("<I", int(h[i:i + 8], 16)) for i in range(0, 32, 8))
        return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        return None


def _show(addr, port):
    return ("[%s]:%d" if ":" in addr else "%s:%d") % (addr, port)


def _valid_mac(mac):
    m = (mac or "").lower().replace("-", ":")
    return bool(_MAC_RE.match(m)) and m not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


# ---------- 读取系统 ----------

def _run(cmd, timeout=6):
    """执行外部命令（列表参数，不经 shell）。失败返回空串"""
    try:
        o = subprocess.check_output(cmd, timeout=timeout, stderr=subprocess.DEVNULL)
        return o.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def _write(path, val):
    try:
        with open(path, "w") as f:
            f.write(str(val))
        return True
    except Exception:
        return False


def _scapy_ifaces():
    """scapy 的网卡表：{名字: NetworkInterface}。失败返回空"""
    try:
        from scapy.config import conf
        return {ni.name: ni for ni in conf.ifaces.values()}
    except Exception:
        return {}


def is_admin():
    return os.geteuid() == 0


def _describe(name):
    """给人看的描述：wlan0  [wireless · driver iwlwifi]"""
    base = "/sys/class/net/%s" % name
    bits = []
    if os.path.exists(os.path.join(base, "wireless")):
        bits.append("wireless")
    m = re.search(r"^DRIVER=(.*)$", _read(os.path.join(base, "device", "uevent")), re.M)
    if m:
        bits.append("driver " + m.group(1).strip())
    return name + ("  [" + " · ".join(bits) + "]" if bits else "")


def _mac(name, ni):
    try:
        from scapy.arch import get_if_hwaddr
        return get_if_hwaddr(name).lower()
    except Exception:
        mac = getattr(ni, "mac", "") or ""
        if isinstance(mac, bytes):
            mac = ":".join("%02x" % b for b in mac)
        return mac.lower()


def list_ifaces():
    """有 IPv4、有 MAC 的实体网卡；default 标出默认路由走的那张"""
    routes = parse_default_routes(_read("/proc/net/route"))
    default_if = routes[0][0] if routes else None
    out = []
    for name, ni in sorted(_scapy_ifaces().items()):
        if name in ("any", "lo") or name.startswith(SKIP_PREFIX):
            continue
        if getattr(getattr(ni, "flags", 0), "LOOPBACK", False):
            continue
        v4 = [a.split("/")[0] for a in ni.ips[4] if not a.startswith("169.254.")]
        if not v4:
            continue
        mac = _mac(name, ni)
        if not _valid_mac(mac):
            continue
        out.append({"npf": name, "desc": _describe(name), "mac": mac, "ip": v4[0],
                    "default": name == default_if})
    return out


def default_gateway(iface=None):
    """IPv4 网关。给了网卡就取这张网卡的，没给就取默认路由那张的"""
    for name, gw in parse_default_routes(_read("/proc/net/route")):
        if not iface or name == iface:
            return gw
    return None


def default_gateway6(iface=None):
    """IPv6 默认路由的下一跳（一般是网关的链路本地地址）"""
    rows = parse_route6_default(_run(["ip", "-6", "route", "show", "default"]))
    if not rows:
        rows = _route6_from_scapy()
    for gw, dev, _metric in rows:
        if not iface or dev == iface:
            return gw
    return None


def _route6_from_scapy():
    """没有 iproute2 时用 scapy 的路由表：[(网关, 网卡, metric)]"""
    try:
        from scapy.config import conf
        conf.route6.resync()
        return [(nh.lower(), dev, metric) for _prefix, plen, nh, dev, _cset, metric
                in conf.route6.routes if plen == 0 and nh != "::"]
    except Exception:
        return []


def my_ipv6(iface):
    """(链路本地地址, [全局地址])。全局地址里稳定的排前面：临时地址会过期"""
    ll, stable, temp = None, [], []
    text = _run(["ip", "-o", "-6", "addr", "show", "dev", iface]) if iface else ""
    for addr, scope, flags in parse_ip6_addr(text):
        if "tentative" in flags or "dadfailed" in flags:
            continue
        if scope == "link" and addr.startswith("fe80"):
            ll = ll or addr
        elif scope == "global" and _is_gua(addr):
            # temporary：隐私扩展的临时地址；deprecated：已不宜再用
            if "temporary" in flags or "deprecated" in flags:
                temp.append(addr)
            else:
                stable.append(addr)
    if not (ll or stable or temp):
        # 没有 iproute2：退回 scapy 的网卡表
        for a in _scapy_ifaces().get(iface).ips[6] if iface in _scapy_ifaces() else []:
            a = a.split("%")[0].lower()
            if a.startswith("fe80"):
                ll = ll or a
            elif _is_gua(a):
                stable.append(a)
    return ll, stable + temp


def _is_gua(addr):
    """2000::/3 内的地址（目前全球单播地址都在这个范围里）"""
    return addr[:1] in ("2", "3")


def neighbors4(iface=None):
    """系统 ARP 表里已解析出 MAC 的条目：[(IP, MAC)]"""
    return [(ip, mac) for ip, mac, done, dev in parse_arp(_read("/proc/net/arp"))
            if done and _valid_mac(mac) and (not iface or dev == iface)]


def neighbor_mac4(ip, iface=None):
    for a, mac in neighbors4(iface):
        if a == ip:
            return mac
    return None


def neighbors6(iface=None):
    """系统邻居表里已解析出 MAC 的 IPv6 邻居：[(地址, MAC)]"""
    return [(addr, mac) for addr, mac, dev in parse_neigh6(_run(["ip", "-6", "-o", "neigh", "show"]))
            if _valid_mac(mac) and (not iface or dev == iface)]


def port_owner(port):
    """监听这个端口的进程：[(本地地址, PID 字符串)]"""
    found = parse_tcp_listen(_read("/proc/net/tcp"), port) + \
        parse_tcp_listen(_read("/proc/net/tcp6"), port)
    pids = _inode_pids({ino for _addr, ino in found})
    return [(addr, str(pids[ino])) for addr, ino in found if pids.get(ino)]


def _inode_pids(inodes):
    """socket inode → pid：遍历 /proc/<pid>/fd 里的 socket:[inode] 链接"""
    want = {"socket:[%s]" % i: i for i in inodes}
    found = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        fd = os.path.join("/proc", name, "fd")
        try:
            links = os.listdir(fd)
        except Exception:
            continue
        for f in links:
            try:
                t = os.readlink(os.path.join(fd, f))
            except Exception:
                continue
            if t in want and want[t] not in found:
                found[want[t]] = int(name)
    return found


def proc_cmdline(pid):
    try:
        with open("/proc/%d/cmdline" % int(pid), "rb") as f:
            return f.read().replace(b"\0", b" ").decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def _netns(pid, proc="/proc"):
    try:
        return os.readlink(os.path.join(proc, str(pid), "ns", "net"))
    except Exception:
        return None


def list_stale(proc="/proc", self_pid=None, parent_pid=None):
    """命令行里带本工具路径的 python 进程（不含自己和父进程）：[(pid, 命令行)]

    只看与本进程同网络命名空间的：容器、测试环境里别的命名空间有同名进程，互不相干。
    父进程要排除——经 sudo 启动时它的命令行里也有本工具的路径。
    proc / self_pid / parent_pid 用来在测试里指向一个假的 /proc
    """
    me = os.getpid() if self_pid is None else self_pid
    mine = _netns(me, proc)
    skip = {me, os.getppid() if parent_pid is None else parent_pid}
    out = []
    for name in os.listdir(proc):
        if not name.isdigit() or int(name) in skip:
            continue
        pid = int(name)
        try:
            with open(os.path.join(proc, str(pid), "cmdline"), "rb") as f:
                argv = [os.fsdecode(a) for a in f.read().split(b"\0") if a]
        except Exception:
            continue
        if not argv or "python" not in os.path.basename(argv[0]).lower():
            continue
        # 只在解释器后面的参数里找本工具：虚拟环境建在仓库里时，解释器自己的路径就带本工具的名字，
        # 按整条命令行找的话，用这个解释器起的任何 python 都会被当成残留实例
        args = " ".join(argv[1:])
        if not _ME_RE.search(args) or _netns(pid, proc) != mine:
            continue
        out.append((pid, ("%s %s" % (argv[0], args))[:200]))
    return out


def _gone(pid):
    """进程已退出，或已成僵尸（没人回收时 /proc 里还会留着）"""
    st = _read("/proc/%d/stat" % pid)
    if not st:
        return True
    return st.rsplit(")", 1)[-1].strip().startswith("Z")


def terminate(pid):
    """先 SIGTERM（服务收到后会自己恢复 ARP 再退出），3 秒内没退再 SIGKILL"""
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        return
    end = time.time() + 3
    while time.time() < end:
        if _gone(pid):
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except Exception:
        pass


# ---------- 启动器用 ----------

def elevate(argv, cwd=None):
    """以 root 身份重新启动 argv（exec，正常情况下不会返回）。cwd：重新启动后的工作目录。
    要在终端里输 sudo 密码，所以没有终端或没有 sudo 时只打印用法，返回 False"""
    if not shutil.which("sudo"):
        print("[X] 找不到 sudo。请以 root 身份运行：su -c './start.sh'")
        return False
    if not sys.stdin.isatty():
        print("[X] 需要 root 权限，且要在终端里输入 sudo 密码。请在终端里运行 ./start.sh")
        return False
    print("[i] 需要 root 权限（收发原始帧），在下面的提示里输入当前用户的密码...")
    sys.stdout.flush()
    try:
        if cwd:
            os.chdir(cwd)
        # -B：不写 .pyc。提权后是 root，往用户自己的仓库目录里写字节码会把那些文件变成 root 所有
        os.execvp("sudo", ["sudo", "--", sys.executable or "python3", "-B"] + list(argv))
    except Exception as e:
        print("[X] 提权失败：%s" % e)
    return False


def ask_restart(timeout=5):
    """限时等一个按键：R 返回 True，其他键 / 超时 / Ctrl+C 返回 False。提示语由调用方打印"""
    if not sys.stdin.isatty():
        return False
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        end = time.time() + timeout
        while True:
            left = end - time.time()
            if left <= 0:
                return False
            if not select.select([fd], [], [], left)[0]:
                continue
            ch = os.read(fd, 1)
            if ch in (b"\x03", b"\x04"):
                return False
            return ch.lower() == b"r"
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def set_title(text):
    try:
        if sys.stdout.isatty():
            sys.stdout.write("\x1b]0;%s\x07" % text)
            sys.stdout.flush()
    except Exception:
        pass


def can_pip_install():
    """在虚拟环境里、且不是 root 时才自动 pip。
    PEP 668 的系统 Python 禁止直接 pip；以 root 装会在用户的目录里留下 root 拥有的文件"""
    return sys.prefix != sys.base_prefix and os.geteuid() != 0


def admin_hint():
    return "运行 ./start.sh（会自动用 sudo 重新启动），或 sudo arpzebra"


def port_hint(port):
    return "ss -ltnp | grep :%d   （要看清别的用户的进程需要 root）" % port


def start_cmd():
    return "./start.sh"


def open_browser(url):
    """桌面环境下开浏览器。

    经 sudo 启动的服务是 root，而图形会话属于原用户：这时以原用户的身份调 xdg-open。
    否则浏览器要么打不开（Chromium 拒绝以 root 运行），要么用的是 root 的配置
    """
    import webbrowser
    user = os.environ.get("SUDO_USER", "")
    if not user or getattr(os, "geteuid", lambda: -1)() != 0:
        return webbrowser.open(url)
    try:
        import pwd
        uid = pwd.getpwnam(user).pw_uid
    except Exception:
        return webbrowser.open(url)
    env = dict(os.environ, HOME=os.path.expanduser("~%s" % user), USER=user, LOGNAME=user,
               XDG_RUNTIME_DIR="/run/user/%d" % uid)
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/%d/bus" % uid)
    for cmd in (["runuser", "-u", user, "--", "xdg-open", url],
                ["sudo", "-u", user, "--", "xdg-open", url]):
        try:
            subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
            return True
        except Exception:
            continue
    return webbrowser.open(url)


# ---------- 内核转发 ----------

def forwarding_off(iface):
    """内核 IP 转发开着时（装了 Docker、开过路由的机器上常见）先关掉它。

    本工具在用户态转发，内核再转一遍会重复发包，还会向目标发 ICMP 重定向把流量指回真网关。
    IPv4 的生效值是 all 与本网卡两者取大，所以两者都要为 0；IPv6 只看本网卡。
    返回原值（结束时交给 forwarding_restore），本来就关着或读不到时返回 None
    """
    if not iface:
        return None
    base4 = "/proc/sys/net/ipv4/conf/%s/forwarding"
    base6 = "/proc/sys/net/ipv6/conf/%s/forwarding"
    saved = {"iface": iface}
    for key, path in (("v4_all", base4 % "all"), ("v4_if", base4 % iface),
                      ("v6_if", base6 % iface)):
        if _read(path).strip() == "1" and _write(path, "0"):
            saved[key] = "1"          # 只记真正关掉的
    return saved if len(saved) > 1 else None


def forwarding_restore(saved):
    """把 forwarding_off 关掉的开关改回原值"""
    if not saved:
        return
    iface = saved.get("iface")
    paths = {"v4_all": "/proc/sys/net/ipv4/conf/all/forwarding",
             "v4_if": "/proc/sys/net/ipv4/conf/%s/forwarding" % iface,
             "v6_if": "/proc/sys/net/ipv6/conf/%s/forwarding" % iface}
    for key, val in saved.items():
        if key in paths and val is not None:
            _write(paths[key], val)
