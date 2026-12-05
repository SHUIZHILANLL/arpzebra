#!/usr/bin/env python3
"""平台层入口：按系统选择实现。

  Windows  -> plat_win.py    Npcap 设备名 + PowerShell
  Linux    -> plat_linux.py  网卡名 + /proc + iproute2

arzebra_v2 / arzebra_v3 / launch 只 import plat，不直接碰系统专用代码。
两个实现提供同名函数：

  is_admin()                      是否管理员 / root
  list_ifaces()                   [{"npf", "desc", "mac", "ip", "default"}]
                                  npf 是抓包用的网卡标识：Windows 是 NPF 设备名，Linux 是网卡名
  default_gateway(iface)          所选网卡的 IPv4 网关
  default_gateway6(iface)         所选网卡的 IPv6 默认路由下一跳
  my_ipv6(iface)                  (链路本地地址, [全局地址])
  neighbor_mac4(ip, iface)        系统 ARP 表里的 MAC，没有或未解析返回 None
  neighbors4(iface)               [(IP, MAC)]
  neighbors6(iface)               [(IPv6 地址, MAC)]，只含已解析出 MAC 的
  port_owner(port)                监听该端口的 [(本地地址, PID 字符串)]
  proc_cmdline(pid)               进程命令行
  list_stale()                    本工具的其他实例 [(pid, 命令行)]
  terminate(pid)                  结束进程（先 SIGTERM，给对方留恢复时间）
  elevate(argv, cwd=None)         以管理员 / root 重新启动 argv；用户拒绝时返回 False
  ask_restart(timeout)            限时等一个按键，R 返回 True；非控制台直接 False
  set_title(text)                 控制台标题
  can_pip_install()               能否直接往当前解释器里 pip
  admin_hint() / port_hint(port) / start_cmd()   给用户看的提示
  open_browser(url)               开浏览器（Linux 上经 sudo 启动时以原用户身份打开）
  forwarding_off(iface)           内核 IP 转发开着就先关掉，返回原值
  forwarding_restore(saved)       还原
"""
import sys

if sys.platform == "win32":
    import plat_win as _impl
else:
    import plat_linux as _impl

NAME = "win" if sys.platform == "win32" else "linux"

for _name in (
        "is_admin", "list_ifaces", "default_gateway", "default_gateway6", "my_ipv6",
        "neighbor_mac4", "neighbors4", "neighbors6",
        "port_owner", "proc_cmdline", "list_stale", "terminate",
        "elevate", "ask_restart", "set_title", "can_pip_install",
        "admin_hint", "port_hint", "start_cmd", "open_browser",
        "forwarding_off", "forwarding_restore"):
    globals()[_name] = getattr(_impl, _name)
