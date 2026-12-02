# arpZebra

> Windows 下的 ARP + DNS 欺骗工具集，带 Web UI 和实时流量统计。
> 仅用于**自己拥有或获得明确授权**的网络环境。

---

## 这是什么

一套完整的 ARP 中间人（MITM）工具，用于在局域网内研究 ARP 协议、演示中间人攻击原理。

核心能力：

- **ARP 抢答** — 监听目标的 ARP 请求，抢在网关前回复
- **高频压制** — 每 0.3 秒推送伪造 ARP，压制网关的 gratuitous ARP
- **流量转发** — 双向转发，目标网络不中断（无感）
- **DNS 捕获** — 记录目标访问的每一个域名
- **DNS 伪造** — 把指定域名解析到任意 IP
- **自动发现** — 定时轮询已知 IP，设备一上线自动出现

---

## 环境要求

| 项 | 要求 |
|---|---|
| 系统 | Windows 10/11 |
| Python | 3.10+ |
| 抓包驱动 | [Npcap](https://npcap.com/)（安装时**必须**勾选 WinPcap API 兼容模式） |
| 权限 | 管理员（Npcap 需要） |

```powershell
pip install scapy flask rich
```

---

## 快速开始

### 1. 启动 Web UI（管理员 PowerShell）

```powershell
python arpzebra/arzebra_v3.py
```

浏览器打开

```
http://127.0.0.1:5005/v3
```

### 2. 界面操作

```
① 顶部网卡下拉框 → 选中你的网卡（自动优先选 192.168./172.20. 开头的）
② 输入目标 IP → 「探测」→ 确认拿到真实 MAC
③ 「◉ 自动发现」→ 每 15 秒自动跟踪这个 IP
④ 设备列表点目标行 → 高亮选中
⑤ 「▶ 开始欺骗」
⑥ 目标设备刷视频 → 右侧捕获包数开始上涨
⑦ 「■ 停止」→ ARP 表自动恢复
```

### 3. 命令行版本（无 UI）

```powershell
# 一次性欺骗（最简单）
python arpzebra/test_spoof.py 192.168.1.100 30

# 高频压制模式（主力）
python arpzebra/arp_flood.py 192.168.1.100 120

# 只诊断，不攻击（看 ARP 竞争情况）
python arpzebra/arp_diag.py 192.168.1.100 60

# 探测单 IP 的真实 MAC
python arpzebra/arp_probe.py 192.168.1.100

# 被动监听（发现局域网设备）
python arpzebra/arp_live.py 30
```

---

## 工具清单

| 文件 | 用途 | 备注 |
|---|---|---|
| `arzebra_v3.py` | **Web UI 前端**（推荐） | 复用 v2 后端 |
| `arzebra_v2.py` | Web UI 后端 + API | Flask，端口自定 |
| `arp_flood.py` | 高频压制 + 抢答 | **主力攻击脚本** |
| `arp_diag.py` | 全过程诊断 | 记录每个 ARP 包，判断竞争 |
| `arp_race.py` | 抢答模式 | 只在目标请求时回复 |
| `arp_probe.py` | 单 IP 探测 | 验证二层可达 |
| `arp_live.py` | 实时 ARP 监听 | 发现设备 |
| `arp_watch.py` | 被动监听（简化版） | |
| `arp_scan_multi.py` | 多响应扫描 | 尝试绕开网关代答 |
| `scan_real.py` | 扫描并过滤网关代答 | |
| `test_spoof.py` | 最简单的欺骗测试 | 脚本化验证 |
| `arzebra_win.py` | 命令行 CLI（带 TUI） | rich 界面 |
| `arzebra.py` | Linux 版 | 虚拟机内使用 |

---

## 关键原理

### ARP 欺骗的两种模式

**推送模式（被动）**

```
每 N 秒主动告诉目标：网关的 MAC 是我
```

问题：现代 Android 会忽略"不请自来"的 ARP 回应。

**抢答模式（主动）**

```
监听目标的 ARP 请求（"谁是网关？"）
抢在真网关前回复（"我是网关，MAC 是我"）
```

优势：目标正在等答案，谁先回信谁被采信。

本项目的 `arp_flood.py` 是**两者结合**：高频推送压制网关 + 抢答响应目标请求。

### 数据必须转发

欺骗成功后，目标的流量会发到你这里。如果不转发，目标会立刻断网。

```python
# 目标 → 网关
if pkt[IP].src == TARGET:
    sendp(Ether(src=mymac, dst=gwmac) / pkt[IP], iface=iface)
# 网关 → 目标
elif pkt[IP].dst == TARGET:
    sendp(Ether(src=mymac, dst=tmac) / pkt[IP], iface=iface)
```

### 必须过滤自己的伪造包

否则设备列表会被污染（我们发出的伪造 ARP 会被自己的监听当成真实设备）：

```python
# 源 MAC 是本机但源 IP 不是本机 → 是自己发的伪造包
if mac.lower() == my_mac.lower():
    return False
# MAC 是网关但 IP 不是网关 → 网关代答的假数据
if mac.lower() == gw_mac.lower() and ip != gateway:
    return False
```

---

## 实测数据（校园网环境）

| 场景 | 结果 |
|---|---|
| 手机刷 B 站 90 秒 | 捕获 **2207 包** / 转发 2206 / DNS **297 条** |
| 手机刷视频 30 秒 | 捕获 934 包 / DNS 40 条 |
| 手机待机 90 秒 | 0 包（目标无流量） |

抓到的典型域名：

```
mall.bilibili.com
upos-sz-estgoss.bilivideo.com
dataflow.biliapi.com
connectivitycheck.vivo.com.cn
```

**详见 [docs/实验记录.md](docs/实验记录.md)** —— 包含 6 个假设的完整排查过程。

---

## 常见问题

### 扫描不到设备

企业级 AP 的 Proxy ARP 会对所有 IP 代答，扫描结果全是网关 MAC。

**解决**：用单播探测（`arp_probe.py`）给具体 IP，能拿到真实 MAC。

### 探测超时但设备在线

监听线程和探测抢 Npcap 句柄。Realtek 网卡驱动不支持同一进程同时持续抓包和主动发包。

**解决**：探测前暂停监听（代码里已实现 `pause_watch`）。

### 欺骗成功但没有流量

三种可能：
1. 目标没有实际网络活动（让它刷视频）
2. 目标流量走 IPv6（ARP 只管 IPv4）
3. AP 开启了客户端隔离（禁止客户端间单播）

### 网关一直在夺回 ARP 表

网关会周期性发送 gratuitous ARP 宣告自己。

**解决**：提高推送频率（`arp_flood.py` 用 0.3 秒间隔），并监听网关宣告后立即反击。

---

## 已知限制

| 限制 | 说明 |
|---|---|
| **只影响 IPv4** | IPv6 用 NDP，需要另外实现 |
| **无法跨 AP** | 不同 AP 的广播域隔离 |
| **客户端隔离无效** | AP 禁止客户端间单播时，数据层被断 |
| **Android ARP 防护** | 部分系统会校验冲突的 ARP 回复 |
| **扫描被网关污染** | Proxy ARP 环境无法全段扫描 |

---

## 目录结构

```
arpzebra/
├── arpzebra/              # 所有 Python 脚本
│   ├── arzebra_v2.py      # Web 后端
│   ├── arzebra_v3.py      # Web 前端（推荐入口）
│   ├── arp_flood.py       # 主力攻击
│   ├── arp_diag.py        # 诊断
│   └── ...
├── config/
│   └── clash-tokyo.example.yaml   # 代理配置模板（脱敏）
├── docs/
│   └── 实验记录.md        # 完整实验记录
├── .gitignore
├── requirements.txt
└── README.md
```

---

## 免责声明

本工具仅用于**自己拥有**或**获得明确书面授权**的网络。

未经授权对他人网络实施 ARP 欺骗可能构成：

- 《刑法》第 285 条：非法侵入计算机信息系统罪
- 《治安管理处罚法》第 29 条：干扰他人网络正常功能

**ARP 欺骗会在交换机/AP 日志中留下记录**，定位到具体设备通常只需几分钟。

请只在以下场景使用：

- 自己的实验室/家庭网络
- 明确的渗透测试授权范围
- CTF / 安全课程实验环境
- 虚拟环境（mininet / GNS3）
