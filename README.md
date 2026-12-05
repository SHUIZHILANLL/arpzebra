# arpZebra

> Windows 下的 ARP / NDP + DNS 欺骗工具集，带 Web UI、一键启动和实时流量统计。
> 仅用于**自己拥有或获得明确授权**的网络环境。

---

## 这是什么

一套完整的二层中间人（MITM）工具，用于在局域网内研究 ARP / NDP 协议、演示中间人攻击原理。

核心能力：

- **一键启动** — 双击 `START.bat`：自动提权、清理残留实例、装依赖、开浏览器
- **ARP 欺骗** — 抢答目标的 ARP 请求，并持续推送伪造 ARP
- **IPv6 (NDP) 欺骗** — RA + NA，双向转发，与 IPv4 共用同一套 DNS 规则
- **流量转发** — 双向转发，目标网络不中断
- **DNS 捕获 / 伪造** — 记录目标访问的每一个域名，把指定域名解析到任意 IP
- **劫持服务器** — 假页面 / 302 跳转 / 反向代理（仅 HTTP）
- **设备发现** — 被动监听、主动扫描、每 15 秒轮询已知 IP
- **退出自动恢复** — `Ctrl+C` 或直接关窗口，都会把目标的 ARP / NDP 改回去

---

## 环境要求

| 项 | 要求 |
|---|---|
| 系统 | Windows 10 / 11 |
| Python | 3.10+（`START.bat` 会自己找，自动跳过微软商店的占位程序） |
| 抓包驱动 | [Npcap](https://npcap.com/)（安装时**必须**勾选 WinPcap API 兼容模式） |
| 权限 | 管理员（Npcap 需要） |
| 依赖 | `pip install -r requirements.txt`（scapy、flask、rich；一键启动会自动装） |

---

## 快速开始

### 1. 一键启动（推荐）

双击 `START.bat`。它会自动：申请管理员权限 → 结束本工具的残留实例 → 装缺失依赖 → 启动 → 打开浏览器。

| 情况 | 行为 |
|---|---|
| 已在运行 | 5 秒内按 `R` 重启（加载新代码），否则直接打开浏览器 |
| 有残留旧进程 | 先让它自己恢复 ARP，再结束进程（只动本工具的 python，不碰其他 python） |
| `Ctrl+C` 或直接关窗口 | 自动恢复目标的 ARP / NDP |
| 端口 5005 被占 | 列出占用进程的 PID，不启动 |

命令行参数：`START.bat --restart`（已在运行也重启）· `--no-browser`（不开浏览器）· `--status`（只看端口状态）

### 2. 手动启动（管理员 PowerShell）

```powershell
python arpzebra/arzebra_v3.py
```

浏览器打开

```
http://127.0.0.1:5005/v3
```

### 3. 界面操作

```
① 顶部网卡下拉框 → 选中你的网卡（自动优先选 192.168. / 172.20. 开头的）
② 输入目标 IP →「探测」→ 确认拿到真实 MAC（或开「自动发现」，从列表里点选）
③ 协议：IPv4 (ARP) / IPv6 (NDP) / 双栈
④「▶ 开始欺骗」
⑤ 可选：DNS 规则 →「应用规则」；劫持服务器 → 选模式 →「启动服务器」
⑥ 目标设备产生流量 → 右侧「捕获包」开始上涨
⑦「■ 停止」→ ARP / NDP 自动恢复
```

### 4. 命令行脚本（无 UI）

```powershell
# 高频压制模式（主力）
python arpzebra/arp_flood.py 192.168.1.100 120

# 只抢答目标的 ARP 请求
python arpzebra/arp_race.py 192.168.1.100 60

# 最简单的欺骗测试
python arpzebra/test_spoof.py 192.168.1.100 30

# 只诊断，不攻击（看 ARP 竞争情况）
python arpzebra/arp_diag.py 192.168.1.100 60

# 探测单 IP 的真实 MAC
python arpzebra/arp_probe.py 192.168.1.100

# 被动监听（发现局域网设备）
python arpzebra/arp_live.py 30

# IPv6 NDP 欺骗（独立版，功能已并入 Web UI）
python arpzebra/ndp_spoof.py 60
```

---

## 工具清单

| 文件 | 用途 | 备注 |
|---|---|---|
| `START.bat` + `arpzebra/launch.py` | **一键启动器** | 推荐入口 |
| `arpzebra/arzebra_v3.py` | Web UI 前端（端口 5005） | 推荐入口 |
| `arpzebra/arzebra_v2.py` | Web 后端 + 全部 API（含 IPv6 模块、劫持服务器） | v3 复用它 |
| `arpzebra/arzebra_web.py` | 早期 Web UI（端口 5000） | 旧版 |
| `arpzebra/arp_flood.py` | 高频压制 + 抢答 + 转发 | **主力攻击脚本** |
| `arpzebra/arp_race.py` | 只在目标请求时抢答 | |
| `arpzebra/test_spoof.py` | 最简单的欺骗测试 | 脚本化验证 |
| `arpzebra/arp_diag.py` | 全过程诊断 | 记录每个 ARP 包，判断竞争 |
| `arpzebra/arp_probe.py` | 单 IP 探测 | 看回复的 MAC 是谁的 |
| `arpzebra/arp_live.py` / `arp_watch.py` | 被动监听 | 发现设备 |
| `arpzebra/arp_scan_multi.py` / `scan_real.py` / `scan_seg.py` | 扫描 | 过滤网关代答 |
| `arpzebra/ndp_spoof.py` | IPv6 NDP 欺骗（RA + NA + 双向转发） | 独立版 |
| `arpzebra/ra_kill.py` | 发 `lifetime=0` 的 RA，让目标降级到 IPv4 | 广播，影响整个广播域 |
| `arpzebra/diag_raw.py` | 纯监听统计，不欺骗 | 判断目标的帧在不在网卡上 |
| `arpzebra/arzebra_win.py` | 命令行 CLI（rich 界面） | |
| `arpzebra/arzebra.py` | Linux 版 | 虚拟机内使用 |
| `fake_server.py` | 独立的劫持服务器 | 功能已并入 Web UI |

---

## 关键原理

### ARP 欺骗的两种模式

**推送模式（主动）**：每 N 秒告诉目标「网关的 MAC 是我」。问题：现代 Android 可能忽略不请自来的 ARP 回应。

**抢答模式（被动）**：监听目标的 ARP 请求（「谁是网关？」），抢在真网关前回复。优势：目标正在等答案，谁先回信谁被采信。

Web UI 两个都做：持续推送 + 监听目标请求。`arp_flood.py` 是高频版本（每 0.3 秒）。

### IPv6：NDP 欺骗

```
RA（高优先级）   → 让目标把本机当成 IPv6 默认路由，上行经过本机
NA 抢答          → 目标问「网关的链路本地地址在哪儿」时抢先回答
主动 NA 投毒     → 告诉网关「目标的 IPv6 地址在本机这里」，下行也经过本机
```

已知目标 MAC 时 RA 改为**单播**，只影响目标这一台。停止时发 `lifetime=0` 的 RA 撤销假路由，并发「纠正 NA」把网关里的记录改回去。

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

否则设备列表会被污染（自己发出的伪造 ARP 会被监听当成真实设备），解析目标 MAC 时还会把自己的伪造应答当成答案：

```python
# 源 MAC 是本机 → 是自己发的伪造包
if mac.lower() == my_mac.lower():
    return False
# MAC 是网关但 IP 不是网关 → 网关代答的假数据
if mac.lower() == gw_mac.lower() and ip != gateway:
    return False
```

### 退出必须恢复

停止时要把目标和网关两边的表都改回真实 MAC。`Ctrl+C`、`Ctrl+Break`、直接点 X 关窗口三条路径都会恢复；关窗口时系统只给约 5 秒，所以走的是无等待的快速恢复。

---

## 实测数据（校园网环境）

| 场景 | 结果 |
|---|---|
| 手机刷 B 站 90 秒 | 捕获 **2207 包** / 转发 2206 / DNS **297 条** |
| 手机刷视频 30 秒 | 捕获 934 包 / DNS 40 条 |
| 手机待机 90 秒 | 0 包（目标无流量） |
| 双栈 + 全劫持 + 假页面 | DNS 伪造 1179 条，手机经 IPv4 取到假页面；IPv6 上行 931 包 |

抓到的典型域名：

```
mall.bilibili.com
upos-sz-estgoss.bilivideo.com
dataflow.biliapi.com
connectivitycheck.vivo.com.cn
```

**实验过程与排查记录：**
- [docs/实验记录.md](docs/实验记录.md) — 11-26 ~ 12-02，6 个假设的完整排查
- [docs/技术总结.md](docs/技术总结.md) — 项目现状、已知问题、待办

---

## 常见问题

### 扫描不到设备

企业级 AP 的 Proxy ARP 会对所有 IP 代答，扫描结果全是网关 MAC。

**解决**：用单 IP 探测（`arp_probe.py` 或界面里的「探测」）。

### 探测超时但设备在线

监听线程和探测会抢 Npcap 句柄。

**解决**：代码里已在探测前暂停监听。

### 欺骗成功但没有流量

三种可能：

1. 目标没有实际网络活动（让它刷视频）
2. 目标流量走 IPv6，而只开了 IPv4 模式 → 试「双栈」
3. AP 开启了客户端隔离（禁止客户端间单播）

### 假页面打不开

先看「劫持服务器」面板的请求日志：

| 现象 | 原因 | 解决 |
|---|---|---|
| 日志里**没有**手机的请求 | DNS 应答没被采用：浏览器/系统有旧缓存、手机开了私人 DNS（DoT）/ DoH | 换一个从没访问过的**纯 HTTP** 域名；开关一次飞行模式 |
| 日志里**有**请求但浏览器空白 | 本机 → 手机方向不通 | 同「欺骗成功但没有流量」 |
| 打开的是 HTTPS 网站 | 证书校验，劫持不到内容 | 只会报错，属正常 |
| 有的应用正常、有的被劫持 | 全劫持（`.*`）会连带劫持系统的联网检测：`connectivitycheck…/generate_204` 本该返回 204，却拿到了 200 的页面，系统判定该 Wi-Fi「需要登录 / 无互联网」，开着移动数据时应用可能改走流量 | 测试时**关闭手机的移动数据**，或只劫持指定域名 |

### 网关一直在夺回 ARP 表

网关会周期性发送 gratuitous ARP 宣告自己。

**解决**：提高推送频率（`arp_flood.py` 用 0.3 秒间隔），并监听网关宣告后立即反击。

### 多个 python 进程抢 Npcap

多次启动、旧实例没退干净。

**解决**：用 `START.bat` 启动，它会先让旧实例恢复 ARP 再结束它。别用 `taskkill /IM python.exe`，那会把无关的 python 一起杀掉。

---

## 已知限制

| 限制 | 说明 |
|---|---|
| **HTTPS 站点劫持不到内容** | 只能断掉或报错，换不了页面 |
| **加密 DNS 劫持不到** | 目标开了 DoH / DoT（Android 的「私人 DNS」）时 DNS 伪造无效 |
| **IPv6 受 RA Guard 限制** | AP 开了 RA Guard 时 RA 欺骗无效；网关也可能忽略主动 NA，此时 IPv6 只有上行经过本机 |
| **无法跨 AP** | 不同 AP 的广播域隔离 |
| **客户端隔离无效** | AP 禁止客户端间单播时，数据层被断 |
| **Android ARP 防护** | 部分系统会校验冲突的 ARP 回复 |
| **扫描被网关污染** | Proxy ARP 环境无法全段扫描 |
| **含环境相关的硬编码** | 网关 MAC、`172.20.` 网段判断、部分脚本的默认目标 IP 都来自最初的实验环境，换网络需要改 |

---

## 目录结构

```
arpzebra/
├── arpzebra/              # 所有 Python 脚本
│   ├── arzebra_v3.py      # Web 前端（推荐入口）
│   ├── arzebra_v2.py      # Web 后端 + API（含 IPv6、劫持服务器）
│   ├── launch.py          # 一键启动器
│   ├── arp_flood.py       # 主力攻击
│   ├── arp_diag.py        # 诊断
│   ├── ndp_spoof.py       # IPv6 NDP（独立版）
│   ├── ra_kill.py         # IPv6 降级
│   └── ...
├── config/
│   └── clash-tokyo.example.yaml   # 代理配置模板（脱敏）
│                                  # dns-win.yaml 为本地生成，已在 .gitignore 中排除
├── docs/
│   ├── 实验记录.md        # 排查过程
│   └── 技术总结.md        # 项目现状、已知问题、待办
├── START.bat              # 双击启动
├── fake_server.py         # 独立的劫持服务器
├── index.html             # 假页面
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

**ARP 欺骗会在交换机 / AP 日志中留下记录**，定位到具体设备通常只需几分钟。

请只在以下场景使用：

- 自己的实验室 / 家庭网络
- 明确的渗透测试授权范围
- CTF / 安全课程实验环境
- 虚拟环境（mininet / GNS3）
