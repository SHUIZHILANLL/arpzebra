# arpZebra

> Windows / Linux 下的 ARP / NDP + DNS 欺骗工具集，带 Web UI、一键启动和实时流量统计。
> 仅用于**自己拥有或获得明确授权**的网络环境。

---

## 这是什么

一套完整的二层中间人（MITM）工具，用于在局域网内研究 ARP / NDP 协议、演示中间人攻击原理。

核心能力：

- **一键启动** — Windows 双击 `START.bat`，Linux 运行 `./start.sh`：自动提权、清理残留实例、装依赖、开浏览器
- **Windows / Linux 通用** — 同一套代码，系统相关的部分单独放在 `plat` 模块里
- **ARP 欺骗** — 持续推送伪造 ARP（命令行版 `arp_flood.py` 另加抢答，仅 Windows）
- **IPv6 (NDP) 欺骗** — RA + NA，双向转发，与 IPv4 共用同一套 DNS 规则
- **流量转发** — 双向转发，目标网络不中断
- **DNS 捕获 / 伪造** — 记录目标访问的每一个域名，把指定域名解析到任意 IP
- **劫持服务器** — 假页面 / 302 跳转 / 反向代理（仅 HTTP）
- **设备发现** — 被动监听、主动扫描、每 15 秒轮询已知 IP
- **统一事件流** — 设备上线、欺骗启停、每条 DNS 查询 / 伪造、劫持请求、错误，全部进同一条结构化事件流（`GET /api/events` 游标增量拉取）；界面「实时事件」面板每秒刷新、按类型过滤
- **退出自动恢复** — `Ctrl+C`、直接关窗口 / 关终端、`kill`，都会把目标的 ARP / NDP 改回去

---

## 环境要求

Web UI（推荐入口）在两个系统上都能跑：

| 项 | Windows | Linux |
|---|---|---|
| 系统 | Windows 10 / 11 | Debian / Ubuntu 系（其他发行版未测试） |
| Python | 3.10+（`START.bat` 会自己找，自动跳过微软商店的占位程序） | 3.10+，需要 `python3-venv` |
| 抓包驱动 | [Npcap](https://npcap.com/)（安装时**必须**勾选 WinPcap API 兼容模式） | [libpcap](https://packages.debian.org/stable/libpcap0.8)（`sudo apt install libpcap0.8`，Debian / Ubuntu 桌面版一般自带；`start.sh` 会检查） |
| 权限 | 管理员（Npcap 需要） | root（`./start.sh` 会自动用 sudo 重新启动） |
| 依赖 | `pip install -r requirements.txt`（一键启动会自动装） | 同左（一键启动会装进 `.venv`） |

**Linux 上要打真机，Linux 本身必须连在那个局域网里。** WSL2 默认是 NAT，和手机不在同一个二层，打不到手机；虚拟机桥接 Wi-Fi 网卡通常也不通。可以用双系统、Live USB，或者接有线的机器。

独立脚本（`arp_flood.py` 等）只在 Windows 上运行：它们用 Npcap 的设备名和 PowerShell。Linux 上请用 Web UI，功能是这些脚本的超集。

---

## 快速开始

### 1. Windows 一键启动

双击 `START.bat`。它会自动：申请管理员权限 → 结束本工具的残留实例 → 装缺失依赖 → 启动 → 打开浏览器。

| 情况 | 行为 |
|---|---|
| 已在运行 | 5 秒内按 `R` 重启（加载新代码），否则直接打开浏览器 |
| 有残留旧进程 | 先让它自己恢复 ARP，再结束进程（只动本工具的 python，不碰其他 python） |
| `Ctrl+C` 或直接关窗口 | 自动恢复目标的 ARP / NDP |
| 端口 5005 被占 | 列出占用进程的 PID，不启动 |

命令行参数：`START.bat --restart`（已在运行也重启）· `--no-browser`（不开浏览器）· `--status`（只看端口状态）

### 2. Linux 启动

```bash
git clone https://github.com/SHUIZHILANLL/arpzebra && cd arpzebra
./start.sh
```

`start.sh` 和 `START.bat` 做同样的事：建虚拟环境 `.venv` → 装依赖 → 用 sudo 重新启动自己 → 清理残留 → 启动 → 开浏览器。流程、快捷键、参数都与 Windows 相同。第一次运行会要你输入 sudo 密码。

几点说明：

- **不要用 `sudo ./start.sh`**：权限由启动器自己申请；用 sudo 跑会把虚拟环境里的文件变成 root 拥有
- 提示没有执行权限时：`chmod +x start.sh`，或者用 `bash start.sh`
- **关掉终端窗口也会恢复目标的 ARP / NDP**，和 `Ctrl+C`、`kill` 一样
- 桌面环境下浏览器以你自己的用户身份打开（服务本身是 root）

想装成系统里的一个命令和应用菜单项：

```bash
sudo make install      # 生成 /usr/local/bin/arpzebra 和应用菜单项
arpzebra               # 在终端里运行
sudo make uninstall
```

没有图形界面的机器（SSH、服务器）：

```bash
./start.sh             # 检测到没有图形界面，不会去开浏览器
# 在你自己的电脑上执行，然后浏览器打开 http://127.0.0.1:5005/v3
ssh -L 5005:127.0.0.1:5005 用户@那台机器
```

服务只监听 `127.0.0.1`，端口转发过来就能用，不需要对外暴露端口。

### 3. 手动启动

```powershell
# Windows：管理员 PowerShell
python arpzebra/arzebra_v3.py
```

```bash
# Linux（-B：root 运行不往仓库里写字节码）
sudo .venv/bin/python -B arpzebra/arzebra_v3.py
```

浏览器打开

```
http://127.0.0.1:5005/v3
```

### 4. 界面操作

```
① 顶部网卡下拉框 → 默认已选中正在上网的那张，不对就手动选
② 输入目标 IP →「探测」→ 确认拿到真实 MAC（或开「自动发现」，从列表里点选）
③ 协议：IPv4 (ARP) / IPv6 (NDP) / 双栈
④「▶ 开始欺骗」
⑤ 可选：DNS 规则 →「应用规则」；劫持服务器 → 选模式 →「启动服务器」
⑥ 目标设备产生流量 → 右侧「捕获包」开始上涨
⑦「■ 停止」→ ARP / NDP 自动恢复
```

### 5. 命令行脚本（无 UI，仅 Windows）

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

| 文件 | 用途 | 平台 | 备注 |
|---|---|---|---|
| `START.bat` / `start.sh` + `arpzebra/launch.py` | **一键启动器** | Win / Linux | 推荐入口 |
| `arpzebra/arzebra_v3.py` | Web UI 前端（端口 5005） | Win / Linux | 推荐入口 |
| `arpzebra/arzebra_v2.py` | Web 后端 + 全部 API（含 IPv6 模块、劫持服务器） | Win / Linux | v3 复用它 |
| `arpzebra/plat.py`、`plat_win.py`、`plat_linux.py` | 平台层：网卡、网关、邻居表、端口占用、提权 | 各管一个系统 | 后端、前端、启动器都通过它访问系统 |
| `Makefile` + `packaging/` | `make install`：装成 `arpzebra` 命令和应用菜单项 | Linux | 可选 |
| `tests/` | 回归测试、端到端测试 | Win / Linux | 见「测试」 |
| `arpzebra/arp_flood.py` | 高频压制 + 抢答 + 转发 | Win | **主力攻击脚本** |
| `arpzebra/arp_race.py` | 只在目标请求时抢答 | Win | |
| `arpzebra/test_spoof.py` | 最简单的欺骗测试 | Win | 脚本化验证 |
| `arpzebra/arp_diag.py` | 全过程诊断 | Win | 记录每个 ARP 包，判断竞争 |
| `arpzebra/arp_probe.py` | 单 IP 探测 | Win | 看回复的 MAC 是谁的 |
| `arpzebra/arp_live.py` / `arp_watch.py` | 被动监听 | Win | 发现设备 |
| `arpzebra/arp_scan_multi.py` / `scan_real.py` / `scan_seg.py` | 扫描 | Win | 过滤网关代答 |
| `arpzebra/ndp_spoof.py` | IPv6 NDP 欺骗（RA + NA + 双向转发） | Win | 独立版 |
| `arpzebra/ra_kill.py` | 发 `lifetime=0` 的 RA，让目标降级到 IPv4 | Win | 广播，影响整个广播域 |
| `arpzebra/diag_raw.py` | 纯监听统计，不欺骗 | Win | 判断目标的帧在不在网卡上 |
| `arpzebra/arzebra_win.py` | 命令行 CLI（rich 界面） | Win | |
| `arpzebra/arzebra_web.py` | 早期 Web UI（端口 5000） | Win | 旧版 |
| `arpzebra/arzebra.py` | 旧的命令行 Linux 版 | Linux | 没有 IPv6，不再维护；Linux 请用 Web UI |
| `fake_server.py` | 独立的劫持服务器 | | 功能已并入 Web UI |

---

## 关键原理

### ARP 欺骗的两种模式

**推送模式（主动）**：每 N 秒告诉目标「网关的 MAC 是我」。问题：现代 Android 可能忽略不请自来的 ARP 回应。

**抢答模式（被动）**：监听目标的 ARP 请求（「谁是网关？」），抢在真网关前回复。优势：目标正在等答案，谁先回信谁被采信。

Web UI 做的是持续推送（每 1.5 秒一次）。`arp_flood.py` 是两者结合的高频版本：每 0.3 秒推送，并在目标发出请求时抢答。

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

停止时要把目标和网关两边的表都改回真实 MAC。

- Windows：`Ctrl+C`、`Ctrl+Break`、直接点 X 关窗口三条路径都会恢复；关窗口时系统只给约 5 秒，所以走的是无等待的快速恢复。
- Linux：`Ctrl+C`、`kill`（SIGTERM）、关终端（SIGHUP）。SIGHUP 时终端已经没了，所以先做快速恢复再直接退出。

### 跨平台是怎么做的

欺骗、转发、DNS、NDP 的代码不区分系统。真正因系统而异的只有「怎么问系统要信息」和「怎么提权」，这些集中在 `arpzebra/plat.py` 背后的两个实现里：

| 需要知道什么 | Windows（`plat_win.py`） | Linux（`plat_linux.py`） |
|---|---|---|
| 有哪些网卡、抓包时怎么称呼它 | 注册表里的 GUID，抓包用 `\Device\NPF_{GUID}` | 内核的网卡表，抓包直接用网卡名（`wlan0`） |
| 网关、IPv6 默认路由 | PowerShell 一次查全，缓存 60 秒 | `/proc/net/route`、`ip -6 route` |
| 系统的 ARP / 邻居表 | PowerShell `Get-NetNeighbor` | `/proc/net/arp`、`ip -6 neigh` |
| 端口被谁占着 | `netstat -ano` | `/proc/net/tcp` + 遍历 `/proc/*/fd` |
| 残留的本工具实例 | WMI 查进程命令行 | `/proc/*/cmdline`，并且只认同一个网络命名空间里的 |
| 提权 | UAC 弹窗 | `sudo` 重新启动自己 |

Linux 上还有一处专门的处理：**装了 Docker 或开过路由的机器，内核 IP 转发默认是开的**。本工具在用户态转发，内核再转一遍会重复发包，还会向目标发 ICMP 重定向。所以欺骗期间先把所选网卡的转发关掉，结束后还原。

---

## 测试

```bash
# Windows / Linux：单元 + 集成回归，不需要管理员，也不真发包
python -X utf8 tests/run_all.py

# Linux：端到端测试，需要 root
sudo tests/netns_e2e.sh
```

端到端测试用网络命名空间搭出「路由器 + 受害机 + 攻击机」三台机器，在上面跑真实的 arpZebra 和真实的 ARP / NDP 欺骗，验证 63 项：受害机的 ARP 表被改、流量仍能双向转发、DNS 劫持拿到假页面、点停止 / `kill` / 关终端后都能恢复。全程在隔离的命名空间里，不碰本机真实的网卡和端口。

两个平台的回归都已在真实环境上全过：Windows 190 项（本机，含事件流 13 项）、Linux 154 项 + 端到端 63 项（Ubuntu 22.04 虚拟机；事件流的 13 项尚未在 Linux 上跑，下次回归后为 167 + 63），含真实启动路径（提权、`Ctrl+C`、`kill`、`--restart`、`make install`、全新检出第一次运行）。

推送到 GitHub 后，Actions 会在 Windows 和 Ubuntu 上各跑一遍（Ubuntu 上含端到端测试）。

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

### 多个 python 进程抢抓包句柄

多次启动、旧实例没退干净。

**解决**：用 `START.bat` 或 `./start.sh` 启动，它会先让旧实例恢复 ARP 再结束它。Windows 上别用 `taskkill /IM python.exe`，Linux 上别用 `pkill python`，那会把无关的 python 一起杀掉。

---

## 已知限制

| 限制 | 说明 |
|---|---|
| **HTTPS 站点劫持不到内容** | 只能断掉或报错，换不了页面 |
| **加密 DNS 劫持不到** | 目标开了 DoH / DoT（Android 的「私人 DNS」）时 DNS 伪造无效 |
| **IPv6 受 RA Guard 限制** | AP 开了 RA Guard 时 RA 欺骗无效；网关或目标开了 `drop_unsolicited_na`（如 `sysctl net.ipv6.conf.eth0.drop_unsolicited_na=1`）时主动 NA 会被丢弃，此时 IPv6 只有上行经过本机 |
| **无法跨 AP** | 不同 AP 的广播域隔离 |
| **客户端隔离无效** | AP 禁止客户端间单播时，数据层被断 |
| **Android ARP 防护** | 部分系统会校验冲突的 ARP 回复 |
| **扫描被网关污染** | Proxy ARP 环境无法全段扫描 |
| **推送模式的间隙** | 欺骗按 1.5 秒的周期持续推送，目标或网关刚把表改回去的间隙里，第一拨包仍走旧路径，等下一次推送才拉回来；表现为统计里偶尔掉几个包，属正常 |
| **虚拟网卡上的目标（仅测试相关）** | veth / 部分虚拟网卡不计算校验和，工具把抓到的帧原样从用户态重发时会被对端丢弃。做网络命名空间类的测试要 `ethtool -K <网卡> tx off rx off`；真网卡不受影响 |
| **含环境相关的硬编码** | 界面用 `172.20.` 网段给网络打「校园网」标签并提示是否可用，来自最初的实验环境，换网络需要改 `arzebra_v3.py` 里的 `CAMPUS_PREFIX`（只影响提示，不影响功能） |
| **Linux 真机需要 Linux 直接连在局域网里** | WSL2 默认 NAT、虚拟机桥接 Wi-Fi 通常都到不了手机的二层，见「环境要求」 |

---

## 目录结构

```
arpzebra/
├── arpzebra/              # 服务本体 + 早期的独立脚本
│   ├── arzebra_v3.py      # Web 前端（推荐入口）
│   ├── arzebra_v2.py      # Web 后端 + API（含 IPv6、劫持服务器）
│   ├── plat.py            # 平台层入口：按系统选下面的一个
│   ├── plat_win.py        #   Windows：Npcap 设备名 + PowerShell
│   ├── plat_linux.py      #   Linux：网卡名 + /proc + iproute2
│   ├── launch.py          # 一键启动器（START.bat 和 start.sh 都调用它）
│   ├── arp_flood.py       # 主力攻击（仅 Windows）
│   ├── arp_diag.py        # 诊断（仅 Windows）
│   ├── ndp_spoof.py       # IPv6 NDP（独立版，仅 Windows）
│   ├── ra_kill.py         # IPv6 降级（仅 Windows）
│   └── ...
├── tests/                 # 回归测试和端到端测试
│   ├── run_all.py         #   一次跑完所有回归脚本
│   ├── netns_e2e.sh       #   端到端测试（Linux，需要 root）
│   └── netns_node.py      #   端到端测试里的「路由器 / 受害机」节点
├── packaging/             # make install 用的启动包装脚本和桌面菜单项
├── .github/workflows/     # 推送后自动跑测试
├── config/
│   └── clash-tokyo.example.yaml   # 代理配置模板（脱敏）
│                                  # dns-win.yaml 为本地生成，已在 .gitignore 中排除
├── docs/
│   ├── 实验记录.md        # 排查过程
│   └── 技术总结.md        # 项目现状、已知问题、待办
├── START.bat              # Windows 双击启动
├── start.sh               # Linux 一键启动
├── Makefile               # make install / uninstall / test
├── fake_server.py         # 独立的劫持服务器
├── index.html             # 假页面
├── .gitattributes         # shell 脚本等强制 LF 换行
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
