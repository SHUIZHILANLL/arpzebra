#!/usr/bin/env bash
# arpZebra 端到端测试（Linux，需要 root）
#
# 用网络命名空间搭三台「机器」，跑真实的 arpZebra 和真实的 ARP / NDP 欺骗：
#
#        azbr0（网桥）
#        ├─ eth0  azrouter    198.18.0.1     路由器 + 「互联网」（DNS、HTTP）
#        │        └─ dummy0   198.18.1.1     网段那头的服务器；IPv6 侧是 2001:db8:2::1
#        ├─ eth0  azvictim    198.18.0.2     受害机
#        └─ eth0  azattacker  198.18.0.3     攻击机，上面跑 arpZebra
#
# 全程在隔离的命名空间里：不碰本机真实的网卡，也不占本机的 5005 / 80 端口。
#
# 运行：sudo tests/netns_e2e.sh
#       解释器默认用 .venv/bin/python，没有就用 python3；也可以用 ARPZ_PY 指定
#       需要系统里有 ip 命令（iproute2），内核支持 veth / bridge / dummy 三种网卡
#       输出最后一行「… Killed ip netns exec …」是收尾时结束后台进程的例行提示，不是失败（看最后的 PASS / FAIL 计数）
set -u

ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
NODE="$ROOT/tests/netns_node.py"
PY="${ARPZ_PY:-}"
if [ -z "$PY" ]; then
  if [ -x "$ROOT/.venv/bin/python" ]; then PY="$ROOT/.venv/bin/python"; else PY="python3"; fi
fi
LOG="${TMPDIR:-/tmp}/arpz_e2e"
mkdir -p "$LOG"
rm -f "$LOG"/service*.log "$LOG"/router.*          # 上一轮留下的日志

BR=azbr0
R_NS=azrouter; V_NS=azvictim; A_NS=azattacker
R_IP=198.18.0.1; V_IP=198.18.0.2; A_IP=198.18.0.3
S_IP=198.18.1.1; S6=2001:db8:2::1
R_LL=fe80::1
REAL="arpZebra e2e: this is the REAL server page"
REAL6="arpZebra e2e: this is the REAL IPv6 server page"

PASS=0; FAIL=0
SPAWN_PID=""       # 最近一次 spawn_ns 启动的进程：本脚本的直接子进程，wait 只认它
SVC_PID=""         # 上一项，留给当前这一轮服务用的
SVC_PY=""          # arpZebra 自己的进程号：信号一律发给它（原因见 spawn_ns）
SVC_LOG=""         # 当前这一轮服务的日志
SVC_N=0            # 服务是第几次启动
ROUTER_PID=""      # 「路由器 + 互联网」节点的进程号（pid 文件里读来的，信号发得中）

ok()  { PASS=$((PASS + 1)); echo "  PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }
section() { echo; echo "== $* =="; }
ns() { ip netns exec "$@"; }
must() { "$@" || { bad "命令失败：$*"; exit 1; }; }

cleanup() {
  for p in $SVC_PID $SVC_PY $ROUTER_PID; do kill -KILL "$p" 2>/dev/null; done
  for n in $A_NS $V_NS $R_NS; do ip netns del "$n" 2>/dev/null; done
  ip link del "$BR" 2>/dev/null
  for l in pr0 pv0 pa0; do ip link del "$l" 2>/dev/null; done
}
trap cleanup EXIT
cleanup
sleep 0.5

# ---------- 小工具 ----------
# 给 wait_until / check 的条件要写成函数。写成 "$(…)" 的话调用时就展开定了，之后每轮比较的都是同一个值
wait_until() {          # wait_until <秒> <命令…>：每 0.5 秒执行一次，返回 0 就停
  local end=$(( $(date +%s) + $1 )); shift
  while [ "$(date +%s)" -lt "$end" ]; do
    "$@" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  return 1
}
wait_pid() {            # wait_pid <子进程 pid> <秒> [超时时一并结束的 pid]：等子进程退出并回收，返回它的退出码；超时就 SIGKILL
  local rc
  ( sleep "$2"; kill -KILL "$1" $3 2>/dev/null ) 2>/dev/null & local wd=$!
  wait "$1"; rc=$?
  kill "$wd" 2>/dev/null; wait "$wd" 2>/dev/null
  return $rc
}
jpy() {                 # jpy '<Python 表达式，d 是 JSON>' '<JSON>'
  "$PY" -c 'import json, sys
d = json.loads(sys.argv[2])
print(eval(sys.argv[1]))' "$1" "$2" 2>/dev/null
}
api()    { ns "$A_NS" "$PY" "$NODE" api "$@" 2>/dev/null </dev/null; }
stat()   { jpy "d.get('$1')" "$(api GET /api/stats)"; }
v6stat() { jpy "d.get('$1')" "$(api GET /api/v6/status)"; }
vdns()   { ns "$V_NS" "$PY" "$NODE" victim dns "$1" "${2:-A}" 2>/dev/null </dev/null; }
vhttp()  { ns "$V_NS" "$PY" "$NODE" victim http "$1" 80 2>/dev/null </dev/null; }
neigh_mac()  { ns "$1" ip neigh show to "$2" dev eth0 2>/dev/null | sed -n 's/.*lladdr \([0-9a-f:]*\).*/\1/p' | head -1; }
neigh6_mac() { ns "$1" ip -6 neigh show to "$2" dev eth0 2>/dev/null | sed -n 's/.*lladdr \([0-9a-f:]*\).*/\1/p' | head -1; }
is_mac()     { [ "$(neigh_mac "$1" "$2")" = "$3" ]; }
is_mac6()    { [ "$(neigh6_mac "$1" "$2")" = "$3" ]; }
fwd4() { echo "$(ns "$1" cat "/proc/sys/net/ipv4/conf/$2/forwarding" 2>/dev/null)"; }
route6_via() { ns "$V_NS" ip -6 route show default 2>/dev/null | grep -q "via $1"; }
route_not_via() { ! route6_via "$1"; }
v6_gua() { ns "$V_NS" ip -6 addr show dev eth0 scope global 2>/dev/null | awk '$1=="inet6"{print $2}' | cut -d/ -f1 | grep '^2001:db8:1:' | head -1; }
has_gua() { [ -n "$(v6_gua)" ]; }
fwd_down_gt0() { api GET /api/v6/status | grep -qE '"fwd_down": ?[1-9]'; }
num_gt0() { [ "$(jpy "d.get('$1') or 0" "$2")" -gt 0 ]; }
# 持续推送期间目标和网关的表项每 1.5 秒被刷新一次，流量稳定经过攻击机；刚启动的那一小段时间里表项可能还没改过来。
# 所以「流量经过了攻击机」用累计计数来确认，没赶上就多试几次
vhttp_via_attacker() {  # vhttp_via_attacker <主机>：受害机访问一次，并且上行、下行都有包经过攻击机才算通过
  local st b0 f0
  st="$(api GET /api/stats)"; b0="$(jpy 'd.get("bytes_in") or 0' "$st")"; f0="$(jpy 'd.get("fwd") or 0' "$st")"
  vhttp "$1" >/dev/null
  st="$(api GET /api/stats)"
  [ "$(( $(jpy 'd.get("bytes_in") or 0' "$st") - b0 ))" -gt 0 ] && [ "$(( $(jpy 'd.get("fwd") or 0' "$st") - f0 ))" -gt 0 ]
}
dns_hijacked() { [ "$(vdns hijack.test)" = "$A_IP" ]; }
v6_traffic() {          # 受害机访问一次 IPv6 服务器，然后看下行有没有经过攻击机（要一直发请求，对端才有回包）
  vhttp "$S6" >/dev/null
  fwd_down_gt0
}

health() {
  ns "$A_NS" "$PY" -c 'import json, sys, urllib.request
sys.exit(0 if json.loads(urllib.request.urlopen("http://127.0.0.1:5005/api/v3/health", timeout=1).read()).get("ok") else 1)' >/dev/null 2>&1 </dev/null
}
spawn_ns() {            # spawn_ns <命名空间> <pid 文件> <日志> <命令…>：在命名空间里后台起一个程序
  # 命名空间里的 bash 先把自己的进程号写进 pid 文件再 exec，所以 pid 文件里一定是程序自己的进程号。
  # SPAWN_PID 是可以 wait 的那个子进程：iproute2 5.15 起 ip netns exec 不 fork，两者是同一个；
  # 更老的版本会先 fork 再 exec，那时 SPAWN_PID 是外层的 ip，给它发信号程序收不到。
  # 这里不用 ns 函数：函数放到后台时 bash 会先开一个子 shell，$! 是子 shell，信号同样送不到程序
  ip netns exec "$1" bash -c 'echo $$ >"$0"; exec "$@"' "$2" "${@:4}" >"$3" 2>&1 </dev/null &
  SPAWN_PID=$!
}
start_service() {       # 经启动器在攻击机上起 arpZebra，等它就绪
  local pidfile="$LOG/service.pid"
  SVC_N=$((SVC_N + 1)); SVC_LOG="$LOG/service-$SVC_N.log"
  : >"$pidfile"
  # -u：输出不缓冲，日志检查才可靠；env -u：不管宿主机有没有图形界面，都按「无界面」测；
  # PYTHONIOENCODING：日志固定按 UTF-8 写，下面按中文 grep 才可靠（系统区域设置不是 UTF-8 时也一样）；
  # PYTHONDONTWRITEBYTECODE：服务是 root 跑的，不往用户的仓库里写 root 拥有的 .pyc
  spawn_ns "$A_NS" "$pidfile" "$SVC_LOG" env -u DISPLAY -u WAYLAND_DISPLAY PYTHONIOENCODING=utf-8 \
    PYTHONDONTWRITEBYTECODE=1 "$PY" -u "$ROOT/arpzebra/launch.py" --no-browser "$@"
  SVC_PID="$SPAWN_PID"; SVC_PY=""
  wait_until 45 health || return 1
  read -r SVC_PY <"$pidfile"
  [ -n "$SVC_PY" ]
}
stop_service() {        # 让服务自己恢复后退出（等同 Ctrl+C），最多等 20 秒
  [ -n "$SVC_PID" ] || return 0
  kill -TERM "$SVC_PY" 2>/dev/null
  wait_pid "$SVC_PID" 20 "$SVC_PY"
  SVC_PID=""; SVC_PY=""
}
select_iface() {
  local if
  if="$(api GET /api/ifaces)"
  api POST /api/select "$(jpy '__import__("json").dumps(d["ifaces"][0])' "$if")"
}
start_attack() { api POST /api/start "{\"target\": \"$V_IP\"}"; }

check() {               # check <描述> <命令…>：命令返回 0 算通过
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}
check_str() {           # check_str <描述> <实际> <期望>
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1（实际：$2）"; fi
}
expect_mac() {          # expect_mac <命名空间> <IP> <MAC> <秒> <描述>
  if wait_until "$4" is_mac "$1" "$2" "$3"; then ok "$5"
  else bad "$5（$1 的邻居表里 $2 → $(neigh_mac "$1" "$2")，期望 $3）"; fi
}
expect_mac6() {
  if wait_until "$4" is_mac6 "$1" "$2" "$3"; then ok "$5"
  else bad "$5（$1 的邻居表里 $2 → $(neigh6_mac "$1" "$2")，期望 $3）"; fi
}
diag() {
  echo "---------------- 诊断信息 ----------------"
  echo "[服务] 启动器进程 $SVC_PID，服务进程 $SVC_PY"
  echo "[stats] $(api GET /api/stats)"
  echo "[v6] $(api GET /api/v6/status)"
  for n in "$V_NS" "$R_NS" "$A_NS"; do
    echo "[$n] ARP  : $(ns "$n" ip neigh show dev eth0 2>&1 | tr '\n' ';')"
    echo "[$n] NDP  : $(ns "$n" ip -6 neigh show dev eth0 2>&1 | tr '\n' ';')"
    echo "[$n] route6: $(ns "$n" ip -6 route show default 2>&1 | tr '\n' ';')"
  done
  echo "[service.log 尾部]"; tail -n 15 "$SVC_LOG" 2>/dev/null
  echo "[router.log 尾部]"; tail -n 5 "$LOG/router.log" 2>/dev/null
  echo "-------------------------------------------"
}

# ======================= 0. 环境检查 =======================
section "0. 环境检查"
if [ "$(id -u)" != 0 ]; then bad "需要 root：sudo tests/netns_e2e.sh"; exit 1; fi
ok "以 root 运行"
command -v ip >/dev/null 2>&1 || { bad "没有 ip 命令（iproute2）"; exit 1; }
ok "有 ip 命令（$(ip -V | grep -o 'iproute2-[^,]*')）"
command -v ethtool >/dev/null 2>&1 || { bad "没有 ethtool（Debian / Ubuntu 自带；关虚拟网卡的校验和卸载要用）"; exit 1; }
ok "有 ethtool 命令"
"$PY" -c "import scapy, flask" 2>/dev/null || { bad "$PY 里缺 scapy / flask"; exit 1; }
ok "Python 依赖齐全（$PY）"

# ======================= 1. 搭拓扑 =======================
section "1. 搭拓扑"
must ip link add "$BR" type bridge
# 网桥自己算宿主机的一张网卡：一 up 就自动配 IPv6 链路本地地址，还会接受测试里的 RA，
# 把假路由装进宿主机的路由表。先关掉它的 IPv6（网桥转发帧不依赖它）。系统没有 IPv6 时这一步跳过
sysctl -q -w "net.ipv6.conf.$BR.disable_ipv6=1" 2>/dev/null || true
must ip link set "$BR" up
for pair in "$R_NS r" "$V_NS v" "$A_NS a"; do
  set -- $pair
  must ip netns add "$1"
  must ip link add "${2}0" type veth peer name "p${2}0"
  must ip link set "p${2}0" master "$BR"
  must ip link set "p${2}0" up
  must ip link set "${2}0" netns "$1" name eth0
  must ns "$1" ip link set lo up
  must ns "$1" ip link set eth0 up
done
must ns "$R_NS" ip addr add "$R_IP/24" dev eth0
must ns "$V_NS" ip addr add "$V_IP/24" dev eth0
must ns "$V_NS" ip route add default via "$R_IP"
must ns "$A_NS" ip addr add "$A_IP/24" dev eth0
must ns "$A_NS" ip route add default via "$R_IP"

# veth 发包时不计算 TCP / UDP 校验和（卸载给并不存在的「硬件」），对端收到后也不校验，所以直连是通的。
# 但工具抓到帧、从用户态原样转发出去之后，接收方会去校验并丢弃。真实网卡发到线上的帧校验和总是对的，
# 这里把卸载关掉，让这一点和真实网络一致
for n in "$R_NS" "$V_NS" "$A_NS"; do
  ns "$n" ethtool -K eth0 tx off rx off >/dev/null 2>&1 \
    || { bad "关不了 $n 里 eth0 的校验和卸载（需要 ethtool）"; exit 1; }
done

# 路由器背后的「互联网」，以及路由器自己的 IPv6 地址（RA 的源地址、被通告的前缀）
ns "$R_NS" ip link add dummy0 type dummy 2>&1 \
  || { bad "建不了 dummy 网卡：内核缺 dummy 模块"; exit 1; }
must ns "$R_NS" ip link set dummy0 up
must ns "$R_NS" ip addr add "$S_IP/24" dev dummy0
must ns "$R_NS" ip -6 addr add "$S6/64" dev dummy0 nodad
must ns "$R_NS" ip -6 addr add "$R_LL/64" dev eth0 nodad
must ns "$R_NS" ip -6 addr add 2001:db8:1::1/64 dev eth0 nodad
must ns "$R_NS" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
must ns "$R_NS" sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
# 可达状态默认 30 秒才过期。调短以后，停止欺骗后路由器几秒内就会重新解析受害机的 MAC，
# 不用为了等它过期把测试拖长（新装的系统上这一项是可写的；只读的容器里跳过也不影响结果）
ns "$R_NS" sh -c 'echo 1000 > /proc/sys/net/ipv6/neigh/eth0/base_reachable_time_ms' 2>/dev/null || true

R_MAC="$(ns "$R_NS" cat /sys/class/net/eth0/address)"
V_MAC="$(ns "$V_NS" cat /sys/class/net/eth0/address)"
A_MAC="$(ns "$A_NS" cat /sys/class/net/eth0/address)"
ok "三台「机器」就绪：路由器 $R_MAC / 受害机 $V_MAC / 攻击机 $A_MAC"

router_ready() { [ "$(vdns real.test)" = "$S_IP" ]; }
spawn_ns "$R_NS" "$LOG/router.pid" "$LOG/router.log" "$PY" "$NODE" router
wait_until 20 router_ready && read -r ROUTER_PID <"$LOG/router.pid" \
  && ok "路由器上的 DNS 和 HTTP 已就绪" || { bad "路由器没就绪"; tail -n 10 "$LOG/router.log"; exit 1; }

# ======================= 2. IPv4 基线 =======================
section "2. IPv4 基线：没有攻击的时候"
check_str "受害机经路由器解析 real.test" "$(vdns real.test)" "$S_IP"
check_str "受害机经路由器取到真实页面" "$(vhttp "$S_IP")" "200 $REAL"
expect_mac "$V_NS" "$R_IP" "$R_MAC" 5 "受害机的 ARP 表：网关 → 路由器"
expect_mac "$R_NS" "$V_IP" "$V_MAC" 5 "路由器的 ARP 表：受害机 → 受害机"

# ======================= 3. 启动服务 =======================
section "3. 启动 arpZebra（经启动器，在攻击机上）"
# 装了 Docker 的机器上 IPv4 转发默认是开的：欺骗期间服务要把它关掉，结束后还原
must ns "$A_NS" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
if start_service; then ok "服务启动并就绪"; else bad "服务没起来"; tail -n 20 "$SVC_LOG"; exit 1; fi
IF="$(api GET /api/ifaces)"
check_str "网卡列表：只看到 eth0，并标为默认路由那张" \
  "$(jpy '[(x["npf"], x["default"]) for x in d["ifaces"]]' "$IF")" "[('eth0', True)]"
SEL="$(select_iface)"
check_str "选网卡：网关 / 本机 IP / 本机 MAC" "$(jpy '(d.get("gateway"), d.get("my_ip"), d.get("my_mac"))' "$SEL")" "('$R_IP', '$A_IP', '$A_MAC')"
check_str "没在欺骗：内核转发保持打开" "$(fwd4 "$A_NS" eth0)/$(fwd4 "$A_NS" all)" "1/1"
check "无图形界面时不开浏览器，只给出访问提示" grep -q "SSH 端口转发" "$SVC_LOG"

# ======================= 4. IPv4 欺骗 =======================
section "4. IPv4 ARP 欺骗"
check_str "开始欺骗：目标 MAC 解析对了" "$(jpy '(d.get("ok"), (d.get("target_mac") or "").lower())' "$(start_attack)")" "(True, '$V_MAC')"
expect_mac "$V_NS" "$R_IP" "$A_MAC" 10 "受害机的 ARP 表：网关 → 攻击机"
expect_mac "$R_NS" "$V_IP" "$A_MAC" 10 "路由器的 ARP 表：受害机 → 攻击机（下行也要经过攻击机）"
check_str "欺骗期间攻击机的内核转发被关掉" "$(fwd4 "$A_NS" eth0)/$(fwd4 "$A_NS" all)" "0/0"
check_str "受害机仍能取到真实页面" "$(vhttp "$S_IP")" "200 $REAL"
if wait_until 30 vhttp_via_attacker "$S_IP"; then ok "双向转发：上行和下行都有包经过攻击机"; else bad "30 秒内没有一次访问是双向都经过攻击机的：$(api GET /api/stats | cut -c1-200)"; fi
ST="$(api GET /api/stats)"
check "统计：收到的包都转发了" num_gt0 fwd "$ST"
check_str "统计：没有错误信息" "$(jpy 'd.get("err")' "$ST")" ""

# ======================= 5. DNS 劫持 =======================
section "5. DNS 劫持 + 假页面"
# 规则里的正则是 hijack\.test；这是一段 JSON 文本，所以反斜杠在 JSON 里写成两个
DNS_RULE='{"text": "dns:\n  - match: \"hijack\\.test\"\n    address: '"$A_IP"'\n"}'
api POST /api/dns "$DNS_RULE" >/dev/null
check_str "劫持服务器在 80 端口启动" "$(jpy 'd.get("ok")' "$(api POST /api/server/start '{"mode": "fake", "port": 80}')")" "True"
# 表项还没改到攻击机身上的那一瞬发出去的查询，拿到的是真实服务器的 NXDOMAIN（节点程序打印 NONE），所以多试几次
if wait_until 30 dns_hijacked; then ok "受害机解析 hijack.test → 攻击机（伪造的应答）"; else bad "受害机解析 hijack.test 没有被劫持：$(vdns hijack.test)"; fi
check_str "受害机解析不在规则里的 real.test → 仍是真实地址" "$(vdns real.test)" "$S_IP"
# 假页面就是仓库根目录的 index.html（标题「DNS 劫持演示」）
if vhttp "$A_IP" | grep -q "DNS 劫持演示"; then ok "受害机访问劫持地址，拿到假页面"; else bad "没有拿到假页面：$(vhttp "$A_IP" | head -c 120)"; fi
check_str "规则只劫持指定域名：真实服务器照常能访问" "$(vhttp "$S_IP")" "200 $REAL"
check "统计：DNS 伪造计数大于 0" num_gt0 dns_spoofed "$(api GET /api/stats)"

# ======================= 6. 停止 =======================
section "6. 点停止：恢复"
api POST /api/stop >/dev/null
expect_mac "$V_NS" "$R_IP" "$R_MAC" 8 "受害机的 ARP 表改回：网关 → 路由器"
expect_mac "$R_NS" "$V_IP" "$V_MAC" 8 "路由器的 ARP 表改回：受害机 → 受害机"
check_str "内核转发开关还原" "$(fwd4 "$A_NS" eth0)/$(fwd4 "$A_NS" all)" "1/1"
check_str "受害机照常上网" "$(vhttp "$S_IP")" "200 $REAL"

# ======================= 7. 信号 =======================
section "7. 直接结束进程也会恢复：SIGTERM / SIGHUP"
api POST /api/server/stop >/dev/null
start_attack >/dev/null
expect_mac "$V_NS" "$R_IP" "$A_MAC" 10 "再次开始欺骗"
T0="$(date +%s)"
kill -TERM "$SVC_PY" 2>/dev/null
wait_pid "$SVC_PID" 20 "$SVC_PY"; RC=$?; SVC_PID=""; SVC_PY=""
check "SIGTERM：进程正常退出（退出码 $RC），没有等到 SIGKILL" [ "$RC" = 0 ]
check "SIGTERM：$(( $(date +%s) - T0 )) 秒内退出" [ $(( $(date +%s) - T0 )) -le 12 ]
expect_mac "$V_NS" "$R_IP" "$R_MAC" 5 "SIGTERM 之后受害机的 ARP 表已恢复"
expect_mac "$R_NS" "$V_IP" "$V_MAC" 5 "SIGTERM 之后路由器的 ARP 表已恢复"
check_str "SIGTERM 之后内核转发开关也还原了" "$(fwd4 "$A_NS" eth0)/$(fwd4 "$A_NS" all)" "1/1"

start_service || { bad "服务没起来（第二轮）"; tail -n 20 "$SVC_LOG"; exit 1; }
select_iface >/dev/null
start_attack >/dev/null
expect_mac "$V_NS" "$R_IP" "$A_MAC" 10 "第三次开始欺骗"
kill -HUP "$SVC_PY" 2>/dev/null
wait_pid "$SVC_PID" 15 "$SVC_PY"; RC=$?; SVC_PID=""; SVC_PY=""
check "SIGHUP（关终端）：进程退出（退出码 $RC）" [ "$RC" = 0 ]
expect_mac "$V_NS" "$R_IP" "$R_MAC" 5 "SIGHUP 之后受害机的 ARP 表已恢复（走的是无等待的快速恢复）"
check_str "SIGHUP 之后内核转发开关也还原了" "$(fwd4 "$A_NS" eth0)/$(fwd4 "$A_NS" all)" "1/1"

# ======================= 8. 启动器 --restart =======================
section "8. 启动器 --restart：先让旧实例恢复，再起新的"
start_service || { bad "服务没起来（第三轮）"; tail -n 20 "$SVC_LOG"; exit 1; }
select_iface >/dev/null
start_attack >/dev/null
expect_mac "$V_NS" "$R_IP" "$A_MAC" 10 "第四个实例开始欺骗"
OLD="$SVC_PID"; OLD_PY="$SVC_PY"
if start_service --restart; then ok "新实例启动并就绪"; else bad "新实例没起来"; tail -n 20 "$SVC_LOG"; fi
wait_pid "$OLD" 20 "$OLD_PY"; RC=$?
check "旧实例正常退出（退出码 $RC）" [ "$RC" = 0 ]
check "新实例的日志里有「发现本工具的残留实例」" grep -q "残留实例" "$SVC_LOG"
expect_mac "$V_NS" "$R_IP" "$R_MAC" 8 "切换过程中受害机的 ARP 表被旧实例恢复了"
expect_mac "$R_NS" "$V_IP" "$V_MAC" 8 "路由器的 ARP 表也被恢复"
stop_service

# ======================= 9. IPv6 =======================
section "9. IPv6：NDP 欺骗"
wait_until 20 has_gua || true
V6_GUA="$(v6_gua)"
if [ -n "$V6_GUA" ]; then ok "受害机从路由器的 RA 自动配置了全局地址 $V6_GUA"; else bad "受害机没有拿到全局 IPv6 地址"; fi
check "基线：受害机的 IPv6 默认路由指向路由器" route6_via "$R_LL"
check_str "基线：受害机经路由器取到真实的 IPv6 页面" "$(vhttp "$S6")" "200 $REAL6"
expect_mac6 "$R_NS" "$V6_GUA" "$V_MAC" 5 "路由器的邻居表：受害机的全局地址 → 受害机"

start_service || { bad "服务没起来（第四轮）"; tail -n 20 "$SVC_LOG"; exit 1; }
select_iface >/dev/null
RES="$(api POST /api/v6/start "{\"target\": \"$V_IP\"}")"
ST6="$(api GET /api/v6/status)"
check_str "开始 IPv6 欺骗：网关 MAC / 本机链路本地地址" \
  "$(jpy '(d.get("ok"), (d.get("gw_mac") or "").lower(), str(d.get("my_ll", "")).startswith("fe80::"))' "$RES")" \
  "(True, '$R_MAC', True)"
check_str "目标 MAC 解析对了（这个字段在状态接口里）" \
  "$(jpy '(d.get("target"), (d.get("target_mac") or "").lower())' "$ST6")" "('$V_IP', '$V_MAC')"
A_LL="$(v6stat my_ll)"
if [ -n "$A_LL" ] && wait_until 20 route6_via "$A_LL"; then
  ok "受害机把 IPv6 默认路由切到了攻击机（RA 高优先级）"
else
  bad "受害机的默认路由没有切到攻击机：$(ns "$V_NS" ip -6 route show default | tr '\n' ';')"
fi
check_str "受害机仍能取到真实页面（上行经攻击机转发）" "$(vhttp "$S6")" "200 $REAL6"
check "统计：上行转发大于 0" num_gt0 fwd_up "$(api GET /api/v6/status)"
# 下行要等两步：攻击机从受害机的上行包里学到它的全局地址，再由 NA 投毒循环（5 秒一轮）发给路由器。
# 对端只有收到请求才会回包，所以要一边发请求一边等
if wait_until 45 v6_traffic; then
  ok "下行也经过攻击机（网关侧 NA 投毒生效），用时不到 45 秒"
else
  bad "下行没有经过攻击机：$(api GET /api/v6/status)"
fi
check_str "受害机照常访问 IPv6" "$(vhttp "$S6")" "200 $REAL6"

api POST /api/v6/stop >/dev/null
if wait_until 10 route_not_via "$A_LL"; then
  ok "撤销假路由：受害机的默认路由回到路由器"
else
  bad "停止后受害机的默认路由仍指向攻击机"
fi
check_str "停止后受害机照常访问 IPv6" "$(vhttp "$S6")" "200 $REAL6"
expect_mac6 "$R_NS" "$V6_GUA" "$V_MAC" 15 "路由器的邻居表改回：受害机的全局地址 → 受害机"
stop_service

echo
echo "端到端测试：$PASS PASS, $FAIL FAIL"
[ "$FAIL" = 0 ] || diag
[ "$FAIL" = 0 ]
