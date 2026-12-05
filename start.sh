#!/usr/bin/env bash
# arpZebra 一键启动（Linux），对应 Windows 的 START.bat
#
#   ./start.sh [--restart] [--no-browser] [--status]
#
# 不需要事先 sudo：这个脚本建好虚拟环境、装好依赖之后，launch.py 会自己用 sudo 重新启动。
# 也不要用 sudo 运行本脚本：那样虚拟环境里的文件会变成 root 拥有。
# 提示「没有执行权限」时先 chmod +x start.sh，或者用 bash start.sh 运行。
set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1

PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && \
     "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    PY="$(command -v "$c")"
    break
  fi
done
[ -z "$PY" ] && { echo "[X] 需要 Python 3.10 或更新版本（Debian / Ubuntu：sudo apt install python3 python3-venv）"; exit 1; }

# scapy 用 libpcap 编译嗅探的过滤式，没有它启动后嗅探会报错。Ubuntu / Debian 桌面版一般自带
if ! "$PY" -c 'import ctypes, ctypes.util; n = ctypes.util.find_library("pcap"); assert n and ctypes.CDLL(n)' >/dev/null 2>&1; then
  echo "[X] 缺少 libpcap：嗅探要靠它编译过滤式（Debian / Ubuntu：sudo apt install libpcap0.8）"; exit 1
fi

if [ ! -x .venv/bin/python ]; then
  echo "[i] 创建虚拟环境 .venv ..."
  "$PY" -m venv .venv || { echo "[X] 建不了虚拟环境。Debian / Ubuntu 上要先装 python3-venv"; exit 1; }
fi

if ! .venv/bin/python -c "import scapy, flask" >/dev/null 2>&1; then
  echo "[i] 安装依赖（scapy、flask）..."
  .venv/bin/python -m pip install -q -r requirements.txt || { echo "[X] 依赖装不上：检查网络或 pip 源"; exit 1; }
fi

if [ "$(id -u)" = "0" ]; then
  echo "[!] 不要用 sudo 运行 start.sh：launch.py 会自己申请 root，否则虚拟环境会变成 root 拥有"
fi

exec .venv/bin/python arpzebra/launch.py "$@"
