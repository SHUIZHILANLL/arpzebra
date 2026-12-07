#!/usr/bin/env python3
"""跑 tests/ 下的全部回归脚本。

每个脚本单独起一个进程：它们会替换模块里的函数（发包、系统查询），不能混在一个进程里。
都不需要管理员 / root，也不真发包。

用法：
  python tests/run_all.py           单元 + 集成回归
  python tests/run_all.py --e2e     再跑端到端测试（只在 Linux 上有意义，需要 root）
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = ("test_plat.py", "test_v6.py", "test_v4.py", "test_events.py", "test_unit.py")
PY = [sys.executable, "-X", "utf8"]


def run(args, **kw):
    print("\n" + "=" * 64 + "\n>> " + " ".join(os.path.basename(a) for a in args[:2]), flush=True)
    return subprocess.call(args, cwd=HERE, **kw)


failed = []
for name in ORDER:
    rc = run(PY + [os.path.join(HERE, name)])
    if rc:
        failed.append("%s（退出码 %d）" % (name, rc))

if "--e2e" in sys.argv:
    # 用当前这个解释器（已经有 scapy / flask），免得 sudo 之下换成系统的 python3
    rc = run(["bash", os.path.join(HERE, "netns_e2e.sh")], env=dict(os.environ, ARPZ_PY=sys.executable))
    if rc:
        failed.append("netns_e2e.sh（退出码 %d）" % rc)

print("\n" + "=" * 64)
print("全部通过" if not failed else "失败：" + "、".join(failed))
sys.exit(1 if failed else 0)
