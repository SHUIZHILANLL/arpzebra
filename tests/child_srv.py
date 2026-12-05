# -*- coding: utf-8 -*-
"""测试用子进程：跑真实的 arzebra_v3.main()。
argv: mode(open|quiet) record_file port
mode=open 时把 webbrowser.open 换成写文件（避免真的弹出浏览器）"""
import os
import sys

mode, rec, port = sys.argv[1:4]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # 以 -I 启动时脚本目录不在路径里
import harness                      # 把后端目录加进 sys.path
if mode == "open":
    import webbrowser
    f = open(rec, "a", encoding="utf-8", buffering=1)
    webbrowser.open = lambda url, *a, **k: (f.write("BROWSER %s\n" % url), True)[1]
import arzebra_v3 as v3

v3.core.is_admin = lambda: True      # 测试 shell 不是管理员
sys.exit(v3.main(["--open-browser" if mode == "open" else "--no-browser", "--port", port]))
