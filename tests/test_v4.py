# -*- coding: utf-8 -*-
"""IPv4 嗅探线程的生命周期：不会到点静默退出，偶发异常不会永久死掉，停止后能退出。
不发包、不抓包：sniff 换成桩。"""
import threading
import time

from harness import REPO, check, finish
import arzebra_v2 as core

core.S["target"] = "10.0.0.50"
core.S["npf"] = "fake-npf"


def run_sniff(fake):
    """在子线程里跑 sniff_loop（它正常情况下不会自己返回），最多等 5 秒"""
    core.S["running"] = True
    core.S["err"] = ""
    core.sniff = fake
    t = threading.Thread(target=core.sniff_loop, daemon=True)
    t.start()
    t.join(5)
    return not t.is_alive()


print("\n== 1. 旧问题：嗅探到点返回后，线程不会再死掉 ==")
calls = {"n": 0}


def three_rounds(**kw):
    """模拟 3 次「到点返回」（相当于旧代码里过了 3 个 7200 秒）；第 3 次后用户点停止"""
    calls["n"] += 1
    if calls["n"] >= 3:
        core.S["running"] = False       # 没有循环的旧代码在第 1 次返回后线程就结束了


finished = run_sniff(three_rounds)
check("连续 3 次到点返回后线程仍活着，直到用户停止", calls["n"] == 3 and finished, calls["n"])

print("\n== 2. 偶发异常：记下错误，歇 1 秒继续，不永久退出 ==")
calls["n"] = 0


def flaky(**kw):
    calls["n"] += 1
    if calls["n"] == 2:
        raise OSError("模拟网卡句柄抖动")
    if calls["n"] >= 3:
        core.S["running"] = False


t0 = time.time()
finished = run_sniff(flaky)
check("第 2 次抛异常后仍有第 3 次（没有死在第 2 次）", calls["n"] == 3 and finished, calls["n"])
check("错误信息写进了 S['err']", "sniff:" in core.S["err"], core.S["err"])
check("异常后确实歇了一下再继续", time.time() - t0 >= 0.9, time.time() - t0)

print("\n== 3. 嗅探参数：只抓和目标有关的包 ==")
seen = {}


def record(**kw):
    seen.update(kw)
    core.S["running"] = False


run_sniff(record)
check("filter = host <目标IP>", seen.get("filter") == "host %s" % core.S["target"], seen.get("filter"))
check("单段时长 60 秒（停止后残留线程最多再活 60 秒，原来是 2 小时）", seen.get("timeout") == 60, seen.get("timeout"))

finish("嗅探线程")
