#!/usr/bin/env python3
"""
arpZebra v3 - 前端重写版
复用 arzebra_v2 的全部后端 API，只提供新的、健壮的界面

用法:
  Windows   双击 START.bat（推荐：自动提权、清理残留、开浏览器）
  Linux     ./start.sh（推荐：自动 sudo、清理残留、开浏览器；需要图形界面）
  两个系统都可以直接运行（需要管理员 / root）:
    python arzebra_v3.py
    浏览器打开: http://127.0.0.1:5005/v3

选项:
  --open-browser  服务就绪后自动开浏览器（启动器用）
  --no-browser    不开浏览器
  --port N        换端口（默认 5005）

退出：Ctrl+C、kill（SIGTERM）、直接关终端，都会先恢复目标的 ARP/NDP
"""
import os
import signal
import sys
import threading
import time

# 动态加入本文件所在目录，确保 import 的是同目录的 arzebra_v2
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import arzebra_v2 as core          # 复用后端
import plat
from flask import jsonify, render_template_string

app = core.app
S = core.S

print("[v3] backend module:", core.__file__)

PAGE = r"""
<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>arpZebra v3</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0b0f16; --panel:#121821; --bd:#253044; --fg:#d8dee9; --dim:#7a8699;
  --ok:#2ea043; --warn:#d29922; --err:#f85149; --info:#388bfd; --acc:#a371f7;
}
body{background:var(--bg);color:var(--fg);font:13px/1.55 "Consolas","Menlo",monospace;padding:10px}

/* 顶栏 */
.topbar{display:flex;align-items:center;gap:10px;background:var(--panel);
  border:1px solid var(--bd);border-radius:8px;padding:8px 12px;margin-bottom:10px}
.topbar .title{color:var(--ok);font-weight:700;letter-spacing:2px;font-size:14px}
.topbar select{width:280px}
.topbar .mesh{color:var(--dim);font-size:12px}
.topbar .mesh b{color:var(--fg);font-weight:normal}
.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:20px;
  font-size:11px;border:1px solid var(--bd)}
.badge .dot{width:7px;height:7px;border-radius:50%;background:#3b4556}
.badge.on{border-color:var(--ok);color:var(--ok)}
.badge.on .dot{background:var(--ok);box-shadow:0 0 6px var(--ok)}
.badge.run{border-color:var(--acc);color:var(--acc)}
.badge.run .dot{background:var(--acc);box-shadow:0 0 6px var(--acc)}

input,select,textarea,button{
  background:#0a0e14;color:var(--fg);border:1px solid var(--bd);
  border-radius:5px;padding:6px 9px;font:inherit;font-size:12px;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--info)}
button{cursor:pointer;transition:all .12s;white-space:nowrap}
button:hover:not(:disabled){background:#1a2332;border-color:var(--info)}
button:disabled{opacity:.45;cursor:not-allowed}
button.pri{background:#1f6f3f;border-color:var(--ok);color:#d7f5e0;font-weight:600}
button.pri:hover:not(:disabled){background:#238636}
button.dan{background:#7d2020;border-color:var(--err);color:#ffd7d7;font-weight:600}
button.dan:hover:not(:disabled){background:#9e2a2a}

/* 布局 */
.wrap{display:grid;grid-template-columns:400px 1fr;gap:10px}
.card{background:var(--panel);border:1px solid var(--bd);border-radius:8px;
  padding:11px;margin-bottom:10px}
.card h3{font-size:11px;color:var(--info);letter-spacing:1.4px;
  text-transform:uppercase;margin-bottom:9px;font-weight:600;
  display:flex;justify-content:space-between;align-items:center}
.card h3 .cnt{color:var(--dim);font-size:10px;letter-spacing:0}

/* 按钮行 */
.btnrow{display:flex;gap:6px;margin-bottom:8px}
.btnrow button{flex:1}
.btnrow input{flex:1;min-width:0}

/* 设备表 */
#devWrap{max-height:300px;overflow-y:auto;border-top:1px solid var(--bd);margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:11.5px}
th{text-align:left;color:var(--dim);font-weight:normal;padding:5px 4px;
  border-bottom:1px solid var(--bd);font-size:10px;letter-spacing:.5px}
td{padding:5px 4px;border-bottom:1px solid #131a24}
tr.dev{cursor:pointer}
tr.dev:hover{background:#182130}
tr.sel{background:#1c3a5e !important;outline:1px solid var(--info)}
tr.dis{opacity:.38;cursor:not-allowed}
.tag{display:inline-block;padding:1px 5px;border-radius:3px;font-size:9px;
  margin-right:3px;background:#1c3a5e;color:#79c0ff}
.tag.gw{background:#3d2a06;color:#e3b341}
.tag.me{background:#12351f;color:#56d364}
.tag.w{background:#2d1b4e;color:#c297ff}
.tag.s{background:#0d2d4d;color:#6cb6ff}
.tag.p{background:#3d2a06;color:#f0c674}

/* 统计 */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:10px}
.stat{background:#0d131c;border:1px solid var(--bd);border-radius:6px;padding:8px;text-align:center}
.stat .v{font-size:19px;font-weight:700;line-height:1.15;color:var(--ok)}
.stat .v.acc{color:var(--acc)}
.stat .l{font-size:9.5px;color:var(--dim);letter-spacing:.8px;margin-top:2px}
canvas{width:100%;height:64px;display:block;margin:4px 0 8px;background:#0d131c;
  border:1px solid var(--bd);border-radius:6px}

/* 键值行 */
.kv{display:flex;justify-content:space-between;padding:3px 0;font-size:12px}
.kv .k{color:var(--dim)}
.kv .v{color:var(--fg)}
.mono{font-family:monospace;font-size:11px;color:var(--dim)}

/* DNS 列表 */
#dnsWrap{max-height:210px;overflow-y:auto}
#dnsWrap div{display:flex;gap:8px;padding:2.5px 0;border-bottom:1px solid #131a24;font-size:11.5px}
#dnsWrap .t{color:var(--dim);flex:0 0 62px}
#dnsWrap .q{flex:1;word-break:break-all}
#dnsWrap .q.hit{color:var(--ok)}
#dnsWrap .q.pass{color:#8b98ab}

/* 实时事件流 */
#evHead{display:flex;align-items:center;gap:8px;margin-bottom:8px}
#evFilter{width:auto;flex:1;font-size:11px;padding:4px 8px}
#evWrap{max-height:230px;overflow-y:auto;font-size:11px}
.evline{display:flex;gap:8px;padding:2.5px 0;border-bottom:1px solid #131a24;word-break:break-all}
.evline .t{color:var(--dim);flex:0 0 58px}
.evline .tag{flex:0 0 118px;font-family:monospace;overflow:hidden;text-overflow:ellipsis}
.evline .msg{flex:1;color:#8b98ab}
.evline.dns .tag{color:var(--bl)}   .evline.dns .msg{color:#9db8dd}
.evline.device .tag{color:var(--ok)}
.evline.spoof .tag{color:var(--acc,#a855f7);color:#c084fc}
.evline.hijack .tag{color:var(--yl)}
.evline.error .tag{color:var(--rd)} .evline.error .msg{color:#f0a8a3}
.evline.state .tag{color:var(--cy)}

/* 操作日志 */
#logWrap{max-height:150px;overflow-y:auto;font-size:11.5px;background:#0a0e14;
  border:1px solid var(--bd);border-radius:5px;padding:6px}
.logline{padding:1.5px 0;border-bottom:1px solid #10161f;word-break:break-all}
.logline .ts{color:#4b5563;margin-right:8px}
.logline.ok{color:#56d364}
.logline.err{color:#f85149}
.logline.warn{color:#e3b341}
.logline.info{color:#8b98ab}
.errbar{color:var(--err);font-size:11px;margin-top:6px;min-height:16px}

/* 步骤指引 */
.guide{display:flex;align-items:center;gap:6px;padding:9px 14px;
  background:#0d131c;border:1px solid var(--bd);border-radius:8px;
  margin-bottom:10px;font-size:12px;flex-wrap:wrap}
.guide .st{color:#4b5563;transition:.2s;white-space:nowrap}
.guide .st.on{color:var(--ok);font-weight:600}
.guide .st.done{color:#56d364}
.guide .st.on::before{content:"▸ "}
.guide .arw{color:#2d3748}
.guide .hint{margin-left:auto;color:var(--dim);font-size:11px}

/* 卡片说明 */
.card h3 .desc{color:#4b5563;font-size:10px;font-weight:normal;
  letter-spacing:0;text-transform:none;margin-left:8px}
.card h3 .qm{cursor:help;color:var(--info);font-size:11px;
  margin-left:6px;opacity:.7}
.card h3 .qm:hover{opacity:1}

/* 内联提示 */
.note{font-size:11px;color:var(--dim);line-height:1.6;
  margin-top:6px;padding:6px 8px;background:#0d131c;
  border-left:2px solid var(--bd);border-radius:0 4px 4px 0}
.note b{color:var(--fg);font-weight:500}
.note code{color:#79c0ff;font-family:Consolas,monospace;font-size:10.5px}

/* 教程折叠 */
.tut{background:var(--panel);border:1px solid var(--bd);
  border-radius:8px;margin-bottom:10px}
.tut summary{padding:10px 12px;cursor:pointer;font-size:11px;
  color:var(--info);letter-spacing:1px;text-transform:uppercase;
  list-style:none;user-select:none}
.tut summary::-webkit-details-marker{display:none}
.tut summary::before{content:"▸ "}
.tut[open] summary::before{content:"▾ "}
.tut[open] summary{border-bottom:1px solid var(--bd)}
.tut .tb{padding:12px;font-size:12px;line-height:1.8;color:var(--dim)}
.tut .tb h4{color:var(--fg);font-size:12px;margin:10px 0 4px}
.tut .tb h4:first-child{margin-top:0}
.tut .tb code{color:#79c0ff;background:#0a0e14;padding:1px 5px;
  border-radius:3px;font-family:Consolas,monospace;font-size:11px}
.tut .tb .warnx{color:var(--warn)}
.tut .tb .okx{color:var(--ok)}

</style>
</head>
<body>

<div class="topbar">
  <span class="title">arpZebra</span>
  <select id="ifSel"></select>
  <span class="mesh" id="mesh">加载中...</span>
  <span style="margin-left:auto" class="badge" id="bWatch"><span class="dot"></span><span id="bWatchT">未监听</span></span>
  <span class="badge" id="bRun"><span class="dot"></span><span id="bRunT">未运行</span></span>
</div>

<!-- 步骤指引 -->
<div class="guide" id="guide">
  <span class="st on" data-g="1">1 选网卡</span>
  <span class="arw">›</span>
  <span class="st" data-g="2">2 找设备</span>
  <span class="arw">›</span>
  <span class="st" data-g="3">3 点目标</span>
  <span class="arw">›</span>
  <span class="st" data-g="4">4 开始欺骗</span>
  <span class="hint" id="guideHint">从顶部选一个有局域网地址的网卡</span>
</div>

<!-- 教程 -->
<details class="tut">
  <summary>使用教程 / 常见问题</summary>
  <div class="tb">
    <h4>标准流程</h4>
    <div>
      ① 顶部网卡下拉选正在上网的那张（默认已选好），右上角会出现网络类型标记<br>
      ② 点 <code>开始监听</code> 或 <code>自动发现</code><br>
      ③ 设备列表出现手机后，<b>点那一行</b>（变蓝）<br>
      ④ 点 <code>▶ 开始欺骗</code>，手机刷视频，右侧数字开始涨
    </div>

    <h4>四种玩法</h4>
    <div>
      <span class="okx">只看流量</span>：什么都不用配，直接开始。能看到手机访问的所有域名。<br>
      <span class="okx">断掉某个 App</span>：DNS 规则填 <code>match: "bilibili"</code> → 点应用。手机 B 站打不开。<br>
      <span class="okx">换成我的页面</span>：DNS 规则填 <code>match: ".*"</code> + 启动「假页面」服务器。所有 HTTP 网站变成你的页面。<br>
      <span class="okx">全跳转</span>：DNS 只劫持测试域名（如 <code>neverssl</code>）+ 服务器选「302 跳转」填目标地址。
    </div>

    <h4>DNS 规则怎么写</h4>
    <div>
      <code>dns:</code><br>
      <code>&nbsp;&nbsp;- match: "bilibili"</code><br>
      <code>&nbsp;&nbsp;&nbsp;&nbsp;address: 192.168.1.100</code><br><br>
      · <code>match</code> 是<b>子串匹配</b>，写 <code>bilibili</code> 就匹配所有含这词的域名<br>
      · <code>address</code> 写 IP；也可写域名（自动解析成 IP）<br>
      · 精确匹配要写 <code>^app\.bilibili\.com$</code>（单反斜杠！双反斜杠会匹配失败）
    </div>

    <h4>常见问题</h4>
    <div>
      <span class="warnx">设备列表空</span> → 手机要连同一个 WiFi，且在产生流量<br>
      <span class="warnx">探测超时</span> → 手机 IP 可能变了，重新扫描<br>
      <span class="warnx">有包但 DNS 伪造 0</span> → 规则没点「应用」，或手机用 DoH 加密 DNS<br>
      <span class="warnx">手机断网恢复不了</span> → 点「停止」→ 清空 DNS 规则 → 应用<br>
      <span class="warnx">全劫持 + 302 跳转 = 死循环</span> → 目标域名也被劫持，只能跳转到没被劫持的域名
    </div>

    <h4>限制</h4>
    <div>
      · IPv4 走 ARP；IPv6 要选「IPv6/双栈」模式（NDP：RA+NA+双向转发+DNS），AP 有 RA Guard 时无效<br>
      · <b>HTTPS 站点劫持不到内容</b>（证书校验），只能断掉或报错<br>
      · 手机必须是「校园网客户端」，如果是「热点 AP」则无法欺骗<br>
      · 不同 AP 之间广播隔离，跨 AP 看不到设备
    </div>
  </div>
</details>

<div class="wrap">
  <!-- 左 -->
  <div>
    <div class="card">
      <h3>设备发现 <span class="cnt" id="devCnt">0 台</span></h3>
      <div class="note"><b>自动发现</b>=每15秒轮询已登记IP · <b>监听</b>=被动抓ARP广播 · <b>扫描</b>=主动扫/24（网关会代答干扰）</div>
      <div class="btnrow">
        <button id="btnAuto">◉ 自动发现</button>
        <button id="btnWatch">▶ 开始监听</button>
      </div>
      <div class="btnrow">
        <button id="btnScan">扫描 /24</button>
      </div>
      <div class="btnrow">
        <input id="manualIp" placeholder="手动输入 IP（加入持续探测）">
        <button id="btnProbe" style="flex:0 0 62px">探测</button>
      </div>
      <div class="errbar" id="probeMsg"></div>
      <div id="devWrap">
        <table>
          <thead><tr><th>IP</th><th>MAC</th><th>状态</th><th>来源</th></tr></thead>
          <tbody id="devBody">
            <tr><td colspan="4" style="text-align:center;color:#4b5563;padding:14px">
              点「自动发现」或「开始监听」</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h3>操作日志</h3>
      <div id="logWrap"><div class="logline info"><span class="ts">--:--:--</span>界面已加载</div></div>
    </div>
  </div>

  <!-- 右 -->
  <div>
    <div class="card">
      <h3>欺骗状态</h3>
      <div class="note">开始后目标的 IPv4 流量会经过本机。数字上涨说明生效；<b>DNS伪造</b>为0说明规则没应用或手机用了加密DNS</div>
      <div class="stats">
        <div class="stat"><div class="v" id="sElapsed">00:00:00</div><div class="l">运行时间</div></div>
        <div class="stat"><div class="v" id="sRx">0</div><div class="l">捕获包</div></div>
        <div class="stat"><div class="v" id="sFwd">0</div><div class="l">已转发</div></div>
        <div class="stat"><div class="v acc" id="sDns">0</div><div class="l">DNS 伪造</div></div>
      </div>
      <canvas id="flow"></canvas>
      <div class="kv"><span class="k">目标 IP</span><span class="v" id="kTgt">-</span></div>
      <div class="kv"><span class="k">目标 MAC</span><span class="v mono" id="kTmac">-</span></div>
      <div class="kv"><span class="k">流量 出/入</span><span class="v" id="kBytes">-</span></div>
      <div class="kv" id="v6row" style="display:none">
        <span class="k">IPv6 上行/下行</span><span class="v" id="k6">-</span></div>
      <div class="btnrow" style="margin-top:10px;margin-bottom:0">
        <select id="protoMode" style="flex:0 0 130px">
          <option value="v4">IPv4 (ARP)</option>
          <option value="v6">IPv6 (NDP)</option>
          <option value="both">双栈</option>
        </select>
        <button class="pri" id="btnStart" style="flex:1">▶ 开始欺骗</button>
        <button class="dan" id="btnStop">■ 停止</button>
      </div>
      <div class="errbar" id="errBox"></div>
    </div>

    <div class="card">
      <h3>DNS 规则 <span class="cnt" id="dnsCnt">0 条</span></h3>
      <div class="note"><b>match</b> 用子串（<code>bilibili</code>）最简单 · <b>address</b> 可写 IP 或域名 · 改完必须点「应用规则」</div>
      <div class="btnrow" style="flex-wrap:wrap">
        <button data-tpl="bili" style="flex:1 1 22%">B站</button>
        <button data-tpl="weixin" style="flex:1 1 22%">微信</button>
        <button data-tpl="all" style="flex:1 1 22%">全部</button>
        <button data-tpl="clear" style="flex:1 1 22%">清空</button>
      </div>
      <textarea id="dnsText" rows="5" style="width:100%;font-size:11.5px"
placeholder="dns:
  - match: &quot;bilibili&quot;
    address: 192.168.1.100"></textarea>
      <div class="btnrow" style="margin-top:8px;margin-bottom:0">
        <button id="btnDns">应用规则</button>
        <span class="mono" style="flex:1;text-align:right;align-self:center">
          用子串匹配最简单</span>
      </div>
    </div>

    <div class="card">
      <h3>劫持服务器 <span class="cnt" id="srvBadge">未启动</span></h3>
      <div class="note"><b>假页面</b>=返回 index.html · <b>302跳转</b>=跳到指定地址 · <b>反向代理</b>=转发真实内容（仅HTTP）</div>
      <div class="btnrow">
        <select id="srvMode" style="flex:2">
          <option value="fake">假页面（index.html）</option>
          <option value="redirect">302 跳转</option>
          <option value="proxy">反向代理（仅HTTP）</option>
        </select>
        <input id="srvPort" value="80" style="flex:0 0 62px;text-align:center">
      </div>
      <div class="btnrow" id="redirectRow">
        <input id="srvRedirect" placeholder="302 跳转目标，如 https://dazidazi.com/（仅302模式使用）"
               style="opacity:.45" title="只在 302 跳转模式下生效">
      </div>
      <div class="btnrow">
        <button id="btnSrvStart" class="pri">▶ 启动服务器</button>
        <button id="btnSrvStop" class="dan">■ 停止</button>
      </div>
      <div class="errbar" id="srvErr"></div>
      <div id="srvLog" style="max-height:150px;overflow-y:auto;font-size:11px;
           background:#0a0e14;border:1px solid var(--bd);border-radius:5px;
           padding:6px;margin-top:8px">
        <div style="color:#4b5563">等待请求...</div>
      </div>
    </div>

    <div class="card">
      <h3>实时 DNS <span class="cnt" id="dnsLogCnt">0</span></h3>
      <div id="dnsWrap"><div style="color:#4b5563">等待...</div></div>
    </div>

    <div class="card">
      <h3>实时事件 <span class="cnt" id="evCnt">0</span></h3>
      <div id="evHead">
        <select id="evFilter">
          <option value="">全部</option>
          <option value="dns.">DNS</option>
          <option value="device.">设备</option>
          <option value="spoof">欺骗启停</option>
          <option value="hijack">劫持请求</option>
          <option value="error">错误</option>
        </select>
        <span class="mono" style="font-size:10px">每秒刷新</span>
      </div>
      <div id="evWrap"><div style="color:#4b5563">等待...</div></div>
    </div>
  </div>
</div>

<script>
"use strict";

/* 全局错误捕获：任何 JS 错误都显示到页面上，方便排查 */
window.addEventListener('error', function(e){
  var box = document.getElementById('errBox');
  if(box) box.textContent = 'JS错误: ' + e.message + '  @' + (e.lineno||'?') + ':' + (e.colno||'?');
  console.error('JS ERROR:', e.message, e.filename, e.lineno, e.colno);
});
window.addEventListener('unhandledrejection', function(e){
  var box = document.getElementById('errBox');
  if(box) box.textContent = 'Promise错误: ' + (e.reason && e.reason.message ? e.reason.message : e.reason);
  console.error('PROMISE ERROR:', e.reason);
});

/* ---------- 工具 ---------- */
const $ = id => document.getElementById(id);

function nowTs(){
  const d = new Date();
  const p = n => String(n).padStart(2,'0');
  return p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
}

function log(msg, type){
  const box = $('logWrap');
  const el = document.createElement('div');
  el.className = 'logline ' + (type || 'info');
  const ts = document.createElement('span');
  ts.className = 'ts'; ts.textContent = nowTs();
  el.appendChild(ts);
  el.appendChild(document.createTextNode(msg));
  box.insertBefore(el, box.firstChild);
  while(box.children.length > 120) box.removeChild(box.lastChild);
}

/* 统一请求：带超时，后端卡住也不会永远等 */
async function call(path, body, timeoutMs){
  const ctl = new AbortController();
  const limit = timeoutMs || 12000;
  const timer = setTimeout(() => ctl.abort(), limit);
  try{
    const opt = { signal: ctl.signal };
    if(body !== undefined){
      opt.method = 'POST';
      opt.headers = {'Content-Type':'application/json'};
      opt.body = JSON.stringify(body);
    }
    const r = await fetch(path, opt);
    const d = await r.json();
    return d;
  }catch(e){
    if(e && e.name === 'AbortError'){
      return {ok:false, error:'请求超时('+(limit/1000)+'秒)'};
    }
    return {ok:false, error:'网络错误: '+(e && e.message ? e.message : e)};
  }finally{
    clearTimeout(timer);
  }
}

/* 按钮忙碌包装：结束立刻恢复文字，不依赖 poll */
async function busy(btn, busyText, fn){
  if(btn.disabled) return;
  // 记住原文字（首次）
  if(!btn.getAttribute('data-orig')){
    btn.setAttribute('data-orig', btn.textContent);
  }
  btn.disabled = true;
  btn.textContent = busyText;
  try{
    await fn();
  }catch(e){
    log('异常: '+e.message, 'err');
  }finally{
    btn.disabled = false;
    const o = btn.getAttribute('data-orig');
    if(o) btn.textContent = o;     // 立刻恢复，不等 poll
    setTimeout(()=>{ pollOnce().catch(()=>{}); }, 50);
  }
}

/* ---------- 状态 ---------- */
let ifaces = [];
let selected = null;          // 选中的目标 IP
let lastDevKey = '';          // 设备列表缓存键
let lastErr = '';             // 后端错误去重
const ENTERED = new Set();    // 已记录过的设备，避免日志刷屏

/* ---------- 网卡 ---------- */
async function loadIfaces(){
  const d = await call('/api/ifaces');
  if(!d.ok){ log('获取网卡失败: '+d.error, 'err'); return; }
  ifaces = d.ifaces || [];
  const sel = $('ifSel');
  sel.innerHTML = '';
  ifaces.forEach((x,i)=>{
    const o = document.createElement('option');
    o.value = i;
    o.textContent = x.desc + '  (' + x.ip + ')';
    sel.appendChild(o);
  });
  if(!ifaces.length){ log('没有可用网卡', 'err'); return; }

  // 自动选网卡：默认路由那张 → 无线网卡 → 第一张
  let idx = ifaces.findIndex(x => x.default);
  if(idx < 0) idx = ifaces.findIndex(x => (x.ip||'').startsWith(CAMPUS_PREFIX));
  if(idx < 0) idx = ifaces.findIndex(x => /Realtek|WiFi|Wireless/i.test(x.desc||''));
  if(idx < 0) idx = 0;
  sel.value = idx;
  await applyIface();
}

async function applyIface(){
  const i = parseInt($('ifSel').value, 10) || 0;
  const w = ifaces[i];
  if(!w) return;
  const d = await call('/api/select', w);
  if(!d.ok){ log('选网卡失败: '+d.error, 'err'); return; }
  const tag = netTag(d.my_ip);
  $('mesh').innerHTML = 'IP <b>'+(d.my_ip||'-')+'</b> · 网关 <b>'+(d.gateway||'-')+'</b>'+tag;
  log('网卡已选: '+w.desc+(tag?' '+tag.replace(/<[^>]+>/g,''):''), 'ok');
  if(!netOk(d.my_ip)){
    log('注意：当前不是校园网段，可能只有 2 台设备（AP 隔离）', 'warn');
  }
}

/* 网络环境识别
   CAMPUS_PREFIX 是"校园网"的网段前缀，默认 172.20.（私有地址段 172.16.0.0/12 的常见用法）
   换网络时改这一行即可
   HOTSPOT_PREFIXES 是各厂商手机热点的默认网段（公开知识，不是环境特有）：
     10.129./10.185.  Android 常见
     192.168.43.      Android 标准
     172.20.10.       iPhone 标准
*/
var CAMPUS_PREFIX = '172.20.';
var HOTSPOT_PREFIXES = ['10.129.', '10.185.', '192.168.43.', '172.20.10.'];

function isHotspot(ip){
  for(var i=0;i<HOTSPOT_PREFIXES.length;i++){
    if(ip.startsWith(HOTSPOT_PREFIXES[i])) return true;
  }
  return false;
}
function netTag(ip){
  if(!ip) return '';
  if(isHotspot(ip)) return ' <span style="color:#d29922">[手机热点·AP隔离]</span>';
  if(ip.startsWith(CAMPUS_PREFIX)) return ' <span style="color:#2ea043">[校园网]</span>';
  if(ip.startsWith('192.168.')) return ' <span style="color:#388bfd">[家用路由]</span>';
  if(ip.startsWith('10.')) return ' <span style="color:#d29922">[内网]</span>';
  return '';
}
function netOk(ip){
  if(!ip) return false;
  if(isHotspot(ip)) return false;                              // 热点：AP 隔离，做不了
  if(ip.startsWith(CAMPUS_PREFIX)) return true;                // 校园网
  if(ip.startsWith('192.168.')) return true;                   // 家用路由
  return false;
}

/* select 不能用 busy（会清空选项），单独处理 */
$('ifSel').onchange = async () => {
  try{ await applyIface(); }
  catch(e){ log('切换网卡异常: '+e.message, 'err'); }
};

/* ---------- 自动发现 ---------- */
$('btnAuto').onclick = () => busy($('btnAuto'), '切换中...', async () => {
  const on = $('btnAuto').classList.contains('pri');
  const d = on
    ? await call('/api/auto/stop', {})
    : await call('/api/auto/start', {});
  if(d.ok){
    log(on ? '自动发现已关闭' : '自动发现已开启（每 15 秒轮询已知 IP）', 'ok');
  }else{
    log('自动发现切换失败: '+d.error, 'err');
  }
  await pollOnce();
});

/* ---------- 监听 ---------- */
$('btnWatch').onclick = () => busy($('btnWatch'), '处理中...', async () => {
  const running = $('bWatch').classList.contains('on');
  const d = running
    ? await call('/api/watch/stop', {})
    : await call('/api/watch/start', {});
  if(d.ok) log(running ? '监听已停止' : '监听已启动', 'ok');
  else log('监听操作失败: '+d.error, 'err');
  await pollOnce();
});

/* ---------- 扫描 ---------- */
$('btnScan').onclick = () => busy($('btnScan'), '扫描中...', async () => {
  const d = await call('/api/scan', {});
  if(!d.ok){ log('扫描失败: '+d.error, 'err'); $('probeMsg').textContent = d.error; return; }
  log(`扫描 ${d.scanned} · 响应 ${d.total} · 代答 ${d.spoofed} · 新增 ${d.found}`, 'ok');
  $('probeMsg').textContent = `扫描 ${d.scanned}：真实设备 ${d.found} 台`;
  await pollOnce();
});

/* ---------- 探测（同时加入自动探测候选）---------- */
$('btnProbe').onclick = () => busy($('btnProbe'), '...', async () => {
  const ip = $('manualIp').value.trim();
  if(!ip){ log('请输入目标 IP', 'warn'); return; }
  // 先加入候选，这样即使现在离线，自动发现也会持续探测它
  await call('/api/add', {ip});
  const d = await call('/api/probe', {ip});
  if(!d.ok){
    log('探测失败: '+d.error+'（已加入候选，上线后会自动出现）', 'warn');
    $('probeMsg').textContent = ip+' 当前离线，已加入自动探测列表';
    return;
  }
  if(d.is_gateway){
    log(ip+' 返回网关 MAC，目标可能离线', 'warn');
    $('probeMsg').textContent = ip+' → 网关 MAC（离线或代答）';
    return;
  }
  selected = d.ip;
  log(`探测成功 ${d.ip} → ${d.mac}`, 'ok');
  $('probeMsg').textContent = `✓ ${d.ip}  ${d.mac}  已设为目标`;
  await pollOnce();
});

/* ---------- DNS 规则模板 ---------- */
const DNS_TPL = {
  bili: 'dns:\n  - match: "bilibili"\n    address: HOSTIP\n  - match: "bilivideo"\n    address: HOSTIP\n  - match: "hdslb"\n    address: HOSTIP',
  weixin: 'dns:\n  - match: "weixin"\n    address: HOSTIP\n  - match: "wechat"\n    address: HOSTIP\n  - match: "qq.com"\n    address: HOSTIP',
  all: 'dns:\n  - match: ".*"\n    address: HOSTIP',
  clear: ''
};

document.querySelectorAll('[data-tpl]').forEach(btn=>{
  btn.onclick = ()=>{
    const k = btn.getAttribute('data-tpl');
    const ip = ($('mesh').textContent.match(/(\d+\.\d+\.\d+\.\d+)/) || [])[1] || '192.168.1.100';
    const txt = (DNS_TPL[k] || '').replace(/HOSTIP/g, ip);
    $('dnsText').value = txt;
    log('已填入模板: ' + k + '（IP=' + ip + '）', 'info');
  };
});

/* ---------- 劫持服务器 ---------- */
$('srvMode').onchange = ()=>{
  const isRedirect = ($('srvMode').value === 'redirect');
  $('srvRedirect').style.opacity = isRedirect ? '1' : '.45';
  $('srvRedirect').style.borderColor = isRedirect ? 'var(--ok)' : '';
  if(isRedirect){
    $('srvRedirect').focus();
  }
};

$('btnSrvStart').onclick = () => busy($('btnSrvStart'), '启动中...', async () => {
  const mode = $('srvMode').value;
  const port = parseInt($('srvPort').value, 10) || 80;
  const redirect = $('srvRedirect').value.trim();
  if(mode === 'redirect' && !redirect){
    log('跳转模式必须填写目标地址', 'warn');
    $('srvErr').textContent = '请填写跳转目标';
    return;
  }
  const d = await call('/api/server/start', {mode, port, redirect});
  if(d.ok){
    log(`劫持服务器已启动: ${mode} :${port}`, 'ok');
    if(d.warn){
      log('自动修复: ' + d.warn, 'warn');
      $('srvErr').textContent = d.warn;
      $('srvErr').style.color = 'var(--warn)';
    } else {
      $('srvErr').textContent = '';
      $('srvErr').style.color = '';
    }
  } else {
    log('启动失败: ' + d.error, 'err');
    $('srvErr').textContent = d.error;
    $('srvErr').style.color = 'var(--err)';
  }
  await pollServer();
});

$('btnSrvStop').onclick = () => busy($('btnSrvStop'), '停止中...', async () => {
  const d = await call('/api/server/stop', {});
  if(d.ok) log('劫持服务器已停止', 'ok');
  await pollServer();
});

async function pollServer(){
  const d = await call('/api/server/status');
  if(!d || !d.ok) return;
  const badge = $('srvBadge');
  if(d.running){
    badge.innerHTML = '<span style="color:#2ea043">● 运行中 :' + d.port + ' [' + d.mode + ']</span>';
  } else {
    badge.innerHTML = '<span style="color:#6b7280">未启动</span>';
  }
  if(d.error) $('srvErr').textContent = d.error;

  const box = $('srvLog');
  if(d.log && d.log.length){
    box.innerHTML = d.log.map(x=>{
      const host = (x.host || '-').replace(/</g,'&lt;').slice(0, 34);
      const path = (x.path || '/').replace(/</g,'&lt;').slice(0, 30);
      return '<div style="border-bottom:1px solid #131a24;padding:2px 0">'
           + '<span style="color:#4b5563">' + x.t + '</span> '
           + '<span style="color:#79c0ff">' + x.m + '</span> '
           + '<span style="color:#d8dee9">' + x.client + '</span> '
           + '<span style="color:#56d364">' + host + '</span>'
           + '<span style="color:#8b98ab">' + path + '</span></div>';
    }).join('');
  } else if(d.running){
    box.innerHTML = '<div style="color:#4b5563">运行中，等待请求...</div>';
  }
}

/* ---------- DNS 规则 ---------- */
$('btnDns').onclick = () => busy($('btnDns'), '应用中...', async () => {
  const d = await call('/api/dns', {text: $('dnsText').value});
  if(d.ok) log('DNS 规则已应用：'+d.count+' 条', 'ok');
  else log('规则应用失败: '+d.error, 'err');
});

/* ---------- 开始/停止 ---------- */
$('btnStart').onclick = () => busy($('btnStart'), '启动中...', async () => {
  if(!selected && $('protoMode').value !== 'v6'){
    log('请先从设备列表选择一个目标', 'warn');
    alert('请先选择目标设备');
    return;
  }
  const proto = $('protoMode').value;
  let okAll = true;

  // IPv4
  if(proto === 'v4' || proto === 'both'){
    const d = await call('/api/start', {target: selected});
    if(!d.ok){
      log('IPv4 启动失败: ' + d.error, proto === 'both' ? 'warn' : 'err');
      if(proto === 'v4') okAll = false;
    } else {
      log(`IPv4 已启动 目标 ${d.target}`, 'ok');
    }
  }

  // IPv6
  if(proto === 'v6' || proto === 'both'){
    const d6 = await call('/api/v6/start', {target: selected || null}, 20000);
    if(!d6.ok){
      log('IPv6 启动失败: ' + d6.error, proto === 'both' ? 'warn' : 'err');
      if(proto === 'v6') okAll = false;
    } else {
      log(`IPv6 已启动  网关LL=${d6.gw_ll || '?'}`, 'ok');
      if(d6.gw_mac) log('网关 MAC 获取成功: ' + d6.gw_mac, 'ok');
    }
  }

  if(okAll){ $('errBox').textContent = ''; }
  await pollOnce();
});

$('btnStop').onclick = () => busy($('btnStop'), '停止中...', async () => {
  await call('/api/stop', {}, 20000);
  await call('/api/v6/stop', {}, 15000);
  log('已全部停止，ARP/NDP 已恢复', 'ok');
  $('errBox').textContent = '';
  await pollOnce();
});

/* ---------- 渲染 ---------- */

function fmtHms(s){
  const h = String(Math.floor(s/3600)).padStart(2,'0');
  const m = String(Math.floor(s%3600/60)).padStart(2,'0');
  const x = String(s%60).padStart(2,'0');
  return h+':'+m+':'+x;
}
function fmtKb(n){
  return n > 1048576 ? (n/1048576).toFixed(1)+' MB' : (n/1024).toFixed(1)+' KB';
}

function renderBadges(d){
  const bw = $('bWatch'), br = $('bRun');
  bw.classList.toggle('on', !!d.watching);
  $('bWatchT').textContent = d.watching ? '监听中' : '未监听';
  br.classList.toggle('run', !!d.running);
  $('bRunT').textContent = d.running ? '欺骗中' : '未运行';

  $('btnWatch').textContent = d.watching ? '■ 停止监听' : '▶ 开始监听';
  $('btnStart').disabled = !!d.running;
  $('btnStop').disabled = !d.running;

  // 自动发现按钮
  const autoOn = !!(d.auto && d.auto.enabled);
  const btnA = $('btnAuto');
  if(autoOn){
    btnA.classList.add('pri');
    btnA.textContent = '◉ 自动发现中';
    if(d.auto.rounds !== undefined){
      $('probeMsg').textContent = '自动发现：第 '+d.auto.rounds+' 轮，命中 '+d.auto.hits+' 次';
    }
  }else{
    btnA.classList.remove('pri');
    btnA.textContent = '◉ 自动发现';
  }

  // 步骤指引
  updateGuide(d);
}

/* 步骤指引高亮 */
const GUIDE_HINTS = [
  '从顶部下拉选一个有局域网地址的网卡',
  '点「开始监听」或「自动发现」来找设备',
  '在设备列表里点一下目标那一行（会变蓝）',
  '点「▶ 开始欺骗」，然后让目标刷视频'
];
function updateGuide(d){
  const steps = document.querySelectorAll('#guide .st');
  if(!steps.length) return;
  const done = [
    !!((d.my_ip||'').length),
    !!((d.devices||[]).length),
    !!selected,
    !!d.running
  ];
  let cur = 0;
  for(let i=0;i<done.length;i++){ if(!done[i]){ cur = i; break; } if(i===done.length-1) cur = 3; }
  steps.forEach((el, i)=>{
    el.classList.remove('on','done');
    if(i === cur && !done[i]) el.classList.add('on');
    else if(done[i]) el.classList.add('done');
    else if(i === cur) el.classList.add('on');
  });
  const h = $('guideHint');
  if(h) h.textContent = GUIDE_HINTS[cur] || '';
}

function renderStats(d){
  $('sElapsed').textContent = fmtHms(d.elapsed||0);
  $('sRx').textContent = d.rx||0;
  $('sFwd').textContent = d.fwd||0;
  $('sDns').textContent = d.dns_spoofed||0;
  $('kTgt').textContent = d.target || '-';
  $('kTmac').textContent = d.target_mac || '-';
  $('kBytes').textContent = fmtKb(d.bytes_out||0)+' / '+fmtKb(d.bytes_in||0);
  $('errBox').textContent = d.err || '';

  // 后端错误去重，避免每秒刷屏
  const e = d.err || '';
  if(e && e !== lastErr){ log('后端错误: '+e, 'err'); }
  lastErr = e;

  drawFlow(d.flow || []);
}

function drawFlow(arr){
  const c = $('flow');
  const ctx = c.getContext('2d');
  const w = c.width = c.clientWidth;
  const h = c.height = 64;
  ctx.clearRect(0,0,w,h);
  if(!arr.length) return;
  const mx = Math.max(1, ...arr);
  ctx.beginPath();
  ctx.strokeStyle = '#2ea043';
  ctx.lineWidth = 1.5;
  arr.forEach((v,i)=>{
    const x = i/(arr.length-1)*(w-2)+1;
    const y = h - (v/mx)*(h-10) - 4;
    if(i===0) ctx.moveTo(x,y); else ctx.lineTo(x,y);
  });
  ctx.stroke();
  ctx.lineTo(w,h); ctx.lineTo(0,h); ctx.closePath();
  ctx.fillStyle = 'rgba(46,160,67,.12)';
  ctx.fill();
}

function renderDevices(d){
  let devs = (d.devices || []).slice();

  // 前端补充「网关」和「本机」，即使是热点也能看到 2 条，不会显示成空
  const hasGw = devs.some(x => x.ip === d.gateway);
  const hasMe = devs.some(x => x.ip === d.my_ip);
  if(d.gateway && !hasGw){
    devs.push({ip: d.gateway, mac: d.gateway_mac || '?', hits: 0,
               idle: 0, source: 'gateway', _gw: true});
  }
  if(d.my_ip && !hasMe){
    devs.push({ip: d.my_ip, mac: d.my_mac || '?', hits: 0,
               idle: 0, source: 'me', _me: true});
  }

  $('devCnt').textContent = devs.length + ' 台';

  // 新设备写日志
  devs.forEach(x=>{
    if(x._gw || x._me) return;
    const key = x.ip+'|'+x.mac;
    if(!ENTERED.has(key)){
      ENTERED.add(key);
      log('发现设备 '+x.ip+'  '+x.mac, 'info');
    }
  });

  const key = JSON.stringify(devs.map(x=>[x.ip,x.mac,x.hits,x.source]));
  if(key === lastDevKey) return;
  lastDevKey = key;

  const tb = $('devBody');
  if(!devs.length){
    tb.innerHTML = '<tr><td colspan="4" style="text-align:center;color:#4b5563;padding:14px">暂无设备，点「自动发现」</td></tr>';
    return;
  }
  tb.innerHTML = '';
  devs.forEach(dv=>{
    const tr = document.createElement('tr');
    const isGw = dv._gw || dv.ip === d.gateway;
    const isMe = dv._me || dv.ip === d.my_ip;
    const disabled = isGw || isMe;
    tr.className = 'dev' + (disabled?' dis':'') + (dv.ip===selected?' sel':'');

    const srcClass = {watch:'w', scan:'s', probe:'p', auto:'p',
                      history:'s', manual:'w', gateway:'gw', me:'me'}[dv.source] || 'w';
    let tags = '';
    if(isGw) tags += '<span class="tag gw">网关</span>';
    else if(isMe) tags += '<span class="tag me">本机</span>';
    else tags += '<span class="tag '+srcClass+'">'+dv.source+'</span>';

    // 在线状态
    const idle = dv.idle || 0;
    let stateHtml;
    if(dv.mac === '?') stateHtml = '<span style="color:#6b7280">未知</span>';
    else if(isGw || isMe) stateHtml = '<span style="color:#8b98ab">—</span>';
    else if(idle < 30) stateHtml = '<span style="color:#56d364">● 在线</span>';
    else if(idle < 300) stateHtml = '<span style="color:#e3b341">' + Math.floor(idle/60) + '分前</span>';
    else if(idle < 7200) stateHtml = '<span style="color:#8b98ab">' + Math.floor(idle/60) + '分前</span>';
    else if(idle < 86400) stateHtml = '<span style="color:#6b7280">' + Math.floor(idle/3600) + '小时前</span>';
    else stateHtml = '<span style="color:#6b7280">离线</span>';

    tr.innerHTML = '<td>'+dv.ip+'</td>'
                 + '<td class="mono">'+dv.mac+'</td>'
                 + '<td>'+stateHtml+'</td>'
                 + '<td>'+tags+'</td>';

    if(!disabled){
      tr.onclick = () => {
        selected = dv.ip;
        $('manualIp').value = dv.ip;
        $('probeMsg').textContent = '已选目标: '+dv.ip;
        log('已选目标 '+dv.ip, 'ok');
        lastDevKey = '';
        renderDevices(d);
      };
    }
    tb.appendChild(tr);
  });
}

function renderDns(d){
  const rules = d.dns_rules || [];
  $('dnsCnt').textContent = rules.length + ' 条';

  const logArr = d.dns_log || [];
  $('dnsLogCnt').textContent = logArr.length;

  const box = $('dnsWrap');
  if(!logArr.length) return;

  let html = '';
  logArr.slice(0, 26).forEach(x=>{
    let hit = false;
    for(const r of rules){
      try{ if(new RegExp(r.pattern).test(x.q)){ hit = true; break; } }catch(e){}
    }
    html += '<div><span class="t">'+x.t+'</span>'
          + '<span class="q '+(hit?'hit':'pass')+'">'+(hit?'✓ ':'')+x.q+'</span></div>';
  });
  box.innerHTML = html;
}

/* ---------- 统一事件流 ---------- */
let evCursor = 0;          // 游标：只拉 id 比它大的增量
const evBuf = [];          // 客户端事件缓冲（最新在前渲染，上限 300）
const EV_MAX = 300, EV_SHOW = 80;

function evClass(tag){
  if(tag.startsWith('dns.')) return 'dns';
  if(tag.startsWith('device.')) return 'device';
  if(tag.startsWith('spoof') || tag === 'v6.start' || tag === 'v6.stop' || tag === 'restore.done') return 'spoof';
  if(tag.startsWith('hijack') || tag.startsWith('server.')) return 'hijack';
  if(tag === 'error') return 'error';
  return 'state';
}

function renderEvents(){
  const f = $('evFilter').value;
  const rows = evBuf.filter(e => !f || e.tag.startsWith(f)).slice(0, EV_SHOW);
  $('evCnt').textContent = String(evBuf.length);
  if(!rows.length){
    $('evWrap').innerHTML = '<div style="color:#4b5563">暂无事件...</div>';
    return;
  }
  const esc = s => String(s).replace(/</g,'&lt;').replace(/>/g,'&gt;');
  $('evWrap').innerHTML = rows.map(e=>{
    let msg;
    const d = e.data || {};
    if(e.tag === 'dns.query')        msg = esc(d.name) + (d.hit ? '  [命中规则]' : '');
    else if(e.tag === 'dns.spoofed') msg = esc(d.name) + '  →  ' + esc(d.addr || '(NODATA)');
    else if(e.tag === 'device.new')  msg = esc(d.ip) + '  @ ' + esc(d.mac) + '  (' + esc(d.source || '') + ')';
    else if(e.tag === 'error')       msg = esc(d.message || '');
    else msg = esc(Object.entries(d).map(([k,v]) => k + '=' + v).join('  '));
    return '<div class="evline ' + evClass(e.tag) + '">'
         + '<span class="t">' + esc(e.t) + '</span>'
         + '<span class="tag">' + esc(e.tag) + '</span>'
         + '<span class="msg">' + msg + '</span></div>';
  }).join('');
}

async function pollEvents(){
  const d = await call('/api/events?from=' + evCursor + '&n=200');
  if(!d || !d.ok) return;
  evCursor = d.cursor || evCursor;
  if(d.events && d.events.length){
    evBuf.unshift(...d.events.slice().reverse());   // 新的插前面
    if(evBuf.length > EV_MAX) evBuf.length = EV_MAX;
    renderEvents();
  } else if(evBuf.length){
    renderEvents();                                  // 过滤器切了也要重画
  }
}

$('evFilter').onchange = renderEvents;

/* ---------- 轮询 ---------- */
async function pollOnce(){
  const d = await call('/api/stats');
  if(!d || !d.ok) return;
  try{ renderBadges(d); }catch(e){ log('badge渲染错误: '+e.message,'err'); }
  try{ renderStats(d); }catch(e){ log('stats渲染错误: '+e.message,'err'); }
  try{ renderDevices(d); }catch(e){ log('dev渲染错误: '+e.message,'err'); }
  try{ renderDns(d); }catch(e){ log('dns渲染错误: '+e.message,'err'); }
}

async function poll(){
  try{
    const d = await call('/api/stats');
    if(!d || !d.ok) return;
    try{ renderBadges(d); }catch(e){}
    try{ renderStats(d); }catch(e){}
    try{ renderDevices(d); }catch(e){}
    try{ renderDns(d); }catch(e){}
  }catch(e){}
  try{ await pollServer(); }catch(e){}
  try{ await pollV6(); }catch(e){}
  try{ await pollEvents(); }catch(e){}
}

/* IPv6 状态轮询 */
async function pollV6(){
  const v = await call('/api/v6/status');
  if(!v || !v.ok) return;
  const row = $('v6row');
  if(v.running){
    if(row){
      row.style.display = 'flex';
      $('k6').textContent = v.up + ' / ' + v.down +
        '  (转发 ' + v.fwd_up + '/' + v.fwd_down +
        '，网关NA ' + (v.na_gw||0) +
        (v.target ? '，目标 ' + v.target : '') + ')';
    }
    // 显示 IPv6 状态徽章（复用监听徽章位置）
    $('bWatchT').textContent = 'IPv6 运行中';
    $('bWatch').classList.add('on');
    $('btnStop').disabled = false;
    $('btnStart').disabled = true;
    if(v.err) $('errBox').textContent = 'IPv6: ' + v.err;
  } else {
    if(row) row.style.display = 'none';
  }
}

/* ---------- 启动 ---------- */
(async function init(){
  log('正在加载网卡...', 'info');
  await loadIfaces();
  await pollOnce();
  setInterval(poll, 1000);
})();
</script>
</body>
</html>
"""


@app.route("/v3")
def page_v3():
    return render_template_string(PAGE)


# ---------- 让根路径 "/" 也返回 v3 界面 ----------
# 不删路由（删了会导致 KeyError），直接覆盖 v2 的 index 视图函数
try:
    app.view_functions["index"] = lambda: render_template_string(PAGE)
except Exception:
    pass


@app.route("/api/v3/health")
def api_v3_health():
    return jsonify({"ok": True, "ts": time.time(),
                    "iface": S.get("desc"), "my_ip": S.get("myip"),
                    "watching": S.get("watching"), "running": S.get("running")})


# ---------- 启动 / 退出 ----------

PORT = 5005          # 固定端口：启动器靠它识别「已在运行」


def _open_when_ready(port, timeout=30):
    """服务就绪后自动开浏览器（固定延时不可靠：启动慢时会开到空白页）"""
    import json
    import urllib.request
    health = "http://127.0.0.1:%d/api/v3/health" % port
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(health, timeout=1) as r:
                if json.loads(r.read()).get("ok"):
                    break
        except Exception:
            time.sleep(0.3)
    else:
        return
    try:
        plat.open_browser("http://127.0.0.1:%d/v3" % port)
    except Exception:
        pass       # 没有图形界面 / 没有浏览器：不耽误服务本身


_BUSY = {"restore": False}


def _say(text):
    """打印退出信息。终端已经没了（关窗口之后）时 print 会抛错，不能让它打断后面的清理"""
    try:
        print(text)
    except Exception:
        pass


def _restore_all(fast=False):
    """退出前把目标网络恢复原状：IPv4 ARP 表 + 撤销 IPv6 假路由 + 内核转发开关。
    返回退出前是否有正在进行的会话"""
    was_active = bool(S.get("running") or core._V6.get("running"))
    _BUSY["restore"] = True
    try:
        S["running"] = False
        S["_stop_watch"] = True
        if not fast:
            time.sleep(0.2)       # 让欺骗循环把当前这一轮发完
        core.restore_arp(fast=fast)
        if core._V6.get("running"):
            core._v6_stop(fast=fast)
        core.kernel_fwd_off()
    finally:
        _BUSY["restore"] = False
    return was_active


def _install_close_guard():
    """控制台窗口被直接关掉（点 X）时也走一遍快速恢复。
    Python 默认不处理这个事件，进程被直接结束，目标的 ARP 表就停在被欺骗的状态"""
    if plat.NAME != "win":
        return
    try:
        import ctypes
        handler_t = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

        def on_ctrl(ev):
            # 2=关闭窗口 5=注销 6=关机：系统只给约 5 秒，走无等待的快速恢复
            if ev in (2, 5, 6):
                _restore_all(fast=True)
            return False        # 交回系统默认处理（正常结束进程）

        # 必须一直持有回调对象的引用，否则会被回收
        globals()["_CLOSE_GUARD"] = handler_t(on_ctrl)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(globals()["_CLOSE_GUARD"], True)
    except Exception:
        pass


def _install_linux_signals():
    """Linux：kill、关终端时也要恢复。
    SIGTERM / SIGQUIT（Ctrl+\\）走和 Ctrl+C 一样的路径；
    SIGHUP（关终端）之后终端已经没了，先做快速恢复再直接退出"""
    def _on_term(signum, frame):
        if not _BUSY["restore"]:       # 正在恢复时又来一个信号，不要打断
            raise KeyboardInterrupt

    def _on_hup(signum, frame):
        _restore_all(fast=True)
        os._exit(0)

    for sg, fn in ((signal.SIGTERM, _on_term), (signal.SIGQUIT, _on_term),
                   (signal.SIGHUP, _on_hup)):
        try:
            signal.signal(sg, fn)
        except (ValueError, OSError, AttributeError):
            pass


def _port_bindable(port):
    """先探一下端口能不能绑。Werkzeug 绑不上时只打一句系统错误就 exit(1)，
    异常不会抛到调用方，所以明确提示要在这里给"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def main(argv=None):
    """服务器生命周期：权限检查 → 就绪后开浏览器 → Ctrl+C / 关窗口时恢复 ARP/NDP"""
    argv = list(sys.argv[1:] if argv is None else argv)
    port = PORT
    if "--port" in argv:
        try:
            port = int(argv[argv.index("--port") + 1])
        except (IndexError, ValueError):
            print("[X] --port 后面要跟一个数字")
            return 2
    if not core.is_admin():
        print("[!] 需要%s：%s" % ("root 权限" if plat.NAME == "linux" else "管理员权限",
                                 plat.admin_hint()))
        return 1
    if not _port_bindable(port):
        print("[X] 端口 %d 起不来（被别的程序占用，或没有权限）。" % port)
        print("    查看占用者：%s" % plat.port_hint(port))
        return 1

    print("=" * 56)
    print("  arpZebra v3")
    print("  浏览器打开: http://127.0.0.1:%d/v3" % port)
    print("  Ctrl+C 停止（自动恢复 ARP/NDP；直接关终端或 kill 也会恢复）")
    print("=" * 56)

    _install_close_guard()
    # Ctrl+Break 默认不恢复直接退出；让它走和 Ctrl+C 一样的路径
    # （signal 只能在主线程用；被嵌到别的线程里跑时跳过即可）
    if hasattr(signal, "SIGBREAK"):
        def _on_break(signum, frame):
            raise KeyboardInterrupt
        try:
            signal.signal(signal.SIGBREAK, _on_break)
        except ValueError:
            pass
    if plat.NAME == "linux":
        _install_linux_signals()

    if "--open-browser" in argv and "--no-browser" not in argv:
        threading.Thread(target=_open_when_ready, args=(port,), daemon=True).start()

    try:
        app.run(host="127.0.0.1", port=port, threaded=True, debug=False)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if _restore_all():
                _say("\n[+] 已恢复目标的 ARP/NDP")
        except Exception as e:
            _say("\n[X] 恢复目标网络时出错：%s" % e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
