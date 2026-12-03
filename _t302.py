import http.client
print("=== 测试 302 跳转 ===")
c = http.client.HTTPConnection("172.20.149.52", 80, timeout=6)
for path in ["/", "/test", "/abc/def?x=1"]:
    c.request("GET", path, headers={"Host": "neverssl.com"})
    r = c.getresponse()
    loc = r.getheader("Location")
    print(f"  {path:16} -> {r.status}  Location={loc}")
    r.read()

print()
print("=== 测试代理模式对比（当前是 redirect 模式）===")
print("  当前所有请求都返回 302 到 http://www.baidu.com")
print("  手机浏览器会真的跳到百度")