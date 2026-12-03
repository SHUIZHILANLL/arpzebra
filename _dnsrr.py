from scapy.all import DNSRR, DNS
import traceback

print("=== 测试 1: rdata 写 IP（正确）===")
try:
    r = DNSRR(rrname="test.com", type="A", ttl=30, rdata="1.2.3.4")
    pkt = DNS(id=1, qr=1, an=r)
    raw = bytes(pkt)
    print(f"  OK  长度={len(raw)} 字节")
except Exception as e:
    print(f"  失败: {type(e).__name__}: {e}")

print()
print("=== 测试 2: rdata 写域名（错误）===")
for bad in ["www.baidu.com", "example.org", "bilibili.com"]:
    try:
        r = DNSRR(rrname="test.com", type="A", ttl=30, rdata=bad)
        pkt = DNS(id=1, qr=1, an=r)
        raw = bytes(pkt)
        print(f"  rdata={bad!r:20} → 打包成功 {len(raw)}B  ← 但内容是错的")
        print(f"    实际打包的 rdata: {bytes(r.rdata)!r}")
    except Exception as e:
        print(f"  rdata={bad!r:20} → {type(e).__name__}: {e}")

print()
print("=== 测试 3: DNSRR 的 rdata 实际接受什么 ===")
print("  type=A    需要 4 字节 IPv4")
print("  type=AAAA 需要 16 字节 IPv6")
print("  type=CNAME 才是域名（但代码里固定 type='A'）")