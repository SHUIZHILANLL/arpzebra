import http.client
c = http.client.HTTPConnection("172.20.149.52", 80, timeout=6)
c.request("GET", "/test", headers={"Host":"neverssl.com"})
r = c.getresponse()
print(f"  Status {r.status}  Location: {r.getheader('Location')}")
r.read()