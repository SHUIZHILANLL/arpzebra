from scapy.arch.windows import get_windows_if_list
for i in get_windows_if_list():
    d = i.get("description","")
    ips = [x for x in i.get("ips",[]) if ":" not in x]
    if "WiFi" in d or "Wireless" in d or "Wi-Fi" in d:
        print(f"  desc={d}")
        print(f"    desc_repr={d!r}")
        print(f"    mac={i.get('mac')} ips={ips} guid={i.get('guid')}")