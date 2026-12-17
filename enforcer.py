"""
Lapisan 'penegak' aturan. Web app (browser) tidak bisa membatasi jaringan sendiri,
jadi modul ini MENGHASILKAN perintah untuk router/gateway Linux (iptables + tc + dnsmasq).
Mode default = dry-run (hanya preview). Jalankan di gateway sebagai root untuk benar-benar menerapkan.
"""
IFACE = "eth0"  # ganti sesuai interface LAN gateway kamu


def build_commands(devices, sites, global_mbps):
    cmds = ["# --- Traffic engineering (tc + iptables mark) ---",
            f"tc qdisc replace dev {IFACE} root handle 1: htb default 999",
            f"tc class replace dev {IFACE} parent 1: classid 1:999 htb rate {global_mbps}mbit"]
    for d in devices:
        mac = d["mac_address"]
        if d["status"] == "blocked":
            cmds.append(f"iptables -A FORWARD -m mac --mac-source {mac} -j DROP   # {d['name']} (blocked)")
            continue
        if d["max_down_mbps"] > 0:
            mark = 100 + d["id"]
            rate = d["max_down_mbps"]
            cmds += [
                f"iptables -t mangle -A PREROUTING -m mac --mac-source {mac} -j MARK --set-mark {mark}   # {d['name']}",
                f"tc class replace dev {IFACE} parent 1: classid 1:{mark} htb rate {rate}mbit ceil {rate}mbit",
                f"tc filter replace dev {IFACE} parent 1: protocol ip handle {mark} fw flowid 1:{mark}",
            ]
    cmds.append("# --- Content moderation (dnsmasq) ---")
    cmds += [f"address=/{s['domain']}/0.0.0.0   # {s['category']}" for s in sites]
    return cmds
