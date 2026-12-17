#!/usr/bin/env python3
"""hotspot_shaper.py - real per-device bandwidth control for Windows Mobile Hotspot.

Every device that joins the hotspot is detected automatically from its traffic.
No proxy settings on phones. ALL traffic (TCP and UDP, including Zoom/Teams,
games, app updates) is measured and shaped at packet level with WinDivert.

Requirements: Windows 10/11, Python 3.8+, `pip install pydivert`,
and a Command Prompt opened with "Run as administrator".
Run:   python hotspot_shaper.py --capacity 10
Open:  http://192.168.137.1:8888/
"""
import argparse, asyncio, ctypes, heapq, ipaddress, itertools, json, os, re, socket, struct, subprocess, sys, threading, time

try:
    import pydivert
except ImportError:
    pydivert = None

WEIGHTS = {"class": 4, "video": 3, "download": 3}
MBPS = 125_000        # bytes per second in 1 Mbps
MAX_DELAY = 0.3       # packets that would wait longer than this are dropped (TCP then slows down)
BURST = 0.05          # seconds of credit a device may burst
RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hotspot_rules.json")


# Friendly names so several CDN domains show up as one service.
FRIENDLY = {
    "googlevideo.com": "YouTube", "youtube.com": "YouTube", "ytimg.com": "YouTube", "youtu.be": "YouTube",
    "tiktok.com": "TikTok", "tiktokcdn.com": "TikTok", "tiktokv.com": "TikTok", "byteoversea.com": "TikTok",
    "ibytedtos.com": "TikTok", "instagram.com": "Instagram", "cdninstagram.com": "Instagram",
    "facebook.com": "Facebook", "fbcdn.net": "Facebook", "whatsapp.net": "WhatsApp",
    "whatsapp.com": "WhatsApp", "zoom.us": "Zoom", "netflix.com": "Netflix", "nflxvideo.net": "Netflix",
    "spotify.com": "Spotify", "scdn.co": "Spotify", "roblox.com": "Roblox", "rbxcdn.com": "Roblox",
    "mobilelegends.com": "Mobile Legends", "moonton.com": "Mobile Legends",
    "shopee.co.id": "Shopee", "tokopedia.com": "Tokopedia", "twitter.com": "X/Twitter", "x.com": "X/Twitter",
}
SLD2 = {"co", "ac", "or", "go", "web", "my", "sch", "net", "com", "org", "gov", "edu", "biz", "mil"}


def site_of(name):
    """Turn a host name like rr3---sn-abc.googlevideo.com into a short site name like YouTube."""
    name = (name or "").lower().rstrip(".")
    if "." not in name or name.endswith((".arpa", ".local", ".lan")) or re.fullmatch(r"[\d.]+", name):
        return None
    parts = name.split(".")
    n = 3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SLD2 else 2
    site = ".".join(parts[-n:])
    return FRIENDLY.get(site, site)


def normalize_site(text):
    """Accept an app name (TikTok), a domain (tiktok.com) or a URL and return the site key used for blocking."""
    t = (text or "").strip()
    for name in FRIENDLY.values():
        if name.lower() == t.lower():
            return name
    t = re.sub(r"^[a-z]+://", "", t.lower()).split("/")[0].split(":")[0]
    return site_of(t)


def _read_name(buf, off, depth=0):
    labels = []
    while True:
        if off >= len(buf) or depth > 15:
            raise ValueError("bad name")
        ln = buf[off]
        if ln == 0:
            return ".".join(labels), off + 1
        if ln & 0xC0 == 0xC0:
            tail, _ = _read_name(buf, ((ln & 0x3F) << 8) | buf[off + 1], depth + 1)
            return ".".join(labels + [tail] if tail else labels), off + 2
        labels.append(buf[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln


def parse_dns(buf):
    """Return (asked name, [IPv4 answers]) from a DNS packet, or None."""
    try:
        qd, an = struct.unpack(">HH", buf[4:8])
        if qd < 1:
            return None
        qname, off = _read_name(buf, 12)
        off += 4
        for _ in range(qd - 1):
            off = _read_name(buf, off)[1] + 4
        ips = []
        for _ in range(an):
            off = _read_name(buf, off)[1]
            typ, _, _, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
            off += 10
            if typ == 1 and rdlen == 4:
                ips.append(socket.inet_ntoa(buf[off:off + 4]))
            off += rdlen
        return qname, ips
    except Exception:
        return None


def parse_sni(p):
    """Return the server name from a TLS ClientHello (start of every HTTPS connection), or None."""
    try:
        if len(p) < 44 or p[0] != 0x16 or p[5] != 1:
            return None
        off = 43
        off += 1 + p[off]                                   # session id
        off += 2 + int.from_bytes(p[off:off + 2], "big")    # cipher suites
        off += 1 + p[off]                                   # compression
        end = min(len(p), off + 2 + int.from_bytes(p[off:off + 2], "big"))
        off += 2
        while off + 4 <= end:
            typ, ln = int.from_bytes(p[off:off + 2], "big"), int.from_bytes(p[off + 2:off + 4], "big")
            off += 4
            if typ == 0:
                nl = int.from_bytes(p[off + 3:off + 5], "big")
                return p[off + 5:off + 5 + nl].decode("ascii")
            off += ln
    except Exception:
        pass
    return None


def local_ips():
    ips = set()
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return sorted(i for i in ips if not i.startswith("127."))


def lookup_mac(ip):
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return None
    for line in out.splitlines():
        if re.search(r"(^|[\s(])" + re.escape(ip) + r"($|[\s)])", line):
            m = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", line)
            if m:
                return m.group(0).replace("-", ":").lower()
    return None


class Device:
    def __init__(self, ip):
        self.ip, self.mac, self.category = ip, None, "download"
        self.total = self.window = 0
        self.up_total = self.up_window = 0
        self.rate, self.limit, self.last = 0.0, None, time.time()
        self.next_down = self.next_up = 0.0
        self.sites, self.ipmap = {}, {}
        self.blocked, self.blocked_sites = False, set()

    def note(self, site, n=0):
        if not site:
            return
        now, s = time.time(), self.sites.get(site)
        if s is None:
            if len(self.sites) >= 300:
                del self.sites[min(self.sites, key=lambda k: self.sites[k][0])]
            s = self.sites[site] = [0, now, now]
        s[0] += n
        s[2] = now

    def top_sites(self, k=10):
        items = sorted(self.sites.items(), key=lambda kv: (kv[1][0], kv[1][2]), reverse=True)[:k]
        return [{"site": name, "mb": round(v[0] / 1e6, 2), "last": v[2]} for name, v in items]

    def active(self):
        return time.time() - self.last < 5


class State:
    def __init__(self, capacity, port, gateway):
        self.capacity, self.port, self.gateway, self.mode = capacity, port, gateway, "off"
        self.devices, self.history, self.markers = {}, [], []
        self.lock = threading.Lock()
        try:
            with open(RULES_FILE, encoding="utf-8") as f:
                self.rules = json.load(f)
        except (OSError, ValueError):
            self.rules = {}

    def apply_rules(self, d):
        r = (d.mac and self.rules.get(d.mac)) or self.rules.get(d.ip)
        if r:
            d.blocked, d.blocked_sites = bool(r.get("blocked")), set(r.get("sites", []))

    def save_rules(self, d):
        """Rules are stored by MAC address (falls back to IP) so they survive a restart."""
        if d.mac:
            self.rules.pop(d.ip, None)
        key = d.mac or d.ip
        if d.blocked or d.blocked_sites:
            self.rules[key] = {"blocked": d.blocked, "sites": sorted(d.blocked_sites)}
        else:
            self.rules.pop(key, None)
        try:
            with open(RULES_FILE, "w", encoding="utf-8") as f:
                json.dump(self.rules, f, indent=1)
        except OSError as e:
            print(f"Could not save rules: {e}")

    def identify(self, d):
        d.mac = lookup_mac(d.ip)
        self.apply_rules(d)

    def device(self, ip):
        d = self.devices.get(ip)
        if d is None:
            with self.lock:
                d = self.devices.get(ip)
                if d is None:
                    d = self.devices[ip] = Device(ip)
                    self.apply_rules(d)
                    threading.Thread(target=self.identify, args=(d,), daemon=True).start()
                    print(f"New device on hotspot: {ip}")
            self.recompute()
        return d

    def recompute(self):
        devs = list(self.devices.values())
        act = [d for d in devs if d.active()]
        cap = self.capacity * MBPS
        for d in devs:
            if self.mode == "off":
                d.limit = None
            elif self.mode == "fixed":
                d.limit = cap / max(1, len(act) + (0 if d in act else 1))
            else:
                tw = sum(WEIGHTS[x.category] for x in act) + (0 if d in act else WEIGHTS[d.category])
                d.limit = cap * WEIGHTS[d.category] / tw

    def set_mode(self, mode):
        if mode in ("off", "fixed", "dynamic") and mode != self.mode:
            self.mode = mode
            self.markers.append({"t": time.time(), "mode": mode})
            self.recompute()

    async def ticker(self):
        started, warned = time.time(), False

        while True:
            await asyncio.sleep(1)

            point = {
                "t": time.time(),
                "class": 0.0,
                "video": 0.0,
                "download": 0.0,
                "upload": 0.0
            }

            for d in list(self.devices.values()):
                down_bytes = d.window
                up_bytes = d.up_window

                d.window = 0
                d.up_window = 0

                d.rate = down_bytes * 8 / 1e6
                d.up_rate = up_bytes * 8 / 1e6

                point[d.category] += d.rate
                point["upload"] += d.up_rate

            self.history = (self.history + [point])[-61:]
            self.markers = [
                m for m in self.markers
                if m["t"] > time.time() - 60
            ]

            self.recompute()

            if not warned and not self.devices and time.time() - started > 20:
                warned = True
                print(
                    "No hotspot traffic seen yet. Check that Mobile Hotspot is on "
                    "and a device is browsing. If your hotspot is not on "
                    f"{self.gateway}, use --subnet."
                )

    def snapshot(self):
        return {
            "mode": self.mode, "capacity": self.capacity, "now": time.time(),
            "history": self.history, "markers": self.markers,
            "addresses": [f"{self.gateway}:{self.port}"],
            "apps": sorted(set(FRIENDLY.values())),
            "devices": [{
                "ip": d.ip, "mac": d.mac, "category": d.category, "active": d.active(),
                "rate": round(d.rate, 3),
                "limit": None if d.limit is None else round(d.limit / MBPS, 3),
                "total_mb": round(d.total / 1e6, 2), "sites": d.top_sites(),
                "blocked": d.blocked, "blocked_sites": sorted(d.blocked_sites),
            } for d in list(self.devices.values())],
        }


class Shaper:
    """Captures hotspot packets, delays or drops them per device, re-injects the rest."""
    def __init__(self, state, net, port):
        self.state, self.heap, self.seq = state, [], itertools.count()
        self.cv = threading.Condition()
        self.lo, self.hi = int(net[2]), int(net[-2])
        lo, hi = net[2], net[-2]
        self.filter = (
    f"ip and tcp.SrcPort != {port} and tcp.DstPort != {port} and "
    f"((ip.SrcAddr >= {lo} and ip.SrcAddr <= {hi}) or "
    f"(ip.DstAddr >= {lo} and ip.DstAddr <= {hi}))"
)

    def is_client(self, addr):
        try:
            return self.lo <= int(ipaddress.IPv4Address(addr)) <= self.hi
        except ValueError:
            return False

    def start(self):
        print("FILTER:", self.filter)
        print("CHECK:", pydivert.WinDivert.check_filter(self.filter))
        opened = 0
        for layer in (pydivert.Layer.NETWORK, pydivert.Layer.NETWORK_FORWARD):
            try:
                w = pydivert.WinDivert(self.filter, layer=layer)
                w.open()
            except Exception as e:
                print(f"Could not open WinDivert at {layer}: {e}")
                continue
            opened += 1
            threading.Thread(target=self.recv_loop, args=(w,), daemon=True).start()
        if not opened:
            sys.exit("WinDivert could not start. Run this as Administrator.")
        threading.Thread(target=self.send_loop, daemon=True).start()

    def recv_loop(self, w):
        while True:
            try:
                pkt = w.recv()
            except Exception:
                continue
            try:
                if self.is_client(pkt.dst_addr):
                    dev, down = self.state.device(pkt.dst_addr), True
                elif self.is_client(pkt.src_addr):
                    dev, down = self.state.device(pkt.src_addr), False
                else:
                    dev = None
                if dev:
                    self.inspect(pkt, dev, down)
                    if not self.should_drop(pkt, dev, down):
                        self.admit(w, pkt, dev, down)
                else:
                    w.send(pkt)
            except Exception:
                try:
                    w.send(pkt)
                except Exception:
                    pass

    def inspect(self, pkt, dev, down):
        """Record which site a packet belongs to. Reads only DNS names and the HTTPS server name."""
        remote = pkt.src_addr if down else pkt.dst_addr
        try:
            payload = pkt.payload
            if payload and pkt.udp:
                if down and pkt.src_port == 53:
                    r = parse_dns(payload)
                    site = r and site_of(r[0])
                    if site:
                        if len(dev.ipmap) > 5000:
                            dev.ipmap.clear()
                        for ip in r[1]:
                            dev.ipmap[ip] = site
                elif not down and pkt.dst_port == 53:
                    r = parse_dns(payload)
                    if r:
                        dev.note(site_of(r[0]))
            elif payload and pkt.tcp and not down and pkt.dst_port == 443:
                site = site_of(parse_sni(payload))
                if site:
                    dev.ipmap[remote] = site
                    dev.note(site)
        except Exception:
            pass
        dev.note(dev.ipmap.get(remote), len(pkt.raw))

    def should_drop(self, pkt, dev, down):
        """True when this device, or the site this packet belongs to, is blocked."""
        if pkt.udp and (pkt.src_port in (67, 68) or pkt.dst_port in (67, 68)):
            return False                    # keep DHCP so the device stays connected to Wi-Fi
        if dev.blocked:
            return True
        if not dev.blocked_sites:
            return False
        if dev.ipmap.get(pkt.src_addr if down else pkt.dst_addr) in dev.blocked_sites:
            return True
        if not down and pkt.udp and pkt.dst_port == 53:
            r = parse_dns(pkt.payload or b"")
            return bool(r) and site_of(r[0]) in dev.blocked_sites
        return False

    def admit(self, w, pkt, dev, down):
        n, now, rate = len(pkt.raw), time.monotonic(), dev.limit
        dev.last = time.time()
        if rate:
            attr = "next_down" if down else "next_up"
            t = max(getattr(dev, attr), now - BURST)
            if t - now > MAX_DELAY:
                return                      # drop: queue is full
            setattr(dev, attr, t + n / rate)
        else:
            t = now
        if down:
            dev.window += n
            dev.total += n
        if t <= now:
            w.send(pkt)
        else:
            with self.cv:
                heapq.heappush(self.heap, (t, next(self.seq), w, pkt))
                self.cv.notify()

    def send_loop(self):
        while True:
            with self.cv:
                while not self.heap:
                    self.cv.wait()
                wait = self.heap[0][0] - time.monotonic()
                if wait > 0:
                    self.cv.wait(wait)
                    continue
                _, _, w, pkt = heapq.heappop(self.heap)
            try:
                w.send(pkt)
            except Exception:
                pass


STATE = None


async def respond(writer, status, body, ctype="application/json"):
    if isinstance(body, str):
        body = body.encode()
    writer.write(f"HTTP/1.1 {status}\r\nContent-Type: {ctype}; charset=utf-8\r\n"
                 f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
                 f"Connection: close\r\n\r\n".encode() + body)
    try:
        await writer.drain()
    finally:
        writer.close()


async def handle(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        method, target, _ = head.decode("latin-1").split("\r\n")[0].split(" ", 2)
        length = 0
        for h in head.decode("latin-1").split("\r\n")[1:]:
            if h.lower().startswith("content-length:"):
                length = int(h.split(":", 1)[1])
        body = json.loads(await reader.readexactly(length)) if length else {}
    except Exception:
        writer.close()
        return
    path = target.split("?")[0]
    peer = (writer.get_extra_info("peername") or ("",))[0]
    if peer not in STATE.local:
        return await respond(writer, "403 Forbidden", "This dashboard can only be opened on the PC running the hotspot.", "text/plain")
    if path == "/":
        return await respond(writer, "200 OK", PAGE, "text/html")
    if path == "/api/state":
        return await respond(writer, "200 OK", json.dumps(STATE.snapshot()))
    if method == "POST" and path == "/api/policy":
        STATE.set_mode(body.get("mode"))
    elif method == "POST" and path == "/api/device":
        d = STATE.devices.get(body.get("ip"))
        if d and body.get("category") in WEIGHTS:
            d.category = body["category"]
            STATE.recompute()
    elif method == "POST" and path == "/api/access":
        d = STATE.devices.get(body.get("ip"))
        if d:
            d.blocked = bool(body.get("blocked"))
            STATE.save_rules(d)
            print(f"{d.ip}: internet {'BLOCKED' if d.blocked else 'allowed'}")
    elif method == "POST" and path == "/api/block":
        d, site = STATE.devices.get(body.get("ip")), normalize_site(body.get("site"))
        if not d or not site:
            return await respond(writer, "400 Bad Request", '{"error":"Unknown device or site name. Try an app name like TikTok or a domain like tiktok.com."}')
        (d.blocked_sites.add if body.get("block") else d.blocked_sites.discard)(site)
        STATE.save_rules(d)
    elif method == "POST" and path == "/api/capacity":
        try:
            STATE.capacity = max(0.1, float(body.get("capacity")))
            STATE.recompute()
        except (TypeError, ValueError):
            return await respond(writer, "400 Bad Request", '{"error":"capacity must be a number"}')
    else:
        return await respond(writer, "404 Not Found", '{"error":"not found"}')
    await respond(writer, "200 OK", json.dumps(STATE.snapshot()))


async def serve(args, net):
    global STATE
    STATE = State(args.capacity, args.port, str(net[1]))
    STATE.local = set(local_ips()) | {"127.0.0.1", "::1", str(net[1])}
    Shaper(STATE, net, args.port).start()
    asyncio.create_task(STATE.ticker())
    server = await asyncio.start_server(handle, "0.0.0.0", args.port)
    print(f"Shaping hotspot {net} with {args.capacity} Mbps shared capacity.")
    print(f"Dashboard (this PC only): http://127.0.0.1:{args.port}/")
    print(f"Block rules are saved in {RULES_FILE}")
    print("Press Ctrl+C to stop. All traffic returns to normal when this program closes.")
    async with server:
        await server.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="Per-device bandwidth control for Windows Mobile Hotspot")
    ap.add_argument("--port", type=int, default=8888, help="dashboard port")
    ap.add_argument("--capacity", type=float, default=10.0, help="shared capacity in Mbps")
    ap.add_argument("--subnet", default="192.168.137.0/24", help="hotspot subnet")
    args = ap.parse_args()
    if sys.platform != "win32":
        sys.exit("This program needs Windows (WinDivert).")
    if pydivert is None:
        sys.exit("pydivert is missing. Run:  pip install pydivert")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        sys.exit("Run this from a Command Prompt opened with 'Run as administrator'.")
    try:
        asyncio.run(serve(args, ipaddress.ip_network(args.subnet, strict=False)))
    except KeyboardInterrupt:
        pass


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hotspot bandwidth control</title>
<style>
:root{--bg:#EEF2F5;--panel:#FFFFFF;--ink:#1C2B39;--muted:#5B6B7A;--line:#D3DCE4;
--class:#2457C5;--video:#138A72;--download:#C7801A;--focus:#2457C5;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#15202B;--panel:#1D2A37;--ink:#E6EDF3;--muted:#93A4B4;
--line:#33475A;--class:#6C9BFF;--video:#3CC4A2;--download:#F0A63D;--focus:#6C9BFF;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 "Segoe UI Variable","Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
main{max-width:920px;margin:0 auto;padding:24px 16px 40px}
h1{font-size:26px;margin:0;font-weight:650;letter-spacing:-.01em}
.top{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
.live{font-size:13px;color:var(--muted)}.live b{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--video);margin-right:6px}
.live.off b{background:#C0392B}
p.lead{color:var(--muted);margin:4px 0 20px;max-width:60ch}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:16px}
.now{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:flex-start}
.big{font-size:44px;font-weight:700;line-height:1;font-variant-numeric:tabular-nums}
.big small{font-size:15px;font-weight:500;color:var(--muted);margin-left:6px}
.sub{color:var(--muted);font-size:13px;margin-top:6px}
.modes{display:flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.modes button{border:0;background:transparent;color:var(--ink);padding:8px 14px;font:inherit;cursor:pointer;text-align:left}
.modes button span{display:block;font-size:12px;color:var(--muted)}
.modes button[aria-pressed=true]{background:var(--class);color:#fff}.modes button[aria-pressed=true] span{color:#E8EEFF}
button:focus-visible,select:focus-visible,input:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.cap{font-size:13px;color:var(--muted);margin-top:10px}.cap input{width:70px;font:inherit;padding:2px 6px;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:6px}
svg{width:100%;height:auto;display:block;margin-top:14px}
.legend{display:flex;gap:16px;font-size:13px;color:var(--muted);flex-wrap:wrap}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:560px}
th{font-size:13px;font-weight:500;color:var(--muted);text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
td small{display:block;color:var(--muted);font-size:12px}
select{font:inherit;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:4px 6px}
.bar{position:relative;height:8px;background:var(--line);border-radius:4px;min-width:140px}
.bar .fill{position:absolute;inset:0 auto 0 0;border-radius:4px}
.bar .tick{position:absolute;top:-4px;width:2px;height:16px;background:var(--ink)}
.empty{color:var(--muted);padding:12px 0}
h3{font-size:15px;margin:18px 0 4px;font-weight:600}h3 small{color:var(--muted);font-weight:400;margin-left:6px}
table.st{min-width:0}table.st td{padding:6px 8px}
.sm,.chip,.acc,#bbtn{font:inherit;font-size:13px;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:6px;padding:3px 10px;cursor:pointer}
.acc{color:var(--video);border-color:var(--video)}.acc.blk,.chip,.tag{color:#fff;background:#C0392B;border-color:#C0392B}
.tag{font-size:12px;border-radius:4px;padding:1px 6px;margin-left:6px}.chips{font-size:13px;color:var(--muted);display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin:4px 0}
.bf{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.bf select,.bf input{font:inherit;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:4px 8px}
#bmsg{font-size:13px;color:#C0392B}.note{font-size:13px;color:var(--muted)}
</style></head><body><main>
<div class="top"><h1>Hotspot bandwidth control</h1><div class="live" id="live"><b></b>Live</div></div>
<p class="lead">Every device on this PC's hotspot is detected automatically and shaped by the policy you choose. Change it and watch the speeds react.</p>
<section>
 <div class="now"><div><div class="big"><span id="now">0.00</span><small>Mbps now</small></div><div class="sub" id="sub"></div></div>
  <div class="modes" role="group" aria-label="Policy">
   <button data-m="off">Off<span>No limits</span></button>
   <button data-m="fixed">Fixed cap<span>Same ceiling for all</span></button>
   <button data-m="dynamic">Dynamic<span>Shares by category</span></button></div></div>
 <div class="cap"><label>Shared capacity <input id="capin" type="number" min="0.1" step="0.5"> Mbps</label> <span id="explain"></span></div>
 <svg id="chart" viewBox="0 0 640 220" role="img" aria-label="Throughput over the last 60 seconds"></svg>
 <div class="legend"><span><i style="background:var(--class)"></i>Class</span><span><i style="background:var(--video)"></i>Video</span><span><i style="background:var(--download)"></i>Download</span><span>Last 60 seconds. Dashed line is the shared capacity.</span></div>
</section>
<section><div class="top"><strong>Devices</strong><span class="note" id="addr"></span></div>
 <div class="wrap"><table><thead><tr><th>Device</th><th>Category</th><th>Speed and limit</th><th>Transferred</th><th>Internet</th></tr></thead><tbody id="rows"></tbody></table></div>
 <div class="empty" id="empty">No devices yet. Connect a phone or laptop to the hotspot and use the internet. It appears here automatically.</div>
 <p class="note">The dark tick on each bar marks that device's limit. Limits apply to all of a device's traffic, including video calls.</p>
</section>
<section><strong>Sites opened and blocked sites</strong>
 <div class="bf"><select id="bdev" aria-label="Device"></select><input id="bsite" list="apps" placeholder="App or site, e.g. TikTok or example.com" aria-label="Site to block"><datalist id="apps"></datalist><button id="bbtn">Block for this device</button><span id="bmsg"></span></div>
 <p class="note">Site names only, read from DNS lookups and the start of HTTPS connections. Page content, messages and which video is watched are encrypted and never visible. Devices using a VPN or Private DNS will show little here. Kept in memory only; cleared when the program closes.</p>
 <div id="sites"></div>
</section></main>
<script>
const $=id=>document.getElementById(id);let S=null,editing=false;
const esc=t=>String(t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ago=s=>s<60?'just now':s<3600?Math.round(s/60)+' min ago':Math.round(s/3600)+' h ago';
const EXPLAIN={off:"No limits. Every device runs at the hotspot's real speed.",fixed:"Every active device gets the same ceiling.",dynamic:"Active devices share capacity by weight: Class 4, Video 3, Download 3."};
async function load(){try{S=await (await fetch('/api/state',{cache:'no-store'})).json();$('live').className='live';render()}catch(e){$('live').className='live off'}}
async function post(u,b){try{const r=await fetch(u,{method:'POST',body:JSON.stringify(b)}),j=await r.json();if(r.ok){S=j;$('bmsg').textContent='';render()}else $('bmsg').textContent=j.error}catch(e){}}
document.addEventListener('click',e=>{const b=e.target.closest('[data-act]');if(!b)return;const ip=b.dataset.ip,v=b.dataset.v==='1';
 if(b.dataset.act==='access')post('/api/access',{ip,blocked:v});else post('/api/block',{ip,site:b.dataset.site,block:v})});
$('bbtn').onclick=()=>{const t=$('bsite').value.trim();if(t&&$('bdev').value){post('/api/block',{ip:$('bdev').value,site:t,block:true});$('bsite').value=''}};
document.querySelectorAll('.modes button').forEach(b=>b.onclick=()=>post('/api/policy',{mode:b.dataset.m}));
$('capin').onfocus=()=>editing=true;$('capin').onchange=e=>{editing=false;post('/api/capacity',{capacity:e.target.value})};
function render(){
 const h=S.history,last=h[h.length-1]||{class:0,video:0,download:0},tot=last.class+last.video+last.download;
 const act=S.devices.filter(d=>d.active).length,mb=S.devices.reduce((a,d)=>a+d.total_mb,0);
 $('now').textContent=tot.toFixed(2);
 $('sub').textContent=`${act} of ${S.devices.length} devices active, ${mb.toFixed(1)} MB transferred, capacity ${S.capacity} Mbps`;
 document.querySelectorAll('.modes button').forEach(b=>b.setAttribute('aria-pressed',b.dataset.m===S.mode));
 if(!editing)$('capin').value=S.capacity;$('explain').textContent=EXPLAIN[S.mode];
 $('addr').textContent='Dashboard: '+S.addresses.join(' or ');
 const W=640,H=220,L=36,B=24,T=16,t0=S.now-60;
 let ymax=Math.max(S.capacity*1.2,...h.map(p=>Math.max(p.class,p.video,p.download)),0.5);
 const x=t=>L+(t-t0)/60*(W-L-8),y=v=>H-B-v/ymax*(H-B-T);
 let g='';for(let i=0;i<=4;i++){const v=ymax*i/4;g+=`<line x1="${L}" x2="${W-8}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="${L-6}" y="${y(v)+4}" font-size="11" text-anchor="end" fill="var(--muted)">${v.toFixed(1)}</text>`}
 g+=`<line x1="${L}" x2="${W-8}" y1="${y(S.capacity)}" y2="${y(S.capacity)}" stroke="var(--muted)" stroke-dasharray="6 5"/>`;
 S.markers.forEach(m=>{const X=x(m.t);g+=`<line x1="${X}" x2="${X}" y1="${T}" y2="${H-B}" stroke="var(--muted)"/><text x="${X+4}" y="${T+10}" font-size="11" fill="var(--ink)">${m.mode}</text>`});
 ['class','video','download'].forEach(k=>{if(h.length>1)g+=`<polyline fill="none" stroke="var(--${k})" stroke-width="2.2" stroke-linejoin="round" points="${h.map(p=>x(p.t).toFixed(1)+','+y(p[k]).toFixed(1)).join(' ')}"/>`});
 $('chart').innerHTML=g;
 $('empty').style.display=S.devices.length?'none':'block';
 if(!$('apps').children.length)$('apps').innerHTML=S.apps.map(a=>`<option value="${esc(a)}">`).join('');
 if(document.activeElement!==$('bdev')){const v=$('bdev').value;$('bdev').innerHTML=S.devices.map(d=>`<option value="${d.ip}">${d.ip}${d.mac?' ('+d.mac+')':''}</option>`).join('');if(v)$('bdev').value=v}
 $('sites').innerHTML=S.devices.length?S.devices.map(d=>`<h3>${d.ip}<small>${d.mac||''}</small>${d.blocked?'<span class="tag">Internet blocked</span>':''}</h3>`
  +(d.blocked_sites.length?`<div class="chips">Blocked: ${d.blocked_sites.map(s=>`<button class="chip" data-act="site" data-v="0" data-ip="${d.ip}" data-site="${esc(s)}" title="Unblock ${esc(s)}">${esc(s)} ✕</button>`).join('')}</div>`:'')+(d.sites.length?
  `<div class="wrap"><table class="st"><thead><tr><th>Site</th><th>Data</th><th>Last seen</th><th></th></tr></thead><tbody>${d.sites.map(s=>
  {const bl=d.blocked_sites.includes(s.site);return `<tr><td>${esc(s.site)}</td><td>${s.mb.toFixed(1)} MB</td><td>${ago(S.now-s.last)}</td><td><button class="sm" data-act="site" data-v="${bl?0:1}" data-ip="${d.ip}" data-site="${esc(s.site)}">${bl?'Unblock':'Block'}</button></td></tr>`}).join('')}</tbody></table></div>`
  :'<div class="empty">Nothing recorded yet.</div>')).join(''):'<div class="empty">No devices yet.</div>';
 if(document.activeElement&&document.activeElement.tagName==='SELECT')return;
 $('rows').innerHTML=S.devices.map(d=>{const sc=Math.max(S.capacity,d.rate,0.1),w=Math.min(100,d.rate/sc*100);
  const tick=d.limit==null?'':`<div class="tick" style="left:calc(${Math.min(100,d.limit/sc*100)}% - 1px)"></div>`;
  return `<tr><td>${d.ip}<small>${d.mac||'MAC not available'}${d.active?'':' (idle)'}</small></td>
  <td><select data-ip="${d.ip}" aria-label="Category for ${d.ip}">${['class','video','download'].map(c=>`<option value="${c}"${c===d.category?' selected':''}>${c[0].toUpperCase()+c.slice(1)}</option>`).join('')}</select></td>
  <td><div class="bar"><div class="fill" style="width:${w}%;background:var(--${d.category})"></div>${tick}</div><small>${d.rate.toFixed(2)} Mbps, ${d.limit==null?'no limit':'limit '+d.limit.toFixed(2)+' Mbps'}</small></td>
  <td>${d.total_mb.toFixed(1)} MB</td><td><button class="acc${d.blocked?' blk':''}" data-act="access" data-ip="${d.ip}" data-v="${d.blocked?0:1}" title="Click to ${d.blocked?'allow':'block'}">${d.blocked?'Blocked':'Allowed'}</button></td></tr>`}).join('');
 document.querySelectorAll('select[data-ip]').forEach(s=>s.onchange=()=>{post('/api/device',{ip:s.dataset.ip,category:s.value});s.blur()});
}
load();setInterval(load,1000);
</script></body></html>"""

if __name__ == "__main__":
    main()
