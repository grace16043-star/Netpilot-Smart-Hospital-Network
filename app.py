import json
from urllib.request import urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request

import database as db
from enforcer import build_commands

app = Flask(__name__)
db.create_table()


def err(msg, code=400):
    return jsonify({"message": msg}), code


def num(value, default=0):
    try:
        return max(float(value), 0)
    except (TypeError, ValueError):
        return default

    
# ---------- HOTSPOT SHAPER CONNECTION ----------
SHAPER_API = "http://127.0.0.1:8888/api/state"

def get_shaper_state():
    try:
        with urlopen(SHAPER_API, timeout=3) as response:
            return json.loads(response.read().decode("utf-8"))
    except (URLError, HTTPError, TimeoutError, OSError, ValueError):
        return None



@app.route("/")
def index():
    return render_template("index.html")


# ---------- 1. MAC ADDRESS REGISTRATION ----------
@app.route("/api/devices", methods=["GET"])
def list_devices():
    return jsonify(db.query("SELECT * FROM devices ORDER BY id DESC"))


@app.route("/api/devices", methods=["POST"])
def add_device():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    mac = db.normalize_mac(data.get("mac_address"))
    if not name:
        return err("Nama perangkat wajib diisi.")
    if not mac:
        return err("Format MAC salah. Contoh: AA:BB:CC:DD:EE:FF")
    ok, _ = db.execute(
        "INSERT INTO devices (name, mac_address, max_down_mbps, max_up_mbps, quota_mb) VALUES (?,?,?,?,?)",
        (name, mac, num(data.get("max_down_mbps")), num(data.get("max_up_mbps")), int(num(data.get("quota_mb")))),
    )
    if not ok:
        return err("MAC address sudah terdaftar.", 409)
    db.log("DEVICE_ADDED", f"{name} ({mac})")
    return jsonify({"message": "Perangkat berhasil didaftarkan."}), 201


@app.route("/api/devices/<int:device_id>", methods=["PUT"])
def update_device(device_id):
    data = request.get_json(silent=True) or {}
    rows = db.query("SELECT * FROM devices WHERE id = ?", (device_id,))
    if not rows:
        return err("Perangkat tidak ditemukan.", 404)
    d = rows[0]
    status = data.get("status", d["status"])
    if status not in ("allowed", "blocked"):
        return err("Status harus allowed atau blocked.")
    db.execute(
        "UPDATE devices SET name=?, status=?, max_down_mbps=?, max_up_mbps=?, quota_mb=? WHERE id=?",
        ((data.get("name") or d["name"]).strip(), status,
         num(data.get("max_down_mbps"), d["max_down_mbps"]),
         num(data.get("max_up_mbps"), d["max_up_mbps"]),
         int(num(data.get("quota_mb"), d["quota_mb"])), device_id),
    )
    db.log("DEVICE_UPDATED", f"{d['name']} -> status={status}")
    return jsonify({"message": "Perangkat diperbarui."})


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
def delete_device(device_id):
    rows = db.query("SELECT * FROM devices WHERE id = ?", (device_id,))
    if not rows:
        return err("Perangkat tidak ditemukan.", 404)
    db.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    db.log("DEVICE_DELETED", f"{rows[0]['name']} ({rows[0]['mac_address']})")
    return jsonify({"message": "Perangkat dihapus."})


# ---------- 2. TRAFFIC ENGINEERING ----------
@app.route("/api/bandwidth", methods=["GET"])
def get_bandwidth():
    return jsonify({"global_limit_mbps": num(db.get_setting("global_limit_mbps"), 100)})


@app.route("/api/bandwidth", methods=["PUT"])
def set_bandwidth():
    limit = num((request.get_json(silent=True) or {}).get("global_limit_mbps"), -1)
    if limit <= 0:
        return err("Limit global harus lebih dari 0 Mbps.")
    db.set_setting("global_limit_mbps", limit)
    db.log("GLOBAL_LIMIT", f"{limit} Mbps")
    return jsonify({"message": f"Limit global diset ke {limit} Mbps."})



@app.route("/api/usage")
def usage():
    state = get_shaper_state()

    if state is None:
        return err("Hotspot Shaper belum aktif. Jalankan hotspot_shaper-2.py terlebih dahulu.", 503)

    registered_devices = db.query("SELECT * FROM devices")
    device_map = {
        d["mac_address"].upper(): d
        for d in registered_devices
    }

    output = []

    for device in state.get("devices", []):
        mac = (device.get("mac") or "").upper()
        registered = device_map.get(mac)

        output.append({
            "id": registered["id"] if registered else None,
            "name": registered["name"] if registered else "Unknown Device",
            "ip": device.get("ip"),
            "mac_address": mac,
            "category": device.get("category"),
            "active": device.get("active", False),
            "current_mbps": device.get("rate", 0),
            "limit": device.get("limit"),
            "used_mb": device.get("total_mb", 0),
            "quota_mb": registered["quota_mb"] if registered else 0,
            "blocked": device.get("blocked", False)
        })

    return jsonify(output)


@app.route("/api/traffic")
def traffic():
    state = get_shaper_state()

    if state is None:
        return err("Hotspot Shaper belum aktif.", 503)

    return jsonify({
        "mode": state.get("mode", "off"),
        "capacity": state.get("capacity", 0),
        "history": state.get("history", [])
    })




# ---------- 3. CONTENT MODERATION ----------
@app.route("/api/blocklist", methods=["GET"])
def list_blocklist():
    return jsonify(db.query("SELECT * FROM blocked_sites ORDER BY id DESC"))


@app.route("/api/blocklist", methods=["POST"])
def add_block():
    data = request.get_json(silent=True) or {}
    domain = extract_domain(data.get("domain", ""))
    if not domain or "." not in domain:
        return err("Domain tidak valid. Contoh: example.com")
    ok, _ = db.execute("INSERT INTO blocked_sites (domain, category) VALUES (?, ?)",
                       (domain, data.get("category") or "other"))
    if not ok:
        return err("Domain sudah ada di blocklist.", 409)
    db.log("SITE_BLOCKED", domain)
    return jsonify({"message": f"{domain} diblokir."}), 201


@app.route("/api/blocklist/<int:site_id>", methods=["DELETE"])
def remove_block(site_id):
    rows = db.query("SELECT * FROM blocked_sites WHERE id = ?", (site_id,))
    if not rows:
        return err("Tidak ditemukan.", 404)
    db.execute("DELETE FROM blocked_sites WHERE id = ?", (site_id,))
    db.log("SITE_UNBLOCKED", rows[0]["domain"])
    return jsonify({"message": "Blokir dihapus."})


def extract_domain(url):
    url = (url or "").strip().lower()
    if not url:
        return ""
    host = urlparse(url if "//" in url else "//" + url).hostname or ""
    return host[4:] if host.startswith("www.") else host


@app.route("/api/check", methods=["POST"])
def check_access():
    """Simulasi: apakah perangkat (MAC) boleh membuka URL ini?"""
    data = request.get_json(silent=True) or {}
    domain = extract_domain(data.get("domain") or data.get("url"))
    mac = db.normalize_mac(data.get("mac_address"))
    if not domain:
        return err("URL kosong.")
    if mac:
        rows = db.query("SELECT * FROM devices WHERE mac_address = ?", (mac,))
        if not rows:
            return jsonify({"allowed": False, "reason": "MAC belum terdaftar."})
        if rows[0]["status"] == "blocked":
            return jsonify({"allowed": False, "reason": "Perangkat sedang diblokir."})
    for s in db.query("SELECT * FROM blocked_sites"):
        if domain == s["domain"] or domain.endswith("." + s["domain"]):
            db.log("ACCESS_DENIED", f"{mac or '-'} -> {domain} ({s['category']})")
            return jsonify({"allowed": False, "reason": f"Situs masuk kategori {s['category']}."})
    db.log("ACCESS_ALLOWED", f"{mac or '-'} -> {domain}")
    return jsonify({"allowed": True, "reason": "Tidak ada aturan yang memblokir."})


# ---------- HISTORY, STATUS, ENFORCER ----------
@app.route("/api/history")
def history():
    return jsonify(db.query("SELECT * FROM activity ORDER BY id DESC LIMIT 100"))



@app.route("/api/status")
def status():
    state = get_shaper_state()

    registered = db.query("SELECT * FROM devices")
    blocked_sites = db.query(
        "SELECT COUNT(*) AS n FROM blocked_sites"
    )[0]["n"]

    if state is not None:
        live_devices = state.get("devices", [])

        total_devices = len(live_devices)
        blocked_devices = sum(
            1 for d in live_devices if d.get("blocked", False)
        )
    else:
        total_devices = len(registered)
        blocked_devices = sum(
            1 for d in registered if d["status"] == "blocked"
        )

    return jsonify({
        "devices": total_devices,
        "blocked_devices": blocked_devices,
        "blocked_sites": blocked_sites,
        "global_limit_mbps": num(
            db.get_setting("global_limit_mbps"), 100
        ),
    })


@app.route("/api/enforce/preview")
def enforce_preview():
    cmds = build_commands(db.query("SELECT * FROM devices"), db.query("SELECT * FROM blocked_sites"),
                          num(db.get_setting("global_limit_mbps"), 100))
    return jsonify({"commands": cmds})


if __name__ == "__main__":
    app.run(debug=True)
