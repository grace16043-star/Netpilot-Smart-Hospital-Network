const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

async function api(url, method = "GET", body) {
    const res = await fetch(url, {
        method,
        headers: body ? { "Content-Type": "application/json" } : {},
        body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || "Terjadi kesalahan");
    return data;
}

function toast(msg, isError = false) {
    const t = $("#toast");
    t.textContent = msg;
    t.className = "toast" + (isError ? " error" : "");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add("hidden"), 3000);
}

async function run(fn) {
    try { await fn(); } catch (e) { toast(e.message, true); }
}

// ---------- navigasi ----------
const loaders = { dashboard: loadStatus, devices: loadDevices, bandwidth: loadBandwidth, moderation: loadModeration, history: loadHistory };

function showView(name) {
    document.querySelectorAll(".view").forEach(v => v.classList.toggle("hidden", v.id !== "view-" + name));
    document.querySelectorAll(".sidebar a").forEach(a => a.classList.toggle("active", a.dataset.view === name));
    run(loaders[name]);
}
document.querySelectorAll(".sidebar a").forEach(a =>
    a.addEventListener("click", e => { e.preventDefault(); showView(a.dataset.view); }));

// ---------- dashboard ----------
async function loadStatus() {
    const s = await api("/api/status");
    $("#s-devices").textContent = s.devices;
    $("#s-blocked-dev").textContent = s.blocked_devices;
    $("#s-sites").textContent = s.blocked_sites;
    $("#s-limit").textContent = s.global_limit_mbps + " Mbps";
}
$("#btn-preview").addEventListener("click", () => run(async () => {
    const { commands } = await api("/api/enforce/preview");
    const box = $("#preview");
    box.textContent = commands.join("\n");
    box.classList.remove("hidden");
}));

// ---------- 1. devices ----------
async function loadDevices() {
    // Ambil perangkat yang sudah terdaftar
    const devices = await api("/api/devices");

    $("#device-empty").classList.toggle("hidden", devices.length > 0);

    $("#device-rows").innerHTML = devices.map(d => `
        <tr>
            <td>${esc(d.name)}</td>
            <td><code>${esc(d.mac_address)}</code></td>
            <td>${d.max_down_mbps ? esc(d.max_down_mbps) + " Mbps" : "Bebas"}</td>
            <td>${d.quota_mb ? esc(d.quota_mb) + " MB" : "Bebas"}</td>
            <td>
                <span class="pill ${d.status}">
                    ${d.status === "allowed" ? "Diizinkan" : "Diblokir"}
                </span>
            </td>
            <td class="actions">
                <button class="ghost" data-act="toggle"
                    data-id="${d.id}" data-status="${d.status}">
                    ${d.status === "allowed" ? "Blokir" : "Izinkan"}
                </button>
                <button class="ghost" data-act="limit"
                    data-id="${d.id}" data-v="${d.max_down_mbps}">
                    Limit
                </button>
                <button class="danger" data-act="del" data-id="${d.id}">
                    Hapus
                </button>
            </td>
        </tr>
    `).join("");

    // Ambil perangkat yang terdeteksi Hotspot Shaper
    const connected = await api("/api/usage");

    $("#connected-empty").classList.toggle(
        "hidden",
        connected.length > 0
    );

    $("#connected-rows").innerHTML = connected.map(d => `
        <tr>
            <td>${esc(d.ip)}</td>
            <td><code>${esc(d.mac_address)}</code></td>
            <td>${esc(d.category)}</td>
            <td>${d.active ? "Connected" : "Inactive"}</td>
            <td>${Number(d.current_mbps).toFixed(3)} Mbps</td>
            <td>${Number(d.used_mb).toFixed(2)} MB</td>
        </tr>
    `).join("");
}

$("#device-form").addEventListener("submit", e => {
    e.preventDefault();
    const f = e.target;
    run(async () => {
        const r = await api("/api/devices", "POST", Object.fromEntries(new FormData(f)));
        toast(r.message);
        f.reset();
        loadDevices();
    });
});

$("#device-rows").addEventListener("click", e => {
    const b = e.target.closest("button");
    if (!b) return;
    const id = b.dataset.id;
    run(async () => {
        if (b.dataset.act === "del") {
            if (!confirm("Hapus perangkat ini?")) return;
            toast((await api(`/api/devices/${id}`, "DELETE")).message);
        } else if (b.dataset.act === "toggle") {
            const status = b.dataset.status === "allowed" ? "blocked" : "allowed";
            toast((await api(`/api/devices/${id}`, "PUT", { status })).message);
        } else if (b.dataset.act === "limit") {
            const v = prompt("Limit kecepatan (Mbps, 0 = bebas):", b.dataset.v);
            if (v === null) return;
            toast((await api(`/api/devices/${id}`, "PUT", { max_down_mbps: v })).message);
        }
        loadDevices();
    });
});

// ---------- 2. bandwidth ----------
async function loadBandwidth() {
    const [bw, usage] = await Promise.all([api("/api/bandwidth"), api("/api/usage")]);
    $("#global-limit").value = bw.global_limit_mbps;
    $("#usage-list").innerHTML = usage.length ? usage.map(u => {
        const cap = u.limit || bw.global_limit_mbps;
        const pct = Math.min(100, Math.round(u.current_mbps / cap * 100));
        return `<div class="usage">
            <div><strong>${esc(u.name)}</strong>
            <span class="muted">${u.current_mbps} / ${cap} Mbps${u.quota_mb ? " · kuota " + u.used_mb + "/" + u.quota_mb + " MB" : ""}</span></div>
            <div class="bar"><i style="width:${pct}%"></i></div></div>`;
    }).join("") : `<p class="muted">Belum ada perangkat aktif.</p>`;
}
$("#global-form").addEventListener("submit", e => {
    e.preventDefault();
    run(async () => toast((await api("/api/bandwidth", "PUT", { global_limit_mbps: $("#global-limit").value })).message));
});

// ---------- 3. content moderation ----------
async function loadModeration() {
    const [sites, devices] = await Promise.all([api("/api/blocklist"), api("/api/devices")]);
    $("#block-rows").innerHTML = sites.map(s => `
        <tr><td>${esc(s.domain)}</td><td><span class="pill">${esc(s.category)}</span></td>
        <td class="actions"><button class="danger" data-id="${s.id}">Hapus</button></td></tr>`).join("");
    $("#check-mac").innerHTML = `<option value="">(tanpa perangkat)</option>` +
        devices.map(d => `<option value="${esc(d.mac_address)}">${esc(d.name)}</option>`).join("");
}
$("#block-form").addEventListener("submit", e => {
    e.preventDefault();
    const f = e.target;
    run(async () => {
        toast((await api("/api/blocklist", "POST", Object.fromEntries(new FormData(f)))).message);
        f.reset();
        loadModeration();
    });
});
$("#block-rows").addEventListener("click", e => {
    const b = e.target.closest("button");
    if (b) run(async () => { toast((await api(`/api/blocklist/${b.dataset.id}`, "DELETE")).message); loadModeration(); });
});
$("#check-form").addEventListener("submit", e => {
    e.preventDefault();
    run(async () => {
        const r = await api("/api/check", "POST", Object.fromEntries(new FormData(e.target)));
        const el = $("#check-result");
        el.textContent = (r.allowed ? "Diizinkan. " : "Ditolak. ") + r.reason;
        el.className = r.allowed ? "ok" : "bad";
    });
});

// ---------- history ----------
async function loadHistory() {
    const rows = await api("/api/history");
    $("#history-rows").innerHTML = rows.length ? rows.map(r =>
        `<tr><td>${esc(r.created_at)}</td><td>${esc(r.action)}</td><td>${esc(r.detail)}</td></tr>`).join("")
        : `<tr><td colspan="3" class="muted">Belum ada aktivitas.</td></tr>`;
}

showView("dashboard");

// Auto refresh Connected Devices setiap 2 detik
setInterval(() => {
    const devicePage = $("#view-devices");

    if (devicePage && !devicePage.classList.contains("hidden")) {
        run(loadDevices);
    }
}, 2000);


// ---------- REAL-TIME TRAFFIC MONITORING ----------
const trafficCanvas = document.getElementById("traffic-chart");
const trafficCtx = trafficCanvas.getContext("2d");

async function loadTrafficChart() {
    const section = $("#view-bandwidth");

    // Ambil data hanya saat halaman Traffic Engineering dibuka
    if (!section || section.classList.contains("hidden")) return;

    const data = await api("/api/traffic");

    $("#traffic-mode").textContent = data.mode || "off";
    $("#traffic-capacity").textContent =
        Number(data.capacity || 0).toFixed(2) + " Mbps";

    const history = data.history || [];
    const canvas = trafficCanvas;
    const ctx = trafficCtx;

    const width = canvas.clientWidth;
    const height = 280;
    const ratio = window.devicePixelRatio || 1;

    canvas.width = width * ratio;
    canvas.height = height * ratio;
    canvas.style.height = height + "px";

    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const left = 48;
    const right = 15;
    const top = 20;
    const bottom = 35;

    const chartWidth = width - left - right;
    const chartHeight = height - top - bottom;

    const capacity = Math.max(Number(data.capacity) || 1, 0.1);

    // Background grid and labels
    ctx.font = "11px Arial";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.strokeStyle = "#e5e7eb";
    ctx.fillStyle = "#64748b";
    ctx.lineWidth = 1;

    for (let i = 0; i <= 4; i++) {
        const y = top + chartHeight * i / 4;
        const value = capacity * (1 - i / 4);

        ctx.beginPath();
        ctx.moveTo(left, y);
        ctx.lineTo(width - right, y);
        ctx.stroke();

        ctx.fillText(value.toFixed(2), left - 8, y);
    }

    ctx.textAlign = "center";
    ctx.fillText("Waktu (detik)", left + chartWidth / 2, height - 10);

    const categories = [
        { key: "class", color: "#2563eb", label: "Class" },
        { key: "video", color: "#16a34a", label: "Video" },
        { key: "download", color: "#ea580c", label: "Download" }
    ];

    // Draw each traffic category
    categories.forEach(category => {
        ctx.beginPath();
        ctx.strokeStyle = category.color;
        ctx.lineWidth = 2.5;

        history.forEach((point, index) => {
            const x = left +
                (history.length > 1
                    ? index / (history.length - 1) * chartWidth
                    : 0);

            const value = Number(point[category.key]) || 0;
            const y = top + chartHeight -
                Math.min(value / capacity, 1) * chartHeight;

            if (index === 0) {
                ctx.moveTo(x, y);
            } else {
                ctx.lineTo(x, y);
            }
        });

        ctx.stroke();
    });

    // Legend
    let legendX = left;

    categories.forEach(category => {
        ctx.fillStyle = category.color;
        ctx.fillRect(legendX, height - 29, 12, 3);

        ctx.fillStyle = "#334155";
        ctx.textAlign = "left";
        ctx.fillText(category.label, legendX + 17, height - 27);

        legendX += 100;
    });
}

// Refresh grafik setiap 1 detik
setInterval(() => {
    run(loadTrafficChart);
}, 1000);

// Muat grafik saat pertama kali membuka Traffic Engineering
