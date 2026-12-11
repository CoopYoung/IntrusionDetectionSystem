const token = new URLSearchParams(location.search).get("token");
const badTypes = new Set([
  "MAC_CONFLICT",
  "GATEWAY_CLAIM",
  "UNSOLICITED_REPLY",
  "GRAT_ARP",
  "ROGUE_DHCP",
  "ARP_SWEEP",
  "DHCP_SWEEP",
  "SYN_SCAN",
  "SYN_FLOOD",
  "PORT_SCAN",
  "ANOMALY"
]);

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));
}

function headers() {
  const h = {};
  if (token)
    h["X-Ids-Token"] = token;
  return h;
}

async function getJson(path) {
  const res = await fetch(path, { headers: headers(), cache: "no-store" });
  if (res.status === 401)
    throw new Error("token");
  if (!res.ok)
    throw new Error("http " + res.status);
  return res.json();
}

function ago(ts) {
  if (!ts)
    return "-";
  const sec = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (sec < 5)
    return "just now";
  if (sec < 60)
    return sec + "s ago";
  if (sec < 3600)
    return Math.floor(sec / 60) + "m ago";
  if (sec < 86400)
    return Math.floor(sec / 3600) + "h ago";
  return Math.floor(sec / 86400) + "d ago";
}

function renderStats(summary) {
  const tiles = [
    ["Devices online", summary.devices_online + "/" + summary.devices, "ok"],
    ["Alerts", summary.alerts_total, summary.alerts_total ? "warn" : ""],
    ["Packets", summary.packets, ""],
    ["Drops", summary.drops, summary.drops ? "bad" : ""]
  ];
  document.getElementById("stats").innerHTML = tiles.map(([label, value, cls]) =>
    `<article class="stat ${cls}"><span>${esc(label)}</span><strong>${esc(value)}</strong></article>`
  ).join("");
}

function renderDevices(devices) {
  const body = document.getElementById("devices");
  const rows = devices.devices || [];
  document.getElementById("dev-meta").textContent = rows.length + " known";
  if (!rows.length) {
    body.innerHTML = `<tr><td class="empty" colspan="6">No devices yet.</td></tr>`;
    return;
  }
  body.innerHTML = rows.map((d) => {
    const mac = d.trusted_mac && d.trusted_mac !== d.mac
      ? `${d.mac} (trusted ${d.trusted_mac})`
      : (d.mac || "-");
    return `<tr>
      <td class="${d.online ? "state-on" : "state-off"}">${d.online ? "online" : "offline"}</td>
      <td class="mono">${esc(d.ip)}</td>
      <td class="mono">${esc(mac)}</td>
      <td>${esc(d.vendor || "-")}</td>
      <td>${esc(d.hostname || "-")}</td>
      <td class="mono">${esc(ago(d.last_seen))}</td>
    </tr>`;
  }).join("");
}

function renderAlerts(payload) {
  const box = document.getElementById("alerts");
  const rows = payload.alerts || [];
  document.getElementById("alert-meta").textContent = rows.length ? "newest first" : "";
  if (!rows.length) {
    box.innerHTML = `<p class="empty">No alerts.</p>`;
    return;
  }
  box.innerHTML = rows.map((a) => {
    const bad = badTypes.has(a.type);
    return `<article class="alert ${bad ? "bad" : ""}">
      <div class="kind">${esc(a.type)} <span class="alert-time">${esc(ago(a.ts))}</span></div>
      <p>${esc(a.message)}</p>
    </article>`;
  }).join("");
}

function renderCallout(alerts) {
  const el = document.getElementById("callout");
  const hit = (alerts.alerts || []).find((a) => badTypes.has(a.type));
  if (!hit) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.classList.remove("hidden");
  el.textContent = hit.type + ": " + hit.message;
}

function setPill(summary, failed) {
  const pill = document.getElementById("status-pill");
  pill.className = "pill";
  if (failed === "token") {
    pill.classList.add("bad");
    pill.textContent = "token required";
    return;
  }
  if (failed) {
    pill.classList.add("bad");
    pill.textContent = "offline";
    return;
  }
  if (summary.learning) {
    pill.classList.add("learn");
    pill.textContent = "learning";
    return;
  }
  pill.classList.add("ok");
  pill.textContent = "watching";
}

async function tick() {
  const sub = document.getElementById("sub");
  try {
    const [summary, devices, alerts] = await Promise.all([
      getJson("/api/summary"),
      getJson("/api/devices"),
      getJson("/api/alerts?limit=40")
    ]);
    const mirror = summary.mirror_iface ? " mirror " + summary.mirror_iface : "";
    sub.textContent = summary.iface + mirror + "  up " + summary.uptime_sec + "s";
    setPill(summary, null);
    renderStats(summary);
    renderDevices(devices);
    renderAlerts(alerts);
    renderCallout(alerts);
  } catch (err) {
    setPill(null, err && err.message === "token" ? "token" : "offline");
    if (err && err.message === "token")
      sub.textContent = "Open this page with ?token= on the query string.";
    else
      sub.textContent = "The daemon did not answer.";
  }
}

tick();
setInterval(tick, 2000);
