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
  "ANOMALY",
  "GATEWAY_DOWN",
  "DEVICE_OFFLINE",
  "IPV6_RA",
  "NAME_REPLY",
  "WPAD",
  "DARK_PROBE",
  "MAC_BURST",
  "UPNP",
  "BAD_DNS",
  "CLEARTEXT",
  "SERVICE_CONFLICT"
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
  if (summary.gateway_up === true)
    tiles.splice(1, 0, ["Gateway", "up", "ok"]);
  else if (summary.gateway_up === false)
    tiles.splice(1, 0, ["Gateway", "down", "bad"]);
  document.getElementById("stats").innerHTML = tiles.map(([label, value, cls]) =>
    `<article class="stat ${cls}"><span>${esc(label)}</span><strong>${esc(value)}</strong></article>`
  ).join("");
}

function renderDevices(devices) {
  const body = document.getElementById("devices");
  const rows = devices.devices || [];
  document.getElementById("dev-meta").textContent = rows.length + " known";
  if (!rows.length) {
    body.innerHTML = `<tr><td class="empty" colspan="8">No devices yet.</td></tr>`;
    return;
  }
  body.innerHTML = rows.map((d) => {
    const mac = d.trusted_mac && d.trusted_mac !== d.mac
      ? `${d.mac} (trusted ${d.trusted_mac})`
      : (d.mac || "-");
    const services = (d.services || []).map((s) => {
      const port = s.port ? ":" + s.port : "";
      return (s.name || s.type || "service") + port;
    }).join(", ");
    return `<tr>
      <td class="${d.online ? "state-on" : "state-off"}">${d.online ? "online" : "offline"}</td>
      <td class="mono">${esc(d.ip)}</td>
      <td class="mono">${esc(mac)}</td>
      <td>${esc(d.vendor || "-")}</td>
      <td>${esc(d.hostname || "-")}</td>
      <td class="services">${esc(services || "-")}</td>
      <td><button class="watch ${d.watched ? "on" : ""}" data-ip="${esc(d.ip)}" data-watched="${d.watched ? "1" : "0"}">${d.watched ? "watched" : "watch"}</button></td>
      <td class="mono">${esc(ago(d.last_seen))}</td>
    </tr>`;
  }).join("");
}

function renderHistory(payload) {
  const box = document.getElementById("history");
  const rows = payload.events || [];
  document.getElementById("hist-meta").textContent = rows.length ? "newest first" : "";
  if (!rows.length) {
    box.innerHTML = `<p class="empty">No presence changes yet.</p>`;
    return;
  }
  box.innerHTML = rows.map((ev) => `<article class="alert">
      <div class="kind">${esc(ev.kind)} <span class="alert-time">${esc(ago(ev.ts))}</span></div>
      <p>${esc(ev.message)}</p>
    </article>`).join("");
}

async function setWatch(ip, watched) {
  const res = await fetch("/api/devices/watch?ip=" + encodeURIComponent(ip) + "&watched=" + (watched ? "1" : "0"), {
    method: "POST",
    headers: headers()
  });
  if (res.status === 401) {
    document.getElementById("sub").textContent = "Set -T and open this page with ?token= to change watches.";
    return;
  }
  if (!res.ok)
    return;
  tick();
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
    const [summary, devices, alerts, history] = await Promise.all([
      getJson("/api/summary"),
      getJson("/api/devices"),
      getJson("/api/alerts?limit=40"),
      getJson("/api/history?limit=40")
    ]);
    const mirror = summary.mirror_iface ? " mirror " + summary.mirror_iface : "";
    sub.textContent = summary.iface + mirror + "  up " + summary.uptime_sec + "s";
    setPill(summary, null);
    renderStats(summary);
    renderDevices(devices);
    renderAlerts(alerts);
    renderHistory(history);
    renderCallout(alerts);
  } catch (err) {
    setPill(null, err && err.message === "token" ? "token" : "offline");
    if (err && err.message === "token")
      sub.textContent = "Open this page with ?token= on the query string.";
    else
      sub.textContent = "The daemon did not answer.";
  }
}

document.getElementById("devices").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button.watch");
  if (!btn)
    return;
  setWatch(btn.dataset.ip, btn.dataset.watched !== "1");
});

tick();
setInterval(tick, 2000);
