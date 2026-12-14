const errorBox = document.querySelector("#error");

function showError(err) {
  errorBox.hidden = !err;
  errorBox.textContent = err ? String(err.message || err) : "";
}

async function api(url, options) {
  const response = await fetch(url, options);
  const text = await response.text();
  let data = {};
  if (text) {
    try { data = JSON.parse(text); } catch (_err) { data = { error: text }; }
  }
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}

function settingsBody() {
  return {
    tracker: document.querySelector("#tracker").value.trim(),
    relay: document.querySelector("#relay").value.trim(),
    listen_host: document.querySelector("#listen").value.trim() || "0.0.0.0",
    classic: document.querySelector("#classic").checked,
    stun: document.querySelector("#stun").checked,
    upnp: document.querySelector("#upnp").checked,
    natpmp: document.querySelector("#natpmp").checked,
    punch: document.querySelector("#punch").checked,
    stun_servers: document.querySelector("#stun-servers").value.trim(),
    stun_timeout: 2,
  };
}

async function saveSettings() {
  return api("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(settingsBody()),
  });
}

function fillSettings(settings) {
  if (!settings) return;
  document.querySelector("#tracker").value = settings.tracker || "";
  document.querySelector("#relay").value = settings.relay || "";
  document.querySelector("#listen").value = settings.listen_host || "0.0.0.0";
  document.querySelector("#classic").checked = !!settings.classic;
  document.querySelector("#stun").checked = !!settings.stun;
  document.querySelector("#upnp").checked = !!settings.upnp;
  document.querySelector("#natpmp").checked = !!settings.natpmp;
  document.querySelector("#punch").checked = !!settings.punch;
  if (settings.stun_servers) document.querySelector("#stun-servers").value = settings.stun_servers;
}

function bytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}

function rate(n) {
  return bytes(n) + "/s";
}

function endpointLine(label, value) {
  return "<dt>" + label + "</dt><dd>" + (value == null || value === "" ? "not discovered" : value) + "</dd>";
}

function endpointHtml(endpoint) {
  if (!endpoint) return "<p class=\"muted\">No discovery yet.</p>";
  const stun = endpoint.stun ? endpoint.stun.ip + ":" + endpoint.stun.port : null;
  const observed = endpoint.tracker_observed_udp
    ? endpoint.tracker_observed_udp.ip + ":" + endpoint.tracker_observed_udp.port
    : null;
  const source = endpoint.public_ip_source ? " (" + endpoint.public_ip_source + ")" : "";
  return "<dl>"
    + endpointLine("Private IP", endpoint.private_ip)
    + endpointLine("Public IP", endpoint.public_ip ? endpoint.public_ip + source : null)
    + endpointLine("Local TCP port", endpoint.local_tcp_port)
    + endpointLine("Local UDP port", endpoint.local_udp_port)
    + endpointLine("STUN UDP endpoint", stun)
    + endpointLine("Router-mapped TCP port", endpoint.mapped_tcp_port)
    + endpointLine("Router-mapped UDP port", endpoint.mapped_udp_port)
    + endpointLine("Tracker-observed UDP", observed)
    + "</dl>"
    + (endpoint.hint ? "<p class=\"note\">" + escapeHtml(endpoint.hint) + "</p>" : "");
}

function natHtml(nat) {
  if (!nat) return "";
  return "<dl>"
    + endpointLine("STUN discovery", nat.stun)
    + endpointLine("UPnP / NAT-PMP", nat.port_mapping)
    + endpointLine("UDP hole punching", nat.udp_hole_punch)
    + endpointLine("Direct TCP", nat.direct_tcp)
    + endpointLine("Relay", nat.relay)
    + "</dl>"
    + "<p class=\"note\">" + escapeHtml(nat.separation_note || "") + "</p>";
}

function escapeHtml(text) {
  return String(text).replace(/[&<>]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[ch]));
}

function render(snapshot) {
  const services = [];
  if (snapshot.tracker && snapshot.tracker.running) services.push("tracker " + snapshot.tracker.address);
  else services.push("tracker stopped");
  if (snapshot.relay && snapshot.relay.running) services.push("relay " + snapshot.relay.address);
  else services.push("relay stopped");
  document.querySelector("#services").textContent = services.join(" · ");

  const box = document.querySelector("#transfers");
  if (!snapshot.transfers.length) {
    box.innerHTML = "<p class=\"muted\">No transfers yet.</p>";
  } else {
    box.innerHTML = snapshot.transfers.map((item) => {
      const speed = item.role === "Downloader"
        ? "down " + rate(item.download_speed) + " · up " + rate(item.upload_speed)
        : "up " + rate(item.upload_speed);
      const methods = item.connection_methods.length ? item.connection_methods.join(", ") : "none yet";
      return "<div class=\"card\">"
        + "<strong>" + escapeHtml(item.filename) + "</strong> · " + escapeHtml(item.role)
        + " · " + escapeHtml(item.state)
        + "<div class=\"bar\"><span style=\"width:" + item.progress + "%\"></span></div>"
        + "<div>" + item.progress + "% · " + bytes(item.verified_bytes) + " / " + bytes(item.size)
        + " · " + speed + "</div>"
        + "<div>Peers " + item.connected_peers + " · " + escapeHtml(methods)
        + " · SHA-1 " + escapeHtml(item.sha1) + "</div>"
        + "<div class=\"note\">" + escapeHtml(item.file_path) + "</div>"
        + "<p><a href=\"/api/transfers/" + item.id + "/meta\">metadata</a>"
        + " · <a href=\"/api/transfers/" + item.id + "/file\">file on disk</a> "
        + "<button type=\"button\" class=\"btn-stop\" data-stop=\"" + item.id + "\">Stop</button></p>"
        + "</div>";
    }).join("");
  }

  const peers = document.querySelector("#peers");
  if (!snapshot.peers.length) {
    peers.innerHTML = "<tr><td colspan=\"5\" class=\"muted\">No peers connected.</td></tr>";
  } else {
    peers.innerHTML = snapshot.peers.map((row) => "<tr><td>" + escapeHtml(row.peer_id)
      + "</td><td>" + escapeHtml(row.ip) + "</td><td>" + escapeHtml(row.port)
      + "</td><td>" + escapeHtml(row.method) + "</td><td>" + escapeHtml(row.status)
      + "</td></tr>").join("");
  }

  const network = document.querySelector("#network");
  if (!snapshot.network.length) {
    network.innerHTML = "<p class=\"muted\">Start a seeder or downloader to see that peer's endpoints.</p>";
  } else {
    network.innerHTML = snapshot.network.map((item) => "<div class=\"card\"><strong>"
      + escapeHtml(item.filename) + "</strong> · " + escapeHtml(item.role)
      + endpointHtml(item.endpoint) + natHtml(item.nat) + "</div>").join("");
  }

  const test = snapshot.last_test;
  const testBox = document.querySelector("#test-result");
  if (!test) {
    testBox.innerHTML = "";
  } else {
    const local = test.local;
    testBox.innerHTML = "<div class=\"card\"><strong>Last connection test</strong>"
      + (local ? endpointHtml({
          private_ip: local.private_ip,
          public_ip: local.public_ip,
          public_ip_source: local.public_ip ? "STUN" : null,
          local_tcp_port: local.local_tcp_port,
          local_udp_port: local.local_udp_port,
          stun: local.stun,
          mapped_tcp_port: local.mapped_tcp_port,
          mapped_udp_port: local.mapped_udp_port,
          tracker_observed_udp: null,
          hint: test.hint,
        }) : "")
      + "<dl>"
      + endpointLine("Tracker", test.tracker)
      + endpointLine("STUN discovery", test.stun)
      + endpointLine("UPnP / NAT-PMP", test.port_mapping)
      + endpointLine("UDP hole punching", test.udp_hole_punch)
      + endpointLine("Direct TCP", test.direct_tcp)
      + endpointLine("Relay", test.relay)
      + "</dl>"
      + (test.details || []).map((line) => "<p class=\"note\">" + escapeHtml(line) + "</p>").join("")
      + "</div>";
  }

  const logs = document.querySelector("#logs");
  logs.textContent = (snapshot.logs || []).map((entry) => {
    const stamp = new Date(entry.time * 1000).toLocaleTimeString();
    return stamp + "  " + entry.message;
  }).join("\n");
  logs.scrollTop = logs.scrollHeight;
}

document.querySelector("#start-tracker").onclick = async () => {
  try {
    showError(null);
    await saveSettings();
    const data = await api("/api/tracker/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    document.querySelector("#tracker").value = data.address;
  } catch (err) { showError(err); }
};

document.querySelector("#stop-tracker").onclick = () => api("/api/tracker/stop", { method: "POST" }).catch(showError);
document.querySelector("#start-relay").onclick = async () => {
  try {
    showError(null);
    await saveSettings();
    const data = await api("/api/relay/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    if (!document.querySelector("#relay").value.trim()) document.querySelector("#relay").value = data.address;
  } catch (err) { showError(err); }
};
document.querySelector("#stop-relay").onclick = () => api("/api/relay/stop", { method: "POST" }).catch(showError);

document.querySelector("#share-form").onsubmit = async (event) => {
  event.preventDefault();
  const file = document.querySelector("#share-file").files[0];
  if (!file) return;
  const body = new FormData();
  body.append("file", file);
  try {
    showError(null);
    await saveSettings();
    await api("/api/files/share", { method: "POST", body });
  } catch (err) { showError(err); }
};

document.querySelector("#download-form").onsubmit = async (event) => {
  event.preventDefault();
  const meta = document.querySelector("#meta-file").files[0];
  const destination = document.querySelector("#destination").value.trim();
  if (!meta || !destination) return;
  const body = new FormData();
  body.append("meta", meta);
  body.append("destination", destination);
  try {
    showError(null);
    await saveSettings();
    await api("/api/files/download", { method: "POST", body });
  } catch (err) { showError(err); }
};

document.querySelector("#transfers").onclick = (event) => {
  const id = event.target.getAttribute("data-stop");
  if (!id) return;
  api("/api/transfers/" + id + "/stop", { method: "POST" }).catch(showError);
};

document.querySelector("#run-test").onclick = async () => {
  const button = document.querySelector("#run-test");
  button.disabled = true;
  try {
    showError(null);
    await saveSettings();
    await api("/api/network/test", { method: "POST" });
  } catch (err) {
    showError(err);
  } finally {
    button.disabled = false;
  }
};

function connect() {
  const socket = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  socket.onmessage = (event) => {
    try { render(JSON.parse(event.data)); } catch (err) { showError(err); }
  };
  socket.onclose = () => setTimeout(connect, 1000);
}

api("/api/status").then((data) => fillSettings(data.settings)).catch(showError);
connect();
