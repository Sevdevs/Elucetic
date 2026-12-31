package main

const pageHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Elucetic Console</title><link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9Ii0yIDAgMTIyIDEyMiIgZmlsbD0iIzliODBmZiI+PHBhdGggZD0iTTE3LjAgODguNUwxNi44IDg0LjNMMTYuOCA4MC4xTDE2LjggNzUuOUwxNi44IDcxLjhMMTcuMCA2Ny43TDE3LjIgNjMuNkwxNy41IDU5LjVMMTcuOSA1NS40TDE4LjMgNTEuNEwxOC44IDQ3LjRMMTkuMyA0My4zTDE5LjkgMzkuM0wyMC42IDM1LjNMMjEuNCAzMS4zQTcuNSA3LjUgMCAwIDAgNi42IDI4LjdMNi4wIDMzLjJMNS42IDM3LjZMNS4zIDQyLjBMNS4yIDQ2LjRMNS4xIDUwLjhMNS4yIDU1LjFMNS41IDU5LjVMNS45IDYzLjlMNi40IDY4LjJMNy4xIDcyLjVMNy45IDc2LjhMOC44IDgxLjFMOS45IDg1LjNMMTEuMCA4OS41QTMuMCAzLjAgMCAwIDAgMTcuMCA4OC41WiIvPjxwYXRoIGQ9Ik0yNy4wIDkxLjdMMjkuMCA4Ni4xTDMxLjAgODAuNUwzMy4xIDc1LjBMMzUuMyA2OS42TDM3LjYgNjQuMkw0MC4wIDU4LjlMNDIuNCA1My42TDQ1LjAgNDguNEw0Ny43IDQzLjJMNTAuNCAzOC4xTDUzLjMgMzMuMUw1Ni4yIDI4LjBMNTkuMiAyMy4xTDYyLjMgMTguMkE4LjIgOC4yIDAgMCAwIDQ4LjEgOS45TDQ1LjMgMTUuM0w0Mi42IDIwLjlMNDAuMSAyNi40TDM3LjcgMzIuMEwzNS40IDM3LjdMMzMuMyA0My40TDMxLjMgNDkuMUwyOS41IDU0LjlMMjcuNyA2MC43TDI2LjIgNjYuNUwyNC43IDcyLjRMMjMuNCA3OC4zTDIyLjIgODQuM0wyMS4yIDkwLjNBMy4wIDMuMCAwIDAgMCAyNy4wIDkxLjdaIi8+PHBhdGggZD0iTTM1LjIgOTguM0wzOS4zIDkzLjRMNDMuNSA4OC41TDQ3LjggODMuOEw1Mi4yIDc5LjJMNTYuNyA3NC43TDYxLjIgNzAuM0w2NS44IDY1LjlMNzAuNSA2MS43TDc1LjMgNTcuNkw4MC4xIDUzLjZMODUuMSA0OS43TDkwLjEgNDUuOUw5NS4yIDQyLjJMMTAwLjQgMzguNkE4LjUgOC41IDAgMCAwIDkwLjEgMjUuMUw4NS4xIDI5LjRMODAuMSAzMy45TDc1LjMgMzguNEw3MC42IDQzLjFMNjYuMCA0Ny44TDYxLjUgNTIuN0w1Ny4yIDU3LjZMNTMuMCA2Mi42TDQ4LjkgNjcuOEw0NC45IDczLjBMNDEuMSA3OC4zTDM3LjQgODMuOEwzMy44IDg5LjNMMzAuMyA5NC45QTMuMCAzLjAgMCAwIDAgMzUuMiA5OC4zWiIvPjxwYXRoIGQ9Ik00MC4yIDEwNy4wTDQ1LjEgMTA0LjNMNTAuMSAxMDEuNkw1NS4xIDk5LjFMNjAuMSA5Ni43TDY1LjEgOTQuNEw3MC4yIDkyLjJMNzUuMyA5MC4yTDgwLjUgODguMkw4NS43IDg2LjRMOTAuOSA4NC44TDk2LjIgODMuMkwxMDEuNSA4MS43TDEwNi44IDgwLjRMMTEyLjIgNzkuMkE4LjIgOC4yIDAgMCAwIDEwNy45IDYzLjJMMTAyLjMgNjUuMUw5Ni44IDY3LjFMOTEuMyA2OS4zTDg1LjkgNzEuNUw4MC42IDc0LjBMNzUuNCA3Ni42TDcwLjMgNzkuM0w2NS4yIDgyLjFMNjAuMiA4NS4xTDU1LjQgODguM0w1MC42IDkxLjVMNDUuOSA5NC45TDQxLjMgOTguNUwzNi43IDEwMi4xQTMuMCAzLjAgMCAwIDAgNDAuMiAxMDcuMFoiLz48cGF0aCBkPSJNNDEuNyAxMTcuMEw0NS45IDExNi40TDUwLjEgMTE2LjBMNTQuMiAxMTUuNkw1OC4zIDExNS4zTDYyLjQgMTE1LjJMNjYuNSAxMTUuMUw3MC42IDExNS4xTDc0LjYgMTE1LjFMNzguNyAxMTUuM0w4Mi43IDExNS42TDg2LjcgMTE1LjlMOTAuNyAxMTYuM0w5NC44IDExNi44TDk4LjggMTE3LjRBNy41IDcuNSAwIDAgMCAxMDAuOCAxMDIuNkw5Ni4zIDEwMi4yTDkxLjggMTAxLjlMODcuNCAxMDEuOEw4Mi45IDEwMS45TDc4LjUgMTAyLjFMNzQuMSAxMDIuNUw2OS43IDEwMy4xTDY1LjQgMTAzLjhMNjEuMSAxMDQuNkw1Ni44IDEwNS43TDUyLjYgMTA2LjhMNDguNCAxMDguMUw0NC4yIDEwOS42TDQwLjEgMTExLjJBMy4wIDMuMCAwIDAgMCA0MS43IDExNy4wWiIvPjwvc3ZnPg==">
<meta name="viewport" content="width=device-width,initial-scale=1">
<script nonce="{{NONCE}}" src="/shell/look.js"></script><link rel="stylesheet" href="/shell/shell.css"><script nonce="{{NONCE}}" src="/shell/shell.js"></script>
<style>
#view{display:flex;flex-direction:column;min-height:0;padding-bottom:24px}
.view{display:none}.view.on{display:block}#v-term.on{display:flex;flex-direction:column;flex:1;min-height:0}
#view select,#view input{font:inherit;color:var(--text);background:var(--surface-2);border:1px solid var(--border-strong);border-radius:8px;padding:8px 11px}
.hint{color:var(--text-weak);font-size:13px}.err{color:var(--danger);font-size:13px}.err:not(:empty){margin:0 0 12px}
.link{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:14px 16px}.link #port{flex:1 1 220px;min-width:0}
.link label{color:var(--text-weak);font-size:13px;font-weight:600}
.termbox{flex:1;min-height:260px;display:flex;flex-direction:column;border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;background:var(--surface)}
.tools{display:flex;gap:6px;flex-wrap:wrap;padding:10px 12px;border-bottom:1px solid var(--border)}
/* the screen of the switch stays dark in both themes, like a real terminal */
#term{flex:1;min-height:0;margin:0;padding:14px 16px;overflow:auto;font:13.5px/1.4 var(--mono);white-space:pre-wrap;word-break:break-all;outline:none;background:#08070d;color:#ece9f6}
#term:focus{box-shadow:inset 0 0 0 1px var(--primary)}.cur{background:#ece9f6;color:#08070d}
.cmd{display:flex;gap:8px;padding:10px 12px;border-top:1px solid var(--border)}
#view #line{flex:1;min-width:0;font-family:var(--mono);font-size:13px}
.dev{padding:11px 2px;border-top:1px solid var(--border);display:grid;grid-template-columns:10px minmax(0,1fr) auto;gap:12px;align-items:center}.dev:first-child{border-top:0}
.dev b{font-weight:600}.dev .hint{overflow-wrap:anywhere}.path{font-family:var(--mono);font-size:12.5px;word-break:break-all;color:var(--text)}
</style><link rel="stylesheet" href="/shell/look.css"></head><body>
<div class="shell"><aside class="sidebar"></aside><main class="main"><header class="topbar"></header><div class="content" id="view">
<section class="view on" id="v-term">
<div class="panel link"><label for="port">Port</label><select id="port"></select><button id="refresh" class="btn" title="Look for ports again">Look again</button><label for="baud">Speed</label>
<select id="baud"><option>9600</option><option>19200</option><option>38400</option><option>57600</option><option>115200</option></select>
<button id="connect" class="btn primary">Connect</button><button id="disconnect" class="btn" disabled>Disconnect</button></div>
<div id="openErr" class="err" role="alert"></div>
<div class="termbox"><div class="tools">
<button class="btn small" data-k="\r">Enter</button><button class="btn small" data-k=" ">Space (more)</button><button class="btn small" data-k="?">?</button><button class="btn small" data-k="\t">Tab</button>
<button class="btn small" data-k="\u0003">Ctrl+C</button><button class="btn small" data-k="\u001a">Ctrl+Z</button><button class="btn small" data-k="\u001e">Ctrl+Shift+6</button>
<button id="brk" class="btn small" title="Send a serial break (used for password recovery on some devices)">Break</button><button id="clear" class="btn small">Clear screen</button>
</div>
<pre id="term" tabindex="0" aria-label="Terminal"></pre>
<form class="cmd" id="cmdf"><input id="line" autocomplete="off" spellcheck="false" aria-label="Command" placeholder="Type a command and press Enter (or click the black area and type directly)"><button class="btn primary">Send</button></form></div>
</section>
<section class="view" id="v-devices"><div class="panel"><h2 id="devTitle"></h2><div id="diag" class="hint">Checking…</div></div></section>
<section class="view" id="v-log"><div class="panel"><h2 id="logTitle"></h2><div id="log" class="hint">Everything the switch sends is saved to a log file next to Elucetic Console while connected.</div></div>
<div class="panel"><h2 id="tipTitle"></h2><div class="hint">Cisco default: 9600 baud, 8 data bits, no parity, 1 stop bit, no flow control. Elucetic Console always uses 8 data bits, no parity and 1 stop bit.</div></div></section>
</div></main></div>
<script nonce="{{NONCE}}">
const TOKEN = "{{TOKEN}}";
const $ = s => document.querySelector(s);
/* pages */
const VIEWS = [{ id: "term", label: "Terminal", icon: "terminal", sub: "Serial console for switches and routers" }, { section: "Connection" }, { id: "devices", label: "Devices", sub: "Serial and console devices Windows can see" },
  { section: "Records" }, { id: "log", label: "Session log", icon: "logs", sub: "Where this session is saved" }];
let view = "term", seen = 0;
Shell.start("Console", "Connect", 'data-main');
$("#devTitle").innerHTML = Shell.ICON.devices + "What Windows sees"; $("#logTitle").innerHTML = Shell.ICON.logs + "Session log"; $("#tipTitle").innerHTML = Shell.ICON.plug + "Connection settings";
function side() { Shell.nav(VIEWS.map(v => v.id === "devices" ? {...v, count: seen} : v), view); }
function go(v) {
  view = v; side();
  const p = VIEWS.find(x => x.id === v); Shell.page(p.label, p.sub);
  document.querySelectorAll(".view").forEach(x => x.classList.toggle("on", x.id === "v-" + v));
  if (v === "term") $("#term").scrollTop = $("#term").scrollHeight;
}
$("#nav").addEventListener("click", e => { const b = e.target.closest("[data-view]"); if (b) go(b.dataset.view); });
$("#mainAction").addEventListener("click", () => { go("term"); $($("#disconnect").disabled ? "#connect" : "#disconnect").click(); });
go("term");
async function api(path, opts = {}) {
  const r = await fetch(path, {...opts, headers: {"X-Token": TOKEN, ...(opts.headers || {})}});
  if (r.status === 403) { location.reload(); throw new Error("reloading"); } // Elucetic was restarted: get its new page
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
/* terminal: lines with a cursor; understands CR, LF, backspace and strips escape codes */
let lines = [[]], col = 0, esc = "";
function feed(s) {
  for (const ch of s) {
    if (esc) { esc += ch; if (/^\x1b(\[[0-9;?]*[@-~]|[^\[])$/.test(esc) || esc.length > 16) esc = ""; continue; }
    if (ch === "\x1b") { esc = ch; continue; }
    const row = lines[lines.length - 1];
    if (ch === "\n") { lines.push([]); col = 0; }
    else if (ch === "\r") { col = 0; }
    else if (ch === "\b") { col = Math.max(0, col - 1); }
    else if (ch < " " || ch === "\x7f") { }
    else { row[col] = ch; col++; }
  }
  if (lines.length > 6000) lines = lines.slice(-5000);
  render();
}
function render() {
  const t = $("#term"), atEnd = t.scrollTop + t.clientHeight >= t.scrollHeight - 30;
  const last = lines[lines.length - 1];
  const before = lines.slice(0, -1).map(r => Array.from(r, c => c || " ").join("")).join("\n");
  const head = Array.from(last.slice(0, col), c => c || " ").join(""), cur = last[col] || " ", tail = Array.from(last.slice(col + 1), c => c || " ").join("");
  t.textContent = "";
  t.append(document.createTextNode((before ? before + "\n" : "") + head));
  const c = document.createElement("span"); c.className = "cur"; c.textContent = cur; t.append(c);
  t.append(document.createTextNode(tail));
  if (atEnd) t.scrollTop = t.scrollHeight;
}
let next = -1;
async function poll() {
  for (;;) {
    try { const r = await api("/api/output?from=" + next); if (r.data) feed(r.data); next = r.next; }
    catch (e) { await new Promise(r => setTimeout(r, 2000)); }
  }
}
const send = s => api("/api/send", {method: "POST", body: s}).then(r => { if (!r.ok) $("#openErr").textContent = r.error; });
/* type directly into the black area, like a real terminal */
$("#term").addEventListener("keydown", e => {
  const k = e.key, map = {Enter: "\r", Backspace: "\b", Tab: "\t", Escape: "\x1b", ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", ArrowRight: "\x1b[C", ArrowLeft: "\x1b[D", Delete: "\x7f"};
  let s = null;
  if (e.ctrlKey && k.length === 1 && /[a-z]/i.test(k)) s = String.fromCharCode(k.toUpperCase().charCodeAt(0) - 64);
  else if (e.ctrlKey && e.shiftKey && k === "^") s = "\x1e";
  else if (map[k]) s = map[k];
  else if (k.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) s = k;
  if (s !== null) { e.preventDefault(); send(s); }
});
$("#term").addEventListener("paste", e => { e.preventDefault(); send(e.clipboardData.getData("text").replace(/\r?\n/g, "\r")); });
$("#cmdf").addEventListener("submit", e => { e.preventDefault(); send($("#line").value + "\r"); $("#line").value = ""; });
document.querySelectorAll("[data-k]").forEach(b => b.addEventListener("click", () => send(JSON.parse('"' + b.dataset.k + '"'))));
$("#brk").addEventListener("click", () => api("/api/break", {method: "POST"}));
$("#clear").addEventListener("click", () => { lines = [[]]; col = 0; render(); });
async function loadPorts() {
  const r = await api("/api/ports");
  const sel = $("#port"), keep = sel.value;
  sel.innerHTML = r.ports && r.ports.length ? r.ports.map(p => '<option value="' + p.name + '">' + p.name + ' (' + p.device.replace(/^\\Device\\/, "") + ')</option>').join("") : '<option value="">No COM ports found</option>';
  if (keep) sel.value = keep;
  $("#connect").disabled = !(r.ports && r.ports.length);
}
const esc_ = s => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
async function loadDiag() {
  const r = await api("/api/diag");
  const d = [].concat(r.devices || []);
  if (r.error) { $("#diag").innerHTML = '<div class="err">' + esc_(r.error) + "</div>"; return; }
  const rel = d.filter(x => x.Class === "Ports" || x.Status !== "OK" || /usb serial|cdc|cisco|console|com\d/i.test(x.FriendlyName || ""));
  seen = rel.length; side();
  $("#diag").innerHTML = rel.length ? rel.map(x => '<div class="dev"><span class="status-dot ' + (x.Status !== "OK" ? "bad" : x.Class === "Ports" ? "ok" : "wait") + '"></span><div><b style="color:var(--text)">' + esc_(x.FriendlyName || x.InstanceId) + '</b><div class="hint">' + esc_(x.InstanceId) + '</div></div><div class="hint">' + esc_(x.Class || "no class") + " · " + esc_(x.Status) + (x.Problem && x.Problem !== "CM_PROB_NONE" ? " · " + esc_(x.Problem) : "") + "</div></div>").join("")
    : "No serial or console devices are connected. Check the cable (some mini-USB cables only charge) and that the switch is on.";
}
async function loadState() {
  const s = await api("/api/state");
  Shell.status(s.connected ? "ok" : "wait", s.connected ? "Connected to " + s.port + ", " + s.baud + " baud" : "Not connected");
  $("#mainAction").innerHTML = s.connected ? "Disconnect" : Shell.ICON.plug + "Connect";
  $("#connect").disabled = s.connected; $("#disconnect").disabled = !s.connected;
  if (s.log) $("#log").innerHTML = 'Saving to <span class="path">' + esc_(s.log) + "</span>";
  if (s.error) $("#openErr").textContent = s.error;
}
$("#refresh").addEventListener("click", () => { loadPorts(); loadDiag(); });
$("#connect").addEventListener("click", async () => {
  $("#openErr").textContent = "";
  const r = await api("/api/open", {method: "POST", body: JSON.stringify({port: $("#port").value, baud: +$("#baud").value})});
  if (!r.ok) $("#openErr").textContent = r.error;
  await loadState(); $("#term").focus();
});
$("#disconnect").addEventListener("click", async () => { await api("/api/close", {method: "POST"}); loadState(); });
loadPorts(); loadDiag(); loadState().catch(() => {}).then(Look.ready); poll();
setInterval(() => { loadState().catch(e => { if (e.message !== "reloading") Shell.status("bad", "Console is not responding"); }); if (!$("#connect").disabled) loadPorts(); }, 4000);
setInterval(loadDiag, 8000);
</script></body></html>`
