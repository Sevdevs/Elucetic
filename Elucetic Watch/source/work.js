/* The pages where people do their own work in Watch: searching with KQL, dashboards,
 * their own rules and automation. It shares $, esc, api, S and the rest with page.html. */
"use strict";
const HOURS = [["1", "Last hour"], ["4", "Last 4 hours"], ["24", "Last 24 hours"], ["72", "Last 3 days"], ["168", "Last 7 days"], ["720", "Last 30 days"], ["", "All time"]];
const DRAWS = [["table", "Table"], ["bar", "Bars"], ["column", "Columns"], ["line", "Line"], ["area", "Area"], ["pie", "Ring"], ["number", "One number"]];
const TILES = [["number", "One number"], ["bar", "Bars"], ["column", "Columns over time"], ["line", "Line over time"], ["pie", "Ring"], ["table", "Table"]];
const pickList = (o, v) => o.map(([k, t]) => `<option value="${esc(k)}" ${String(k) === String(v) ? "selected" : ""}>${esc(t)}</option>`).join("");
const EXAMPLES = [
  ["Failed logins by address", 'SigninLogs\n| where ResultType != "0"\n| summarize Failed = count(), Accounts = dcount(UserPrincipalName) by IPAddress\n| sort by Failed desc'],
  ["Failed, then got in", 'let guessed = SigninLogs\n    | where ResultType != "0"\n    | summarize Failed = count() by IPAddress\n    | where Failed >= 5;\nSigninLogs\n| where ResultType == "0"\n| join kind=inner guessed on IPAddress\n| project TimeGenerated, Computer, UserPrincipalName, IPAddress, Failed'],
  ["Logins over time", 'SigninLogs\n| extend Result = iff(ResultType == "0", "Worked", "Failed")\n| summarize Logins = count() by bin(TimeGenerated, 1h), Result\n| render columnchart'],
  ["Ports that were knocked on", 'CommonSecurityLog\n| where DeviceAction == "Deny"\n| summarize Ports = dcount(DestinationPort), make_set(DestinationPort, 30) by SourceIP\n| where Ports > 10'],
  ["Commands run as administrator", 'DeviceProcessEvents\n| where ActionType == "SudoCommand"\n| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine\n| sort by TimeGenerated desc'],
  ["Hidden PowerShell commands", 'DeviceProcessEvents\n| where FileName =~ "powershell.exe"\n| where ProcessCommandLine matches regex @"(?i)-e(nc|ncodedcommand)?\\s"\n| extend Code = extract(@"(?i)-e\\w*\\s+(\\S+)", 1, ProcessCommandLine)\n| project TimeGenerated, DeviceName, AccountName, Readable = base64_decode_tostring(Code)'],
  ["New accounts and new administrators", 'WatchLogs\n| where Kind in ("user_added", "admin_added", "group_added")\n| project TimeGenerated, Computer, Kind, User, Message'],
  ["Windows event numbers, most common first", 'SecurityEvent\n| summarize Times = count(), Example = take_any(Activity) by EventID\n| sort by Times desc'],
  ["An address, in every table", 'search "203.0.113.77"\n| summarize Lines = count() by $table'],
  ["Logs per device", 'WatchLogs\n| summarize Lines = count() by Computer\n| render piechart']
];
const STARTER = { name: "Logins and attacks", tiles: [
  { title: "Failed logins", query: 'SigninLogs\n| where ResultType != "0"\n| count', draw: "number", hours: 24 }, { title: "Blocked by the firewall", query: 'CommonSecurityLog\n| where DeviceAction == "Deny"\n| count', draw: "number", hours: 24 },
  { title: "Open alerts", query: 'SecurityAlert\n| where Status == "New"\n| count', draw: "number", hours: 720 }, { title: "Logins, worked and failed", query: EXAMPLES[2][1], draw: "column", hours: 24, wide: true },
  { title: "Who fails most", query: 'SigninLogs\n| where ResultType != "0"\n| summarize Failed = count() by UserPrincipalName\n| top 8 by Failed', draw: "bar", hours: 24 }, { title: "Logs per device", query: EXAMPLES[9][1], draw: "pie", hours: 24 },
  { title: "Newest alerts", query: "SecurityAlert\n| project TimeGenerated, AlertSeverity, AlertName, Computer\n| top 8 by TimeGenerated", draw: "table", hours: 720, wide: true }] };

/* ---- the editor: a plain text box with coloured text behind it ---- */
const KEY = new Set("where filter project extend summarize count take limit top sort order distinct join lookup union search parse render by on asc desc let kind and or not in has contains startswith endswith between matches regex has_any has_all contains_cs has_cs inner leftouter leftanti leftsemi rightouter fullouter innerunique with dynamic datetime timespan true false range print datatable from to step mv getschema as".split(" "));
const FN = "ago now bin count countif dcount dcountif sum sumif avg min max make_set make_list arg_max arg_min take_any percentile stdev iff case coalesce isempty isnotempty isnull isnotnull strcat strlen tolower toupper substring split replace_string replace_regex extract extract_all trim indexof tostring toint tolong todouble todatetime todynamic parse_json startofday startofweek startofmonth hourofday dayofweek format_datetime datetime_diff round abs array_length ipv4_is_private ipv4_is_in_range base64_decode_tostring url_decode hash_sha256 pack_array toscalar".split(" ");
const STEPS = ["where", "project", "extend", "summarize", "count", "top", "sort by", "take", "distinct", "join kind=inner", "union", "parse", "mv-expand", "project-away", "project-rename", "render timechart", "render barchart", "render piechart"];
let TABLES = [];
const allCols = () => [...new Set(TABLES.flatMap(t => t.cols.map(c => c.name)))];
function paint(q) {
  const names = new Set(TABLES.map(t => t.name));
  return q.replace(/(\/\/[^\n]*)|(@?"(?:[^"\\\n]|\\.)*"?|@?'(?:[^'\\\n]|\\.)*'?)|(\b\d+(?:\.\d+)?(?:ms|[dhms])?\b)|([A-Za-z_$][\w$]*)|([\s\S])/g, (m, com, str, n, w) =>
    com ? `<i class="q-c">${esc(m)}</i>` : str ? `<i class="q-s">${esc(m)}</i>` : n ? `<i class="q-n">${esc(m)}</i>` : w ? names.has(w) ? `<i class="q-t">${esc(m)}</i>` : KEY.has(w) ? `<i class="q-k">${esc(m)}</i>` : FN.includes(w) ? `<i class="q-f">${esc(m)}</i>` : esc(m) : esc(m));
}
const editor = (id, q, rows) => `<div class="ed"><pre aria-hidden="true"></pre><textarea id="${id}" spellcheck="false" autocomplete="off" autocapitalize="off" wrap="off" rows="${rows}" aria-label="Search in KQL" placeholder="Start with a table, for example: SigninLogs">${esc(q)}</textarea></div><div class="sug" id="${id}Sug" aria-live="polite"></div>`;
function edDraw(t) { const p = t.previousElementSibling; p.innerHTML = paint(t.value) + "\n"; p.scrollTop = t.scrollTop; p.scrollLeft = t.scrollLeft; }
function suggest(t) {
  const b = $("#" + t.id + "Sug"), left = t.value.slice(0, t.selectionStart), m = /([A-Za-z_][\w]*)$/.exec(left); suggest.list = [];
  if (m && m[1].length > 1 && t.selectionStart === t.selectionEnd && !/^\w/.test(t.value.slice(t.selectionStart)) && !/"[^"\n]*$/.test(left.replace(/"[^"\n]*"/g, ""))) {
    const w = m[1].toLowerCase(), step = /\|\s*$/.test(left.slice(0, -m[1].length)), first = /(^|;|\(|union |,)\s*$/.test(left.slice(0, -m[1].length));
    const used = TABLES.filter(x => t.value.includes(x.name)).flatMap(x => x.cols.map(c => c.name)), own = [...t.value.matchAll(/\b([A-Za-z_]\w*)\s*=(?![=~])/g)].map(x => x[1]);
    const from = step ? STEPS : [...(first ? TABLES.map(x => x.name) : []), ...own, ...(used.length ? used : allCols()), ...FN.map(f => f + "("), ...TABLES.map(x => x.name)];
    suggest.list = [...new Set(from)].filter(x => x.toLowerCase().startsWith(w) && x !== m[1]).slice(0, 7); suggest.len = m[1].length;
  }
  b.innerHTML = suggest.list.map((x, i) => `<button type="button" data-sug="${i}" data-for="${t.id}" tabindex="-1">${esc(x)}</button>`).join("") + (suggest.list.length ? `<span>Tab takes the first</span>` : "");
}
function takeSug(t, i) { const x = (suggest.list || [])[i]; if (!x) return false; const a = t.selectionStart; t.setRangeText(x, a - suggest.len, a, "end"); t.focus(); edDraw(t); suggest(t); keepQuery(t); return true; }
function keepQuery(t) { if (t.id === "kq") { K.q = t.value; try { localStorage.setItem("watch-kql", K.q); } catch (e) {} } }
document.addEventListener("input", ev => { const t = ev.target; if (t.closest && t.closest(".ed")) { edDraw(t); suggest(t); keepQuery(t); } });
document.addEventListener("scroll", ev => { const t = ev.target; if (t.tagName === "TEXTAREA" && t.closest(".ed")) { const p = t.previousElementSibling; p.scrollTop = t.scrollTop; p.scrollLeft = t.scrollLeft; } }, true);
document.addEventListener("keydown", ev => {
  const t = ev.target; if (!t.closest || !t.closest(".ed")) return;
  if (ev.key === "Enter" && (ev.shiftKey || ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); if (t.id === "kq") runKQL(); else { const b = $("[data-do=trycustom],[data-do=trytile]"); if (b) b.click(); } }
  else if (ev.key === "Tab" && !ev.shiftKey && suggest.list && suggest.list.length) { ev.preventDefault(); takeSug(t, 0); }
  else if (ev.key === "Escape" && suggest.list && suggest.list.length) { ev.preventDefault(); ev.stopPropagation(); suggest.list = []; $("#" + t.id + "Sug").innerHTML = ""; }
});

/* ---- answers ---- */
const cell = (v, c) => v == null || v === "" ? '<span class="nil"></span>' : c.type === "datetime" ? `<time>${esc(exact(v))}</time>` : typeof v === "object" ? esc(JSON.stringify(v)) : typeof v === "number" ? esc(Number.isInteger(v) ? v : +v.toFixed(4)) : esc(v);
const isNum = c => ["long", "real", "int"].includes(c.type);
function answerTable(res, most, sort) {
  let rows = res.rows; const i = sort && sort.i;
  if (sort && i >= 0) rows = [...rows].sort((a, b) => { const x = a[i], y = b[i]; if (x == null || y == null) return (x == null) - (y == null); return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y))) * (sort.desc ? -1 : 1); });
  return `<div class="tb"><table><thead><tr>${res.cols.map((c, j) => `<th class="${isNum(c) ? "r" : ""}">${sort ? `<button data-sort="${j}" title="${esc(c.type)}">${esc(c.name)}${i === j ? (sort.desc ? " \u2193" : " \u2191") : ""}</button>` : esc(c.name)}</th>`).join("")}</tr></thead><tbody>${rows.slice(0, most).map(r => `<tr>${r.map((v, j) => `<td class="${isNum(res.cols[j]) ? "r" : ""}">${cell(v, res.cols[j])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
const mistake = m => `<div class="bad"><b>This search can't run yet.</b><p>${esc(m.message.charAt(0).toUpperCase() + m.message.slice(1)).replace(/([^?.!])$/, "$1.")}</p>${m.line ? `<small>Line ${m.line}, character ${m.col}</small>` : ""}</div>`;
async function ask(q, hours, rows) { return api("/api/kql", { q, hours: String(hours || ""), rows: String(rows || 2000) }); }

/* ---- the search page ---- */
let K = { q: "", hours: "24", res: null, bad: null, busy: false, draw: "table", sort: { i: -1 }, saved: "", most: 200 };
try { K.q = localStorage.getItem("watch-kql") || ""; } catch (e) {}
async function loadTables() { if (!TABLES.length) try { TABLES = (await api("/api/tables")).tables; if ($("#ktabs")) side(); if ($("#kq")) edDraw($("#kq")); } catch (e) {} }
function kql() {
  if ($("#kq")) return;
  page("Search", "Ask your logs anything, in the language Microsoft Sentinel uses");
  draw(`<div class="kql"><div class="kmain"><div class="panel kedit">${editor("kq", K.q || EXAMPLES[0][1], 8)}
      <div class="kbar"><button class="btn primary" data-do="run" title="Shift+Enter">${ICON.search}Run</button><select id="kh" aria-label="Period">${pickList(HOURS, K.hours)}</select><span class="grow"></span><button class="btn" data-do="keepsearch">Save</button><button class="btn" data-do="torule">Make a rule</button><button class="btn" data-do="totile">Put on a dashboard</button></div></div>
      <div id="kres"></div></div><aside class="kside"><div class="panel"><h2>Saved</h2><div id="ksaved"></div></div><div class="panel"><h2>Tables</h2><div id="ktabs"></div></div></aside></div>`);
  if (!K.q) K.q = EXAMPLES[0][1];
  edDraw($("#kq")); side(); answer(); loadTables();
}
function side() {
  const s = S.settings.searches || [];
  $("#ksaved").innerHTML = (s.length ? s.map(x => `<div class="kit"><button data-open="${esc(x.id)}">${esc(x.name)}</button>${myOwn(x) ? `<button class="x" data-dropsearch="${esc(x.id)}" aria-label="Remove ${esc(x.name)}" title="Remove">&times;</button>` : ""}</div>`).join("") : `<div class="hint">None yet. Save keeps the search you are writing.</div>`) +
    `<details class="kex"${s.length ? "" : " open"}><summary>Examples</summary>${EXAMPLES.map((x, i) => `<div class="kit"><button data-example="${i}">${esc(x[0])}</button></div>`).join("")}</details>`;
  const open = [...document.querySelectorAll("#ktabs details[open]")].map(d => d.dataset.t);
  $("#ktabs").innerHTML = TABLES.map(t => `<details data-t="${esc(t.name)}" ${open.includes(t.name) ? "open" : ""}><summary><b>${esc(t.name)}</b><small>${esc(t.what)}</small></summary><div class="kcols">${t.cols.map(c => `<button data-put="${esc(c.name)}" title="${esc(c.type)}">${esc(c.name)}</button>`).join("")}</div><button class="btn small" data-start="${esc(t.name)}">Look at the newest</button></details>`).join("") || `<div class="hint">Loading</div>`;
}
function answer() {
  const b = $("#kres"); if (!b) return;
  if (K.busy) { b.innerHTML = `<div class="panel"><div class="empty">Searching</div></div>`; return; }
  if (K.bad) { b.innerHTML = `<div class="panel">${mistake(K.bad)}</div>`; return; }
  const r = K.res; if (!r) { b.innerHTML = `<div class="panel"><div class="empty">${ICON.search}<b>Press Run</b>Shift and Enter does it too. Pick an example on the right to see how a search is written.</div></div>`; return; }
  b.innerHTML = `<div class="panel"><div class="khead"><div><b>${num(r.total)} ${r.total === 1 ? "row" : "rows"}</b><span class="hint">${num(r.scanned)} log lines read in ${r.took < .1 ? "less than 0.1" : r.took.toFixed(1)} seconds${r.cut ? `. Only the first ${num(r.rows.length)} are here` : ""}</span></div><select id="kd" aria-label="Show as">${pickList(DRAWS, K.draw)}</select><button class="btn small" data-do="kcsv">Save as CSV</button></div><div id="kout"></div></div>`;
  if (!r.rows.length) { $("#kout").innerHTML = `<div class="empty"><b>Nothing found</b>Try a longer period, or take away a where step to see which one removes everything.</div>`; return; }
  if (!Chart.draw($("#kout"), r, K.draw, { height: 320 })) $("#kout").innerHTML = answerTable(r, K.most, K.sort) + (r.rows.length > K.most ? `<button class="btn small" data-do="kmore" style="margin-top:12px">Show ${Math.min(500, r.rows.length - K.most)} more</button>` : "");
}
async function runKQL() {
  const t = $("#kq"); if (t) { K.q = t.value; K.hours = $("#kh").value; }
  const mine = runKQL.n = (runKQL.n || 0) + 1; K.busy = true; setTimeout(() => { if (K.busy && mine === runKQL.n) answer(); }, 250);
  try { const r = await ask(K.q, K.hours); if (mine !== runKQL.n) return; K.bad = r.mistake || null; K.res = r.mistake ? null : r; K.sort = { i: -1 }; K.most = 200; if (K.res) K.draw = r.render && r.render.kind !== "table" ? (Chart.kind(r.render.kind) === "line" && !r.cols.some(c => c.type === "datetime") ? "bar" : Chart.kind(r.render.kind)) : "table"; }
  catch (e) { if (mine !== runKQL.n) return; K.bad = { message: e.message }; K.res = null; }
  K.busy = false; answer();
  if (K.bad && K.bad.line && t) { const at = K.q.split("\n").slice(0, K.bad.line - 1).reduce((a, l) => a + l.length + 1, 0) + K.bad.col - 1; t.focus(); t.setSelectionRange(at, at); }
}
function csvOf(cols, rows) { const c = v => { v = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v); if (/^[=+\-@\t\r]/.test(v) && !/^-?\d+(\.\d+)?$/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }; return "\ufeff" + [cols, ...rows].map(r => r.map(c).join(",")).join("\r\n"); }
function openSearch(q, hours, run = true) { K.q = q; if (hours !== undefined) K.hours = String(hours || ""); K.res = K.bad = null; try { localStorage.setItem("watch-kql", q); } catch (e) {} go("kql"); if (run) runKQL(); }

/* ---- dashboards ---- */
let B = { id: "", edit: false, done: {}, at: 0 };
const board = () => { const l = S.settings.boards || []; return l.find(b => b.id === B.id) || l[0]; };
function boards() {
  const l = S.settings.boards || [], b = board(); if (b) B.id = b.id;
  page("Dashboards", l.length ? "Your own, made from searches" : "Pages you make yourself, out of searches", b ? `${myOwn(b) ? `<button class="btn" data-do="editboard">${B.edit ? "Done" : "Change"}</button>` : ""}<button class="btn" data-do="newboard">New dashboard</button>` : "");
  if (!b) return draw(`<div class="panel"><div class="empty">${ICON.chart}<b>No dashboard yet</b>Every tile is a search and a way to draw it. Start with one that is ready, then change it to what you want to see.<br><br><button class="btn primary" data-do="starter">Start with an example</button> <button class="btn" data-do="newboard">Start empty</button></div></div>`);
  const sig = JSON.stringify([b, B.edit, l.map(x => x.name)]);
  if (boards.sig !== sig || !$(".tiles")) {
    boards.sig = sig; shown = "";
    draw(`${l.length > 1 ? `<div class="tabs" role="tablist">${l.map(x => `<button role="tab" aria-selected="${x.id === b.id}" data-board="${esc(x.id)}">${esc(x.name)}</button>`).join("")}</div>` : ""}<div class="tiles">${b.tiles.map((t, i) => `<section class="panel tile ${t.wide ? "wide" : ""} ${t.draw === "number" ? "one" : ""}"><header><h2>${esc(t.title)}</h2>${B.edit ? `<button class="btn small" data-tile="${i}">Change</button>${i ? `<button class="btn small" data-tileup="${i}" aria-label="Move ${esc(t.title)} forward" title="Move forward">\u2190</button>` : ""}<button class="btn small danger" data-tiledrop="${i}">Remove</button>` : `<button class="btn small ghost" data-tileopen="${i}">Open</button>`}</header><div class="tbody" id="tile${i}"></div><footer>${esc((HOURS.find(h => +h[0] === t.hours) || ["", "All time"])[1])}</footer></section>`).join("")}${B.edit ? `<button class="tile addtile" data-tile="-1">${ICON.plus}Add a tile</button>` : b.tiles.length ? "" : `<div class="panel wide"><div class="empty">${ICON.chart}<b>Nothing on it yet</b><button class="btn" data-do="editboard">Add a tile</button></div></div>`}</div>${B.edit ? `<p class="hint" style="margin-top:14px"><button class="btn small" data-do="nameboard">Rename this dashboard</button> <button class="btn small danger" data-do="dropboard">Remove this dashboard</button></p>` : ""}`);
    B.at = 0;
  }
  if (Date.now() - B.at > 60000) { B.at = Date.now(); b.tiles.forEach((t, i) => fillTile(t, i, b.id)); }
}
async function fillTile(t, i, id) {
  let r; try { r = await ask(t.query, t.hours, 1000); } catch (e) { r = { mistake: { message: e.message } }; }
  const box = $("#tile" + i); if (!box || B.id !== id) return;
  if (r.mistake) { box.innerHTML = mistake(r.mistake); return; }
  if (!Chart.draw(box, r, t.draw, { height: 220, most: 8 })) box.innerHTML = r.rows.length ? answerTable(r, 8) + (r.rows.length > 8 ? `<div class="hint">The first 8 of ${num(r.total)}.</div>` : "") : `<div class="empty">Nothing found</div>`;
}
const myOwn = x => S.can.rules || x.by === S.team.current; // somebody else's is only to look at
const saveBoard = b => api("/api/board/save", { v: JSON.stringify(b) });
function tileForm(i, t) {
  const l = S.settings.boards || [];
  openDialog(`<h2>${i >= 0 ? "Change this tile" : "Add a tile"}</h2><form id="tileForm" data-i="${i}">${i < 0 && l.length > 1 ? `<label class="f" for="tb">Dashboard</label><select id="tb">${pickList(l.map(b => [b.id, b.name]), B.id)}</select>` : ""}<label class="f" for="tt">Title</label><input id="tt" maxlength="100" required value="${esc(t.title)}"><label class="f" for="tq">Search</label>${editor("tq", t.query, 6)}
    <div class="fields three"><span><label class="f" for="td">Draw it as</label><select id="td">${pickList(TILES, t.draw)}</select></span><span><label class="f" for="th">Period</label><select id="th">${pickList(HOURS, t.hours || "")}</select></span><span><label class="f" for="tw">Width</label><select id="tw">${pickList([["", "Normal"], ["yes", "Wide"]], t.wide ? "yes" : "")}</select></span></div>
    <div id="tpre" class="tpre"></div><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn left" data-do="trytile">Try it</button><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">${i >= 0 ? "Save" : "Add"}</button></div></form>`);
  edDraw($("#tq")); loadTables();
}
const readTile = () => ({ title: $("#tt").value, query: $("#tq").value, draw: $("#td").value, hours: +$("#th").value || 0, wide: $("#tw").value === "yes" });
async function tryTile() { const t = readTile(), b = $("#tpre"); b.textContent = "Searching"; try { const r = await ask(t.query, t.hours, 1000); if (!$("#tpre")) return false; if (r.mistake) { b.innerHTML = mistake(r.mistake); return false; } if (!Chart.draw(b, r, t.draw, { height: 200, most: 8 })) b.innerHTML = r.rows.length ? answerTable(r, 5) : `<div class="hint">Nothing found in this period. The tile still works when there is.</div>`; return true; } catch (e) { b.textContent = e.message; return false; } }

/* ---- your own rules ---- */
const EVERY = [[1, "Every minute"], [5, "Every 5 minutes"], [15, "Every 15 minutes"], [60, "Every hour"], [360, "Every 6 hours"], [1440, "Every day"]], BACK = [[5, "5 minutes"], [15, "15 minutes"], [60, "1 hour"], [240, "4 hours"], [1440, "1 day"], [10080, "7 days"]];
const say = (l, v, n) => (l.find(x => x[0] === v) || [0, v + " " + n])[1];
function ownRules() {
  const l = S.settings.custom || [];
  return `<div class="panel"><h2>Your own rules</h2>${l.length ? l.map(c => `<div class="dev own"><input type="checkbox" data-custom="${esc(c.id)}" ${c.on ? "checked" : ""} ${S.can.rules ? "" : "disabled"} aria-label="Use ${esc(c.name)}">${sev(c.sev)}<span><b>${esc(c.name)}</b><small>${esc(say(EVERY, c.every, "minutes"))}, looks back ${esc(say(BACK, c.back, "minutes"))}. ${!c.on ? "Turned off" : new Date(c.ran).getFullYear() < 2000 ? "Runs in a moment" : `Ran ${when(c.ran)}, found ${num(c.found)} ${c.found === 1 ? "row" : "rows"}`}${c.by && c.by !== "You" ? `. Made by ${esc(c.by)}` : ""}</small>${c.error ? `<small class="no">${esc(c.error)}</small>` : ""}</span><span class="acts"><button class="btn small" data-customopen="${esc(c.id)}">Open the search</button>${S.can.rules ? `<button class="btn small" data-customedit="${esc(c.id)}">Change</button><button class="btn small danger" data-customdrop="${esc(c.id)}">Remove</button>` : ""}</span></div>`).join("") : `<div class="hint">None yet. A rule of your own is a search that runs by itself and raises an alert when it finds something.</div>`}${S.can.rules ? `<p style="margin:14px 0 0"><button class="btn" data-do="newcustom">${ICON.plus}New rule</button></p>` : ""}</div>`;
}
function customForm(c) {
  c = { id: "", name: "", what: "", do: "", attack: "", query: EXAMPLES[0][1].replace("| sort by Failed desc", "| where Failed >= 10"), sev: 2, every: 5, back: 60, over: 0, each: true, on: true, ...c }; customForm.c = c;
  openDialog(`<h2>${c.id ? "Change your rule" : "New rule"}</h2><p>The search runs by itself. What it finds becomes an alert, just like Watch's own rules.</p><form id="customForm"><label class="f" for="cn">What should the alert be called?</label><input id="cn" maxlength="100" required value="${esc(c.name)}" placeholder="Many failed logins from one address">
    <label class="f" for="cq">Search</label>${editor("cq", c.query, 7)}
    <div class="fields three"><span><label class="f" for="cs">How serious</label><select id="cs">${pickList([[1, "Low"], [2, "Medium"], [3, "High"], [4, "Critical"]], c.sev)}</select></span><span><label class="f" for="ce">Run it</label><select id="ce">${pickList(EVERY, c.every)}</select></span><span><label class="f" for="cb">Look back</label><select id="cb">${pickList(BACK, c.back)}</select></span></div>
    <div class="fields three"><span><label class="f" for="cg">Raise</label><select id="cg">${pickList([["yes", "An alert for every row"], ["", "One alert for all rows"]], c.each ? "yes" : "")}</select></span><span><label class="f" for="co">Only with more rows than</label><input id="co" type="number" min="0" max="100000" value="${c.over}"></span><span><label class="f" for="ca">MITRE technique</label><input id="ca" maxlength="60" value="${esc(c.attack)}" placeholder="T1110"></span></div>
    <label class="f" for="cw">What does it mean when this fires?</label><textarea id="cw" maxlength="1000">${esc(c.what)}</textarea><label class="f" for="cd">What should be checked first?</label><textarea id="cd" maxlength="1000">${esc(c.do)}</textarea>
    <div id="cpre" class="tpre"></div><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn left" data-do="trycustom">Try it</button><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">Save</button></div></form>`);
  edDraw($("#cq")); loadTables();
}
const readCustom = () => ({ id: customForm.c.id, on: customForm.c.on, name: $("#cn").value, query: $("#cq").value, sev: +$("#cs").value, every: +$("#ce").value, back: +$("#cb").value, each: $("#cg").value === "yes", over: +$("#co").value || 0, attack: $("#ca").value, what: $("#cw").value, do: $("#cd").value });
async function tryCustom() {
  const c = readCustom(), b = $("#cpre"); b.textContent = "Searching";
  try { const r = await ask(c.query, Math.max(1, Math.ceil(c.back / 60)), 200); if (!$("#cpre")) return; b.innerHTML = r.mistake ? mistake(r.mistake) : `<p><b style="color:var(--text)">${r.total > c.over && r.total ? (c.each ? `This would raise ${num(r.total)} ${r.total === 1 ? "alert" : "alerts"} now.` : `This would raise one alert now, for ${num(r.total)} rows.`) : r.total ? `It finds ${num(r.total)}, which is not more than ${num(c.over)}: no alert.` : "It finds nothing right now: no alert."}</b></p>${r.rows.length ? answerTable(r, 5) : ""}`; } catch (e) { b.textContent = e.message; }
}

/* ---- the Sigma rules ---- */
let X = null, XF = { q: "", log: "", show: "" };
const byLine = r => r.by ? `<p class="hint">A Sigma rule${r.own ? "" : ` from <a href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noopener noreferrer">SigmaHQ</a>`}, written by ${esc(r.by)}.</p>` : "";
async function loadSigma() { try { X = await api("/api/sigma"); if (view === "sigma") sigma(); } catch (e) { toast(e.message); } }
function sigma() {
  page("Sigma rules", X ? `${num(X.rules.filter(r => r.on).length)} of ${num(X.rules.length)} on` : "", S.can.rules ? `<button class="btn primary" data-do="addsigma">Add a rule</button>` : "");
  if (!$("#sq")) {
    X = null; loadSigma();
    return draw(`<p><button class="btn small" data-view="rules">Back to all rules</button></p><div class="panel" id="xtop"><p class="hint">Opening the rules...</p></div><div class="panel" id="xlogs"></div>
      <div class="lcmd"><input type="search" id="sq" placeholder="Search by name or technique, such as T1003" aria-label="Search the rules" value="${esc(XF.q)}"><select id="sl" aria-label="Log"><option value="">Every log</option></select><select id="sw" aria-label="Which"><option value="">On and off</option><option value="on">Only on</option><option value="off">Only off</option><option value="own">Added here</option></select></div><div class="panel" id="xlist"></div>`);
  }
  if (!X) return;
  const may = S.can.rules ? "" : "disabled", g = id => X.groups.find(x => x.id === id), progs = g("programs").devices, blind = progs.filter(d => !d.seen);
  part("xtop", `<label class="check"><input type="checkbox" data-rule="all" ${X.off ? "" : "checked"} ${may}><span><b>Use the Sigma rules</b><br><span class="hint">Serious ones are on. A few that ordinary Windows PCs set off by themselves are not.</span></span></label>
    <label class="check"><input type="checkbox" data-rule="medium" ${X.medium ? "checked" : ""} ${may || (X.off ? "disabled" : "")}><span><b>Medium ones too</b><br><span class="hint">Finds more, with more false alarms. Good for a server, or when you are investigating.</span></span></label>`);
  part("xlogs", `<h2>What they can see</h2>${blind.length ? `<div class="note"><div><b>${blind.length === progs.length ? "Most of these rules are blind now." : `${blind.map(d => esc(d.name)).join(", ")}: most of these rules are blind there.`}</b> They look at which programs start, and Windows doesn't write that down unless you ask it to. Watch can turn that on for this PC, together with PowerShell commands and new scheduled tasks. On another Windows PC, an administrator runs <span class="mono">&amp; "$env:ProgramFiles\\Elucetic Agent\\elucetic-agent.exe" record-on</span>. Passwords typed in a command then end up in the log as well, which only administrators and log readers can open.</div>${S.can.setup ? `<button class="btn" data-do="record">Turn it on</button>` : ""}</div>` : X.tasks ? "" : `<div class="note"><div><b>New scheduled tasks on this PC aren't seen yet.</b> Attackers use them to come back after a restart, and Windows only writes them down when it is asked to.</div>${S.can.setup ? `<button class="btn" data-do="record">Turn it on</button>` : ""}</div>`}
    ${X.groups.map(x => `<div class="dev" style="grid-template-columns:minmax(0,1.4fr) minmax(0,1fr)"><span><b>${esc(x.name)}</b><small>${num(x.on)} of ${num(x.all)} rules on</small></span><span class="hint">${x.devices.length ? x.devices.map(d => `${esc(d.name)}: ${d.seen ? "yes" : x.id === "sysmon" ? "not installed" : x.id === "linux-programs" ? "not recorded" : "nothing yet"}`).join("<br>") : "No such device"}</span></div>`).join("")}
    <details><summary>See which programs start on Linux</summary><p>Linux only writes that down when its audit log is told to. On that computer:</p><div class="cmd mono">sudo sh -c 'apt-get install -y auditd || dnf install -y audit
echo "-a always,exit -F arch=b64 -S execve,execveat -F key=elucetic" > /etc/audit/rules.d/elucetic.rules
sed -i "s/^log_group.*/log_group = adm/" /etc/audit/auditd.conf
augenrules --load; service auditd restart; systemctl restart elucetic-agent'</div><p class="hint">Passwords typed in a command then end up in that log as well.</p></details>
    <details><summary>Get Sysmon's rules to work too</summary><p>Sysmon is Microsoft's own free recorder. Newer versions of Windows 11 and Windows Server 2025 have it built in. In Terminal (Admin):</p><div class="cmd mono">Enable-WindowsOptionalFeature -Online -FeatureName Sysmon\nsysmon -accepteula -i</div><p class="hint">Without a settings file it only records programs and a few other things. Watch reads whatever it records, by itself.</p></details>
    ${!blind.length && S.can.setup ? `<p><button class="btn small" data-do="unrecord">Stop recording programs on this PC</button></p>` : ""}`);
  const sel = $("#sl"); if (sel.options.length === 1) { sel.innerHTML += X.groups.map(x => `<option value="${x.id}">${esc(x.name)}</option>`).join(""); sel.value = XF.log; $("#sw").value = XF.show; }
  const w = XF.q.trim().toLowerCase().split(/\s+/), l = X.rules.filter(r => (!XF.log || r.log === XF.log) && (!XF.show || (XF.show === "own" ? r.own : r.on === (XF.show === "on"))) && w.every(x => (r.name + " " + r.attack).toLowerCase().includes(x)));
  part("xlist", l.length ? l.slice(0, 100).map(r => `<div class="rule"><input type="checkbox" aria-label="Use ${esc(r.name)}" data-rule="${esc(r.id)}" ${r.on ? "checked" : ""} ${may || (X.off ? "disabled" : "")}>${sev(r.sev)}<span><button class="t" data-sigma="${esc(r.id)}">${esc(r.name)}</button> <span class="hint">${esc(r.attack)}${r.own ? " Added here." : ""}${r.noisy ? " Off because ordinary PCs set it off." : ""}</span></span></div>`).join("") + (l.length > 100 ? `<p class="hint" style="padding:10px 4px">The first 100 of ${num(l.length)}. Search to see others.</p>` : "") : `<div class="empty">${ICON.search}<b>Nothing matches</b>Try other words, or every log.</div>`);
}
async function openSigma(id) {
  try {
    const { rule: r, status, log, detection, on } = await api("/api/sigma?id=" + encodeURIComponent(id));
    openDialog(`${sev(r.sev)}<h2>${esc(r.name)}</h2><p>${esc(r.what)}</p><h3>What to check</h3><p>${esc(r.do)}</p>${byLine(r)}<h3>What it looks for</h3><p class="hint">In ${esc([log.Product, log.Category, log.Service].filter(Boolean).join(", "))}. ${on ? "It is on." : "It is off."}${status === "experimental" ? " Its writers call it experimental." : ""}</p><pre class="cmd mono" style="max-height:300px;overflow:auto">${esc(JSON.stringify(detection, null, 2))}</pre>
      ${(r.links || []).length ? `<h3>Read more</h3><p>${r.links.map(l => `<a href="${esc(l)}" target="_blank" rel="noopener noreferrer">${esc(l)}</a>`).join("<br>")}</p>` : ""}<p class="hint">Number ${esc(id.slice(6))}. ${r.own ? "" : `Shared under the <a href="https://github.com/SigmaHQ/Detection-Rule-License" target="_blank" rel="noopener noreferrer">Detection Rule License 1.1</a>.`}</p>
      <div class="err" id="derr"></div><div class="actions">${r.own && S.can.rules ? `<button class="btn danger left" data-sigmadrop="${esc(id)}">Remove</button>` : ""}<button class="btn" data-do="cancel">Close</button></div>`);
  } catch (e) { toast(e.message); }
}
Object.assign(DO, {
  addsigma: () => openDialog(`<h2>Add a Sigma rule</h2><p>Paste the text of a rule (YAML), or of several with a line of three dashes between them. Watch tells you if it can't use one.</p><form id="sigmaForm"><label class="f" for="stext">The rule</label><textarea id="stext" class="mono" rows="16" spellcheck="false" required placeholder="title: ..."></textarea><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">Add</button></div></form>`),
  record: () => act(async () => { await api("/api/local/record", { on: "yes" }); }, "Windows writes it down from now on. It shows here when the next program starts."),
  unrecord: () => act(async () => { await api("/api/local/record", { on: "no" }); }, "Windows stopped writing it down"),
});
document.addEventListener("click", ev => {
  const b = ev.target.closest("[data-sigma],[data-sigmadrop]"); if (!b) return;
  if (b.dataset.sigma) openSigma(b.dataset.sigma);
  else act(async () => { await api("/api/sigma/remove", { id: b.dataset.sigmadrop }); closeDialog(); await loadSigma(); }, "Removed");
});
document.addEventListener("submit", ev => { if (ev.target.id === "sigmaForm") act(async () => { const r = await api("/api/sigma/add", { text: $("#stext").value }); closeDialog(); XF = { q: "", log: "", show: "own" }; if ($("#sq")) { $("#sq").value = ""; $("#sl").value = ""; $("#sw").value = "own"; } await loadSigma(); toast(r.added.length === 1 ? "Added and switched on" : `${r.added.length} rules added and switched on`); }); });
document.addEventListener("input", ev => { if (ev.target.id === "sq") { XF.q = ev.target.value; sigma(); } });
document.addEventListener("change", ev => { if (ev.target.id === "sl") XF.log = ev.target.value; else if (ev.target.id === "sw") XF.show = ev.target.value; else return; sigma(); });

/* ---- threat lists ---- */
let H = null, hAt = 0;
async function loadThreats() { hAt = Date.now(); try { H = await api("/api/threats"); if (view === "threats") threats(); } catch (e) { toast(e.message); } }
function threats() {
  page("Threat lists", "Addresses, sites and files that others have seen doing harm" + looking("rules"), S.can.rules ? `<button class="btn" data-do="threatsnow">Fetch now</button>` : "");
  if (!$("#tlists")) {
    H = null; loadThreats();
    return draw(`<div class="panel" id="tlists"><p class="hint">Opening the lists...</p></div><div class="panel"><h2>Is it known?</h2><form id="threatAsk" class="lcmd" style="margin:0"><input type="search" id="tq" placeholder="An address, a site or the SHA-256 of a file" aria-label="Address, site or fingerprint" maxlength="300"><button class="btn">Look it up</button><span id="tsay" class="hint" role="status"></span></form></div>
      <form class="panel" id="threatForm"><h2>Your own</h2><div class="fields two"><span><label class="f" for="town">Always report</label><textarea id="town" ${ro("rules")} rows="6" class="mono" spellcheck="false" placeholder="203.0.113.9 # from the case of 7 May&#10;bad.example"></textarea></span><span><label class="f" for="tnever">Never report</label><textarea id="tnever" ${ro("rules")} rows="6" class="mono" spellcheck="false" placeholder="our-vpn.example"></textarea></span></div><p class="hint">One a line: an address, a network such as 203.0.113.0/24, a site, or the fingerprint of a file. A remark can follow after a #. A site counts for everything under it.</p><div class="err" id="terr"></div>${S.can.rules ? `<button class="btn primary">Save</button>` : ""}</form><div class="panel" id="twhere"></div>`);
  }
  if (Date.now() - hAt > (H && H.lists.some(x => x.busy) ? 1500 : 15000)) loadThreats();
  if (!H) return;
  if (!threats.box || threats.box !== $("#town")) { threats.box = $("#town"); $("#town").value = H.own; $("#tnever").value = H.never; }
  part("tlists", `<h2>Public lists</h2>${H.lists.map(x => `<label class="check"><input type="checkbox" data-threat="${esc(x.id)}" ${x.on ? "checked" : ""} ${S.can.rules ? "" : "disabled"}><span><b>${esc(x.name)}</b><br>${esc(x.what)}<br><span class="hint">${x.busy ? "Fetching it now. " : !x.on ? "" : x.count ? `${num(x.count)} entries, fetched ${when(x.at)}. ` : x.error ? "" : "It is fetched within a few minutes. "}${esc(x.terms)} <a href="${esc(x.home)}" target="_blank" rel="noopener noreferrer">Where it comes from</a></span>${x.on && x.error ? `<br><span class="no">${esc(x.error)}${x.count ? ". The one from before is still used" : ""}</span>` : ""}</span></label>`).join("")}<p class="hint">They are fetched once a day and compared here. Nobody is told what your devices do.</p>`);
  const heard = H.heard && !H.heard.startsWith("0001");
  part("twhere", `<h2>What is compared</h2><ul><li><b>Every log line:</b> who logs in, what firewalls let out, what name servers and Sysmon write.</li><li><b>This PC's connections:</b> ${H.conns ? `${num(H.conns)} a moment ago, looked at every ten seconds.` : "none seen, or this isn't Windows."}</li><li><b>Sites this PC looks up:</b> ${heard ? `last seen ${when(H.heard)}. A browser that uses its own secure DNS isn't seen here.` : esc(H.names || "starting.")}</li><li><b>New files in watched folders,</b> on every device (Log collection, Folders to watch).</li></ul><p class="hint">An address that only tries, and gets no further, is no alert: the log line says that it is known. Somebody who gets in from one is a critical alert.</p>`);
}
document.addEventListener("change", ev => { const t = ev.target; if (t.dataset && t.dataset.threat) act(async () => { await api("/api/threats/set", { list: t.dataset.threat, on: t.checked ? "yes" : "no" }); await loadThreats(); setTimeout(loadThreats, 1500); }); });
document.addEventListener("submit", ev => {
  if (ev.target.id === "threatAsk") { ev.preventDefault(); (async () => { const say = $("#tsay"); try { const r = await api("/api/threats?q=" + encodeURIComponent($("#tq").value.trim())); say.textContent = r.on ? "Known: " + r.on : "Not on any list that is used"; } catch (e) { say.textContent = e.message; } })(); }
  if (ev.target.id === "threatForm") { ev.preventDefault(); (async () => { try { await api("/api/threats/set", { own: $("#town").value, never: $("#tnever").value }); $("#terr").textContent = ""; toast("Saved"); await loadThreats(); } catch (e) { $("#terr").textContent = e.message; } })(); }
});
Object.assign(DO, { threatsnow: () => act(async () => { await api("/api/threats/update", { all: "yes" }); setTimeout(loadThreats, 400); }, "Fetching. A list is fetched once an hour at most") });

/* ---- blocking ---- */
const LONGS = [[10, "10 minutes"], [60, "1 hour"], [360, "6 hours"], [1440, "1 day"], [10080, "7 days"]], longText = n => (LONGS.find(x => x[0] === n) || [0, num(n) + " minutes"])[1];
function blockPanel() {
  const b = S.settings.block || {}, l = S.blocks || [], g = S.guard, can = S.can.setup ? "" : "disabled", ready = S.devices.filter(d => (d.sources || []).some(s => s.name === "Blocking"));
  return `<div class="panel"><h2>Blocking attackers</h2><p>Watch can have an address kept out by the firewall of the device it attacks, for a while. It ends by itself.</p>
    <form id="blockForm"><label class="check"><input type="checkbox" id="bon" ${b.on ? "checked" : ""} ${can}><span><b>Block by itself</b><br><span class="hint">After many wrong passwords or many tries on a website from one address. Only for lines from this PC and from agents: syslog can be faked.</span></span></label>
    <label class="check"><input type="checkbox" id="ball" ${b.all ? "checked" : ""} ${can}><span><b>On every device, not only the one that was attacked</b></span></label>
    <label class="check"><input type="checkbox" id="bin" ${b.inside ? "checked" : ""} ${can}><span><b>Also addresses inside your own network</b><br><span class="hint">Careful: somebody who forgot a password is then cut off as well.</span></span></label>
    <div class="fields two"><span><label class="f" for="blong">For how long</label><select id="blong" ${can}>${pickList(LONGS, b.minutes || 60)}</select></span><span><label class="f" for="bnever">Never block</label><input id="bnever" value="${esc((b.never || []).join(", "))}" placeholder="203.0.113.10, 192.168.1.0/24" ${can}></span></div><p class="hint">Your router, this PC and your own devices are never blocked. Put the address you work from here if you manage servers from outside.</p><div class="err" id="berr"></div>${S.can.setup ? `<button class="btn primary">Save</button>` : ""}</form>
    <h3>Which devices can</h3>${g ? `<div class="dev" style="grid-template-columns:minmax(0,1fr) auto"><span><b>${esc(devName("local"))}</b><small>${g.on ? g.error ? `<span class="no">${esc(g.error)}</span>` : `On. ${g.count ? num(g.count) + " blocked now" : "Nothing blocked now"}` : "Off. Turning it on installs a small guard with administrator rights. It can only put addresses in Windows Firewall and take them out"}</small></span>${S.can.setup ? `<button class="btn small" data-do="${g.on ? "guardoff" : "guardon"}">${g.on ? "Turn off" : "Turn on"}</button>` : ""}</div>` : ""}
    ${ready.map(d => { const s = d.sources.find(x => x.name === "Blocking"); return `<div class="dev" style="grid-template-columns:minmax(0,1fr) auto"><span><b>${esc(d.name)}</b><small class="${s.ok ? "" : "no"}">${s.ok ? "On. " + esc(s.note || "Nothing blocked now") : esc(s.note)}</small></span></div>`; }).join("")}
    <details><summary>Turn it on for a device with the agent</summary><p>An administrator of that device decides, not Watch. On Linux:</p><div class="cmd mono">sudo /opt/elucetic-agent/elucetic-agent guard-on</div><p>On Windows, in Terminal (Admin):</p><div class="cmd mono">&amp; "$env:ProgramFiles\\Elucetic Agent\\elucetic-agent.exe" guard-on</div><p class="hint">Agents from before version 0.13.0 have to be installed again first. guard-off undoes it.</p></details>
    <h3>Blocked now (${num(l.length)})</h3>${l.length ? l.map(x => `<div class="dev" style="grid-template-columns:minmax(0,1fr) auto"><span><b class="mono">${esc(x.ip)}</b><small>${x.dev ? esc(devName(x.dev)) : "Every device"}, until ${exact(x.until)}. ${esc(x.why)}. By ${esc(x.by)}</small></span>${S.can.rules ? `<button class="btn small" data-unblock="${esc(JSON.stringify([x.ip, x.dev]))}">Let in again</button>` : ""}</div>`).join("") : `<p class="hint">Nobody.</p>`}</div>`;
}
const aboutLine = w => w ? `<h3>Who ${esc(w.ip)} is</h3><p>${w.name ? `It is called <b>${esc(w.name)}</b>. ` : ""}${w.maker ? `Its network card was made by ${esc(w.maker.replace(/\.$/, ""))}. ` : ""}${w.router ? "They make routers and Wi-Fi mesh. If this is one, everything behind it seems to come from this one address: the real device can be any of them, and blocking it keeps them all away from here. Setting it to access point mode puts everything on one network, and then Watch sees each device by itself." : ""}</p>` : "";
const blockButton = a => { const e = [...a.events].reverse().find(x => x.ip); return e && S.can.rules && a.dev && !(S.blocks || []).some(b => b.ip === e.ip) ? `<p><button class="btn small" data-block="${esc(JSON.stringify([e.ip, a.dev, a.title]))}">Block ${esc(e.ip)}</button></p>` : ""; };
document.addEventListener("click", ev => {
  const b = ev.target.closest("[data-block],[data-unblock]"); if (!b) return;
  if (b.dataset.unblock) { const [ip, dev] = JSON.parse(b.dataset.unblock); return act(() => api("/api/block", { ip, dev, until: "now" }), "Let in again"); }
  const [ip, dev, why] = JSON.parse(b.dataset.block), can = dev === "local" ? S.guard && S.guard.on : ((S.devices.find(d => d.id === dev) || {}).sources || []).some(s => s.name === "Blocking");
  openDialog(`<h2>Block ${esc(ip)}</h2><form id="blockOne" data-ip="${esc(ip)}" data-why="${esc(why)}">${can ? "" : `<p class="no">${esc(devName(dev))} can't block yet. Turn it on first, under Automation.</p>`}<div class="fields two"><span><label class="f" for="b1">Where</label><select id="b1">${pickList([[dev, devName(dev)], ["", "Every device that can"]], dev)}</select></span><span><label class="f" for="b2">For how long</label><select id="b2">${pickList(LONGS, 1440)}</select></span></div><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">Block it</button></div></form>`);
});
document.addEventListener("submit", ev => {
  const t = ev.target;
  if (t.id === "blockOne") act(async () => { await api("/api/block", { ip: t.dataset.ip, why: t.dataset.why, dev: $("#b1").value, minutes: $("#b2").value }); closeDialog(); }, "Blocked");
  if (t.id === "blockForm") (async () => { const y = i => $(i).checked ? "yes" : "no"; try { await api("/api/blocking", { on: y("#bon"), all: y("#ball"), inside: y("#bin"), minutes: $("#blong").value, never: $("#bnever").value }); $("#berr").textContent = ""; toast("Saved"); shown = ""; await refresh(); } catch (e) { $("#berr").textContent = e.message; } })();
});
Object.assign(DO, {
  guardon: () => act(() => api("/api/local/guard", { on: "yes" }), "This PC can block addresses now"),
  guardoff: () => act(() => api("/api/local/guard", { on: "no" }), "This PC blocks nothing any more"),
});

/* ---- the report for an audit ---- */
let RP = null, RQ = { std: "iso27001", days: "90", strict: "yes" };
const RSTATE = { met: "In order, as far as seen", partly: "Partly", open: "Not in order", unknown: "Not seen" };
async function loadReport() { try { RP = await api("/api/report?" + new URLSearchParams(RQ)); if (view === "report") report(); } catch (e) { toast(e.message); } }
function report() {
  page("Compliance", "What Watch can show an auditor");
  if (!$("#rstd")) {
    RP = null; loadReport();
    draw(`<div class="lcmd noprint"><select id="rstd" aria-label="Standard"></select><select id="rdays" aria-label="Period">${pickList([[30, "Last 30 days"], [90, "Last 90 days"], [365, "Last year"]], +RQ.days)}</select><label class="check" style="margin:0"><input type="checkbox" id="rstrict" ${RQ.strict ? "checked" : ""}><span>Stricter checks too</span></label><button class="btn primary" data-do="print">Print or save as PDF</button></div><div class="panel" id="rbody"><p class="hint">Putting it together...</p></div>`);
    return;
  }
  if (!RP) return;
  const sel = $("#rstd"); if (!sel.options.length) sel.innerHTML = pickList(RP.standards.map(s => [s.id, s.name]), RQ.std);
  const d = t => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
  part("rbody", `<h2>${esc(RP.name)}</h2><p>${d(RP.from)} to ${d(RP.at)}. ${num(RP.devices)} ${RP.devices === 1 ? "device" : "devices"}, ${num(RP.looked)} looked at from the inside. Made by ${esc(RP.by)} with Elucetic Watch ${esc(RP.version)}.</p>
    <p class="hint">This is evidence for the technical part, not a certificate. It shows what Watch saw at this moment on the devices it knows. An auditor decides what it is worth.</p>
    <p>${["met", "partly", "open", "unknown"].filter(k => RP.count[k]).map(k => `<b>${RP.count[k]}</b> ${RSTATE[k].toLowerCase()}`).join(", ")}</p>
    ${RP.rows.map(r => `<div class="rrow"><h3><span>${esc(r.ref)}: ${esc(r.name)}</span><span class="rstate ${r.state === "open" ? "hotline" : ""}">${RSTATE[r.state]}</span></h3><ul>${r.seen.map(x => `<li>${esc(x)}</li>`).join("")}</ul>${r.gaps.length ? `<table class="chk"><thead><tr><th>Device</th><th>Not in order</th><th>How</th></tr></thead><tbody>${r.gaps.slice(0, 40).map(g => `<tr><td>${esc(g.dev)}</td><td>${g.sev >= 3 ? `<b class="hotline">Serious.</b> ` : ""}${esc(g.what)}</td><td>${esc(g.fix)}</td></tr>`).join("")}</tbody></table>${r.gaps.length > 40 ? `<p class="hint">And ${num(r.gaps.length - 40)} more, under Device checks and Weaknesses.</p>` : ""}` : ""}</div>`).join("")}
    <div class="rrow"><h3>What no program can tell</h3><ul>${RP.other.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`);
}
DO.print = () => window.print();
document.addEventListener("change", ev => { const t = ev.target; if (t.id === "rstd") RQ.std = t.value; else if (t.id === "rdays") RQ.days = t.value; else if (t.id === "rstrict") RQ.strict = t.checked ? "yes" : ""; else return; loadReport(); });

/* ---- automation ---- */
const DOES = [["notify", "Show a Windows notification"], ["respond", "Open an incident in Respond"], ["severity", "Change how serious it is"], ["block", "Block the address behind it"], ["close", "Close it"]];
const ruleName = id => S.sigma.names[id] || (S.rules.find(r => r.id === id) || (S.settings.custom || []).find(r => r.id === id) || {}).name || "a rule that is gone";
function autoText(u) {
  const w = [u.rule ? `"${ruleName(u.rule)}"` : "Any alert"]; if (u.sev > 1) w.push(`that is ${SEV[u.sev].toLowerCase()} or worse`); if (u.dev) w.push("on " + devName(u.dev)); if (u.text) w.push(`with "${u.text}" in its title`);
  const p = (S.team.people || []).find(x => x.id === u.value);
  return { w: w.join(" "), d: u.do === "notify" ? "Show a Windows notification" : u.do === "respond" ? "Open an incident in Respond" + (p ? ` and give it to ${p.name}` : "") : u.do === "block" ? `Block its address for ${longText(+u.value)}` : u.do === "severity" ? `Make it ${u.value}` : `Close it as ${u.value}` };
}
function autos() {
  const l = S.settings.autos || [];
  page("Automation", "What happens by itself when an alert comes in" + looking("rules"), S.can.rules ? `<button class="btn primary" data-do="newauto">New automation</button>` : "");
  draw(`<div class="panel">${l.length ? l.map(u => { const t = autoText(u); return `<div class="dev auto"><input type="checkbox" data-auto="${esc(u.id)}" ${u.on ? "checked" : ""} ${S.can.rules ? "" : "disabled"} aria-label="Use ${esc(u.name)}"><span><b>${esc(u.name)}</b><small>When: ${esc(t.w)}</small><small>Then: ${esc(t.d)}</small></span><span class="hint">${u.runs ? `Ran ${num(u.runs)} ${u.runs === 1 ? "time" : "times"}` : "Hasn't run yet"}</span><span class="acts">${S.can.rules ? `<button class="btn small" data-autoedit="${esc(u.id)}">Change</button><button class="btn small danger" data-autodrop="${esc(u.id)}">Remove</button>` : ""}</span></div>`; }).join("") : `<div class="empty">${ICON.bolt}<b>Nothing happens by itself yet</b>Let Watch do the first step for you: open an incident for every break-in, or close what you know is harmless.${S.can.rules ? `<br><br><button class="btn primary" data-do="newauto">New automation</button>` : ""}</div>`}</div>
    <p class="hint">Automation works on new alerts only. Everything it does is written down with the alert.</p><div id="blk"></div>`);
  part("blk", blockPanel());
}
function autoForm(u) {
  u = { id: "", name: "", on: true, rule: "", sev: 1, dev: "", text: "", do: "respond", value: "", ...u }; autoForm.u = u;
  openDialog(`<h2>${u.id ? "Change this automation" : "New automation"}</h2><form id="autoForm"><label class="f" for="an">Name</label><input id="an" maxlength="100" required value="${esc(u.name)}" placeholder="Break-ins go straight to Respond"><h3>When this alert comes in</h3>
    <div class="fields two"><span><label class="f" for="ar">Rule</label><select id="ar">${pickList([["", "Any rule"], ...(S.settings.custom || []).map(r => [r.id, r.name + " (yours)"]), ...S.rules.map(r => [r.id, r.name])], u.rule)}</select></span><span><label class="f" for="av">How serious</label><select id="av">${pickList([[1, "Any"], [2, "Medium or worse"], [3, "High or worse"], [4, "Critical only"]], u.sev || 1)}</select></span><span><label class="f" for="ad">Device</label><select id="ad">${pickList([["", "Any device"], ...S.devices.map(d => [d.id, d.name])], u.dev)}</select></span><span><label class="f" for="at">The title has</label><input id="at" maxlength="200" value="${esc(u.text)}" placeholder="Anything"></span></div>
    <h3>Do that</h3><div class="fields two"><span><label class="f" for="ao">Action</label><select id="ao">${pickList(DOES.filter(d => d[0] !== "respond" || S.respond), u.do)}</select></span><span id="avx"></span></div><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">Save</button></div></form>`);
  autoValue();
}
function autoValue() {
  const d = $("#ao").value, v = autoForm.u.value, o = d === "respond" ? [["", "Nobody yet"], ...(S.team.people || []).map(p => [p.id, p.name])] : d === "severity" ? [["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]] : d === "close" ? [["expected", "Expected"], ["false alarm", "False alarm"]] : d === "block" ? LONGS : null;
  $("#avx").innerHTML = o ? `<label class="f" for="aw">${d === "respond" ? "Give it to" : d === "severity" ? "Make it" : d === "block" ? "For how long" : "Because it is"}</label><select id="aw">${pickList(o, v)}</select>` : "";
}
const readAuto = () => ({ id: autoForm.u.id, on: autoForm.u.on, runs: autoForm.u.runs || 0, name: $("#an").value, rule: $("#ar").value, sev: +$("#av").value, dev: $("#ad").value, text: $("#at").value, do: $("#ao").value, value: $("#aw") ? $("#aw").value : "" });

/* ---- what the buttons do ---- */
Object.assign(DO, {
  run: runKQL, kmore: () => { K.most += 500; answer(); },
  kcsv: () => saveFile("elucetic-search.csv", csvOf(K.res.cols.map(c => c.name), K.res.rows), "text/csv"),
  keepsearch: () => openDialog(`<h2>Save this search</h2><form id="searchForm"><label class="f" for="sn">Name</label><input id="sn" maxlength="100" required><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">Save</button></div></form>`),
  torule: () => S.can.rules ? customForm({ query: $("#kq").value, back: Math.min(10080, (+$("#kh").value || 24) * 60) }) : toast("A " + ROLE[S.me.role] + " can't change rules. Ask a senior analyst.", 5000),
  totile: () => { const q = $("#kq").value; const r = K.res && K.q === q ? K.res : null; tileForm(-1, { title: "", query: q, draw: r && r.render ? ({ area: "line" }[K.draw] || K.draw) : r ? Chart.guess(r) : "table", hours: +$("#kh").value || 0 }); },
  newcustom: () => customForm({}), trycustom: tryCustom, trytile: tryTile, newauto: () => autoForm({}),
  editboard: () => { B.edit = !B.edit; boards(); }, starter: () => act(async () => { B.id = (await saveBoard(STARTER)).id; }),
  newboard: () => boardName({ id: "", name: "", tiles: [] }), nameboard: () => boardName(board()),
  dropboard: () => openDialog(`<h2>Remove "${esc(board().name)}"?</h2><p>Its tiles go with it. The logs stay.</p><div class="err" id="derr"></div><div class="actions"><button class="btn" data-do="cancel">Cancel</button><button class="btn danger" data-do="dropboard2">Remove</button></div>`),
  dropboard2: () => act(async () => { await api("/api/board/drop", { id: B.id }); B.id = ""; B.edit = false; closeDialog(); }, "Removed"),
  trynotify: () => act(() => api("/api/notify/try", { x: "1" }), "Sent. It appears at the bottom right of your screen")
});
function boardName(b) { boardName.b = b; openDialog(`<h2>${b.id ? "Rename the dashboard" : "New dashboard"}</h2><form id="boardForm"><label class="f" for="bn">Name</label><input id="bn" maxlength="100" required value="${esc(b.name)}"><div class="err" id="derr"></div><div class="actions"><button type="button" class="btn" data-do="cancel">Cancel</button><button class="btn primary">Save</button></div></form>`); }
const one = (l, id) => (S.settings[l] || []).find(x => x.id === id);
function changeBoard(f) { const b = JSON.parse(JSON.stringify(board())); f(b.tiles, b); return act(() => saveBoard(b)); }
document.addEventListener("click", ev => {
  const b = ev.target.closest("button"); if (!b) return; const d = b.dataset;
  if (d.sug !== undefined) takeSug($("#" + d.for), +d.sug);
  else if (d.open) { const s = one("searches", d.open); openSearch(s.query, s.hours); }
  else if (d.example) openSearch(EXAMPLES[+d.example][1], K.hours);
  else if (d.dropsearch) act(async () => { await api("/api/search/drop", { id: d.dropsearch }); await refresh(); side(); }, "Removed");
  else if (d.start) openSearch(d.start + "\n| take 50");
  else if (d.put) { const t = $("#kq"); t.setRangeText(d.put, t.selectionStart, t.selectionEnd, "end"); t.focus(); edDraw(t); keepQuery(t); }
  else if (d.sort !== undefined) { const i = +d.sort; K.sort = { i, desc: K.sort.i === i ? !K.sort.desc : isNum(K.res.cols[i]) }; answer(); }
  else if (d.board) { B.id = d.board; B.edit = false; boards(); }
  else if (d.tile !== undefined) { const i = +d.tile; tileForm(i, i >= 0 ? board().tiles[i] : { title: "", query: EXAMPLES[0][1], draw: "bar", hours: 24 }); }
  else if (d.tileopen !== undefined) { const t = board().tiles[+d.tileopen]; openSearch(t.query, t.hours); }
  else if (d.tileup) changeBoard(t => { const i = +d.tileup; [t[i - 1], t[i]] = [t[i], t[i - 1]]; });
  else if (d.tiledrop !== undefined) changeBoard(t => t.splice(+d.tiledrop, 1));
  else if (d.customopen) { const c = one("custom", d.customopen); openSearch(c.query, Math.max(1, Math.ceil(c.back / 60))); }
  else if (d.customedit) customForm(one("custom", d.customedit));
  else if (d.customdrop) act(() => api("/api/custom/drop", { id: d.customdrop }), "Removed. Its alerts stay");
  else if (d.autoedit) autoForm(one("autos", d.autoedit));
  else if (d.autodrop) act(() => api("/api/auto/drop", { id: d.autodrop }), "Removed");
  else if (d.around) { const [dev, t] = JSON.parse(d.around), a = new Date(+new Date(t) - 6e5).toISOString(), z = new Date(+new Date(t) + 6e5).toISOString(); closeDialog(); openSearch(`// Ten minutes before and after the alert\nWatchLogs\n${dev ? `| where Computer == ${JSON.stringify(dev)}\n` : ""}| where TimeGenerated between (datetime(${a}) .. datetime(${z}))\n| sort by TimeGenerated asc\n| project TimeGenerated, Computer, Source, User, IP, Message`, ""); }
});
document.addEventListener("change", ev => {
  const t = ev.target, d = t.dataset;
  if (t.id === "kd") { K.draw = t.value; answer(); } else if (t.id === "kh") K.hours = t.value; else if (t.id === "ao") autoValue();
  else if (d.custom) act(() => api("/api/custom/save", { v: JSON.stringify({ ...one("custom", d.custom), on: t.checked }) }));
  else if (d.auto) act(() => api("/api/auto/save", { v: JSON.stringify({ ...one("autos", d.auto), on: t.checked }) }));
});
document.addEventListener("submit", ev => {
  const id = ev.target.id;
  if (id === "searchForm") act(async () => { await api("/api/search/save", { v: JSON.stringify({ id: "", name: $("#sn").value, query: $("#kq").value, hours: +$("#kh").value || 0 }) }); await refresh(); closeDialog(); side(); }, "Saved");
  else if (id === "customForm") act(async () => { await api("/api/custom/save", { v: JSON.stringify(readCustom()) }); closeDialog(); go("rules"); }, "Saved. It runs in a moment");
  else if (id === "autoForm") act(async () => { await api("/api/auto/save", { v: JSON.stringify(readAuto()) }); closeDialog(); go("autos"); }, "Saved");
  else if (id === "boardForm") act(async () => { B.id = (await saveBoard({ ...boardName.b, name: $("#bn").value })).id; if (!boardName.b.id) B.edit = true; closeDialog(); }, "Saved");
  else if (id === "tileForm") act(async () => {
    const i = +ev.target.dataset.i, t = readTile(); if (!await tryTile()) throw new Error("Fix the search first"); const l = S.settings.boards || [], b = JSON.parse(JSON.stringify($("#tb") ? l.find(x => x.id === $("#tb").value) : board() || { id: "", name: "My dashboard", tiles: [] }));
    if (i >= 0) b.tiles[i] = t; else b.tiles.push(t); B.id = (await saveBoard(b)).id; await refresh(); closeDialog(); go("boards");
  }, "Saved");
});
