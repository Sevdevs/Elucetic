/* The shared half of every Elucetic page, loaded early in <head>. It puts the chosen theme on
 * <html> before anything is drawn, the bar of apps along the top, and the search box (Ctrl K).
 *
 * A theme is only colours; a setup (full, minimal, focus, classic, daylight, original, windows or soc) is where things are and how
 * much there is of them. Both go with each other. What was chosen in Settings, Customise is kept in two cookies, because cookies are shared by
 * everything on 127.0.0.1 and each app has its own port: choose once, and every app follows.
 * The list of apps comes from Elucetic Home. When Home can't be asked, the apps are shown
 * without saying how they are.
 *
 * It also moves things. Each app is a page of its own, so going from one to the next used to
 * mean a blank moment. Now the two rows at the top stay where they are: the page you
 * leave fades its contents (leave), and the one you reach shows its own when it has them
 * (Look.ready, called by the app). Look.turn and Look.wait do the same for a page inside an app. Someone who
 * has asked Windows for less movement gets none.
 *
 * Shortcuts: Ctrl+K searches, Alt+W goes Home, Alt+1 to Alt+9 to an app. The master copy is in Elucetic Home/site/shell. */
(function () {
  "use strict";
  var root = document.documentElement, HOME = "http://127.0.0.1:8760";
  // On another computer the apps are at the same numbers plus a thousand, encrypted (remote.go).
  var AWAY = location.protocol === "https:", PORTNO = String(AWAY ? location.port - 1000 : location.port);
  var SKINS = ["ops", "cycle", "portal", "graphite", "gold", "contrast", "violet", "violetlight", "fluent", "fluentlight"], OLD = { auto: "cycle", day: "portal", night: "ops" };
  var TUNE = { accent: ["own", "blue", "green", "violet", "rose"], density: ["roomy", "compact"], size: ["normal", "large"], charts: ["own", "show", "hide"], setup: ["soc", "full", "minimal", "focus", "classic", "daylight", "original", "windows"] }, LIGHT = ["portal", "dawn", "day", "violetlight", "fluentlight"], trying = null;
  function cookie(n) { var m = new RegExp("(?:^|; )" + n + "=([\\w.]+)").exec(document.cookie); return m ? m[1] : ""; }
  function chosen() { var c = cookie("elucetic-v3-look"); c = OLD[c] || c; return SKINS.indexOf(c) >= 0 ? c : SKINS[0]; }
  function tuned() { var c = cookie("elucetic-v3-tune").split("."), o = {}; Object.keys(TUNE).forEach(function (k, i) { o[k] = TUNE[k].indexOf(c[i]) >= 0 || k === "accent" && /^x[0-9a-f]{6}$/.test(c[i]) ? c[i] : TUNE[k][0]; }); return o; } // x and six digits: a colour of one's own
  function part(h) { return h >= 5 && h < 9 ? "dawn" : h >= 9 && h < 17 ? "day" : h >= 17 && h < 20 ? "dusk" : "night"; }
  // A colour of one's own, for the accent. It is also used for words, so where it would be hard to
  // read on this theme it is made lighter or darker, as little as that takes. GROUND is what it stands on.
  var GROUND = { ops: "#121820", portal: "#f3f5f8", graphite: "#17191c", gold: "#15110b", contrast: "#000000", violet: "#1b1924", violetlight: "#f5f4f9", fluent: "#2b2b2b", fluentlight: "#f3f3f3", dawn: "#fbf4f2", day: "#eef4f5", dusk: "#261e45", night: "#112a37" };
  function rgb(h) { return [1, 3, 5].map(function (i) { return parseInt(h.slice(i, i + 2), 16); }); }
  function light(c) { var f = c.map(function (v) { v /= 255; return v <= .04045 ? v / 12.92 : Math.pow((v + .055) / 1.055, 2.4); }); return .2126 * f[0] + .7152 * f[1] + .0722 * f[2]; }
  function apart(a, b) { a = light(a); b = light(b); return (Math.max(a, b) + .05) / (Math.min(a, b) + .05); }
  function readable(hex, skin) {
    var out = rgb(hex), g = rgb(GROUND[skin]), up = light(g) < .4, need = skin === "contrast" ? 7 : 5.5;
    var c = out.map(function (v) { return v / 255; }), hi = Math.max.apply(0, c), lo = Math.min.apply(0, c), l = (hi + lo) / 2, d = hi - lo, sat = d ? d / (1 - Math.abs(2 * l - 1)) : 0;
    var hue = !d ? 0 : hi === c[0] ? ((c[1] - c[2]) / d + 6) % 6 : hi === c[1] ? (c[2] - c[0]) / d + 2 : (c[0] - c[1]) / d + 4;
    while (apart(out, g) < need && l >= 0 && l <= 1) { // the same colour, only lighter or darker
      l += up ? .01 : -.01;
      out = [0, 8, 4].map(function (n) { var k = (n + hue * 2) % 12, m = Math.max(0, Math.min(1, l)); return Math.round(255 * (m - sat * Math.min(m, 1 - m) * Math.max(-1, Math.min(k - 3, 9 - k, 1)))); });
    }
    return "#" + out.map(function (v) { return v.toString(16).padStart(2, "0"); }).join("");
  }
  function own(accent, skin) {
    var s = root.style;
    if (accent.charAt(0) !== "x") { ["--primary", "--on-primary", "--primary-soft"].forEach(function (p) { s.removeProperty(p); }); return; }
    var c = readable("#" + accent.slice(1), skin);
    s.setProperty("--primary", c); s.setProperty("--on-primary", apart(rgb(c), [255, 255, 255]) > apart(rgb(c), [16, 20, 24]) ? "#ffffff" : "#101418"); s.setProperty("--primary-soft", "color-mix(in srgb, var(--primary) 13%, var(--surface))");
  }
  // One time of day turns into the next: the colours blend (see blending in look.css), and a page with a
  // picture of its own hears about it once the new ones are in place.
  var DAY = ["dawn", "day", "dusk", "night"], blended;
  function blend(flips) { // flips: from light to dark, or back
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches) { root.classList.add("blending"); root.classList.toggle("flips", flips); } clearTimeout(blended); blended = setTimeout(function () { root.classList.remove("blending", "flips"); }, 1000);
    Promise.resolve().then(function () { dispatchEvent(new Event("elucetic-part")); });
  }
  function paint() {
    var l = chosen(), t = tuned(), d = root.dataset, put = function (k, v) { if (d[k] !== v) d[k] = v; };
    if (l === "cycle") l = part(trying === null ? new Date().getHours() : trying);
    if (l !== d.skin && DAY.indexOf(l) >= 0 && DAY.indexOf(d.skin) >= 0 && chosen() === "cycle") blend((LIGHT.indexOf(l) >= 0) !== (LIGHT.indexOf(d.skin) >= 0));
    put("skin", l); put("theme", LIGHT.indexOf(l) >= 0 ? "light" : "dark");
    Object.keys(t).forEach(function (k) { put(k, t[k]); });
    own(t.accent, l);
    put("plain", String(t.charts === "hide" || t.charts === "own" && (t.setup === "minimal" || t.setup === "focus"))); // without the numbers and graphs
  }
  paint();
  setInterval(paint, 60000);
  // The font every page starts with, asked for before the styles that name it.
  var from = document.currentScript && document.currentScript.src;
  if (from) ["inter-tight-latin.woff2"].forEach(function (f) {
    var l = document.createElement("link"); l.rel = "preload"; l.as = "font"; l.type = "font/woff2"; l.crossOrigin = "anonymous"; l.href = new URL(f, from).href; document.head.appendChild(l);
  });
  document.addEventListener("visibilitychange", paint); // it may have been changed in another app
  addEventListener("focus", paint);

  var MARK = '<svg viewBox="-2 0 122 122" fill="currentColor" aria-hidden="true"><path d="M17.0 88.5L16.8 84.3L16.8 80.1L16.8 75.9L16.8 71.8L17.0 67.7L17.2 63.6L17.5 59.5L17.9 55.4L18.3 51.4L18.8 47.4L19.3 43.3L19.9 39.3L20.6 35.3L21.4 31.3A7.5 7.5 0 0 0 6.6 28.7L6.0 33.2L5.6 37.6L5.3 42.0L5.2 46.4L5.1 50.8L5.2 55.1L5.5 59.5L5.9 63.9L6.4 68.2L7.1 72.5L7.9 76.8L8.8 81.1L9.9 85.3L11.0 89.5A3.0 3.0 0 0 0 17.0 88.5Z"/><path d="M27.0 91.7L29.0 86.1L31.0 80.5L33.1 75.0L35.3 69.6L37.6 64.2L40.0 58.9L42.4 53.6L45.0 48.4L47.7 43.2L50.4 38.1L53.3 33.1L56.2 28.0L59.2 23.1L62.3 18.2A8.2 8.2 0 0 0 48.1 9.9L45.3 15.3L42.6 20.9L40.1 26.4L37.7 32.0L35.4 37.7L33.3 43.4L31.3 49.1L29.5 54.9L27.7 60.7L26.2 66.5L24.7 72.4L23.4 78.3L22.2 84.3L21.2 90.3A3.0 3.0 0 0 0 27.0 91.7Z"/><path d="M35.2 98.3L39.3 93.4L43.5 88.5L47.8 83.8L52.2 79.2L56.7 74.7L61.2 70.3L65.8 65.9L70.5 61.7L75.3 57.6L80.1 53.6L85.1 49.7L90.1 45.9L95.2 42.2L100.4 38.6A8.5 8.5 0 0 0 90.1 25.1L85.1 29.4L80.1 33.9L75.3 38.4L70.6 43.1L66.0 47.8L61.5 52.7L57.2 57.6L53.0 62.6L48.9 67.8L44.9 73.0L41.1 78.3L37.4 83.8L33.8 89.3L30.3 94.9A3.0 3.0 0 0 0 35.2 98.3Z"/><path d="M40.2 107.0L45.1 104.3L50.1 101.6L55.1 99.1L60.1 96.7L65.1 94.4L70.2 92.2L75.3 90.2L80.5 88.2L85.7 86.4L90.9 84.8L96.2 83.2L101.5 81.7L106.8 80.4L112.2 79.2A8.2 8.2 0 0 0 107.9 63.2L102.3 65.1L96.8 67.1L91.3 69.3L85.9 71.5L80.6 74.0L75.4 76.6L70.3 79.3L65.2 82.1L60.2 85.1L55.4 88.3L50.6 91.5L45.9 94.9L41.3 98.5L36.7 102.1A3.0 3.0 0 0 0 40.2 107.0Z"/><path d="M41.7 117.0L45.9 116.4L50.1 116.0L54.2 115.6L58.3 115.3L62.4 115.2L66.5 115.1L70.6 115.1L74.6 115.1L78.7 115.3L82.7 115.6L86.7 115.9L90.7 116.3L94.8 116.8L98.8 117.4A7.5 7.5 0 0 0 100.8 102.6L96.3 102.2L91.8 101.9L87.4 101.8L82.9 101.9L78.5 102.1L74.1 102.5L69.7 103.1L65.4 103.8L61.1 104.6L56.8 105.7L52.6 106.8L48.4 108.1L44.2 109.6L40.1 111.2A3.0 3.0 0 0 0 41.7 117.0Z"/></svg>';
  var FIND = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>';
  var ICON = {account: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.500-4 4.500-6 8-6s6.500 2 8 6"/>', home: '<path d="M4 11l8-7 8 7v9a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z"/>', forensics: '<circle cx="10" cy="10" r="6.5"/><path d="M15 15l5.5 5.5M7.5 10.5a2.5 2.5 0 0 1 5 0v1.5"/>', offense: '<circle cx="12" cy="12" r="7"/><circle cx="12" cy="12" r="1.8"/><path d="M12 1.5v4M12 18.500v4M1.500 12h4M18.500 12h4"/>', console: '<rect x="2.500" y="4" width="19" height="16" rx="3"/><path d="M7 9.500l3 2.500-3 2.500M13 15h4"/>', vault: '<rect x="4" y="10.500" width="16" height="10.500" rx="2.500"/><path d="M8 10.500V7a4 4 0 0 1 8 0v3.500M12 14.500v2.500"/>', watch: '<path d="M2 12h4l3-7.500 5 15 3-7.500h5"/>', respond: '<path d="M12 2.800l8 3.400V12c0 5-3.500 8-8 9.200C7.500 20 4 17 4 12V6.200z"/><path d="M8.500 12l2.500 2.500 4.500-5"/>', collect: '<path d="M12 3v11M7.500 9.500L12 14l4.500-4.500"/><path d="M3.500 14.500V18a2.500 2.500 0 0 0 2.500 2.500h12a2.500 2.500 0 0 0 2.500-2.500v-3.500"/>', settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2.500v3M12 18.500v3M4.600 4.600l2.100 2.100M17.300 17.300l2.100 2.100M2.500 12h3M18.500 12h3M4.600 19.400l2.100-2.100M17.300 6.700l2.100-2.100"/>', other: '<rect x="4" y="4" width="16" height="16" rx="4"/>'};
  Object.keys(ICON).forEach(function (k) { ICON[k] = '<svg class="lico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + ICON[k] + "</svg>"; }); // seen where the setup has room for them
  var esc = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  var KNOWN = [["forensics", "Forensics", 8770], ["offense", "Offense", 8765], ["console", "Console", 8790], ["vault", "Vault", 8780], ["watch", "Watch", 8795], ["respond", "Respond", 8775]].map(function (a) { return { id: a[0], name: a[1], url: AWAY ? "https://" + location.host.replace(/:\d+$/, "") + ":" + (a[2] + 1000) + "/" : "http://127.0.0.1:" + a[2] + "/", state: "up" }; });
  var ours = function (a) { return a && (AWAY ? String(a.url).indexOf("https://" + location.host.replace(/:\d+$/, "") + ":") === 0 : /^http:\/\/(127\.0\.0\.1|localhost):\d+\//.test(a.url)); };
  var apps = KNOWN, rail, was = "";
  try { var kept = JSON.parse(localStorage.getItem("elucetic-apps")); if (Array.isArray(kept) && kept.length && kept.every(ours)) apps = kept; } catch (e) {} // as it was last time, until Home answers

  // Whose name is in the bar; empty while sign-in is off. Moving or typing on any page keeps that
  // person signed in; a page that is only open does not.
  var me = "", job = "", collect = true, known = false, told = 0;
  function busy() { if (Date.now() - told < 60000) return; told = Date.now(); fetch(HOME + "/api/active", { method: "POST", mode: "no-cors", credentials: "include", keepalive: true }).catch(function () {}); }
  ["pointerdown", "keydown", "wheel"].forEach(function (k) { addEventListener(k, busy, { passive: true, capture: true }); });

  function here(u) { try { return new URL(u).port === location.port; } catch (e) { return false; } }
  // Which of the links that lead to Home is where we are.
  function spot() { return PORTNO !== "8760" ? "" : /^#(settings|people)/.test(location.hash) ? "settings" : location.hash === "#collect" ? "collect" : "home"; }
  function draw() {
    if (!rail) return;
    var at = spot(), link = function (k, href, name, more) { return '<a href="' + HOME + href + '" data-to="' + k + '"' + (at === k ? ' class="on" aria-current="true"' : "") + ">" + ICON[k] + "<span>" + name + "</span>" + (more || "") + "</a>"; };
    var html = '<button type="button" class="lapps" aria-expanded="' + rail.classList.contains("open") + '">' + MARK + '<span>Apps</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button><a class="lmark" href="' + HOME + '/#" aria-label="Elucetic, overview">' + MARK + "<span>Elucetic</span></a>" + link("home", "/#", "Overview") +
      apps.map(function (a) {
        var on = here(a.url), up = a.state === "up", tip = a.line || (up ? "" : a.state === "starting" ? "Starting" : "Not running");
        return '<a href="' + esc(a.url) + '" data-to="' + esc(a.id) + '" class="' + (on ? "on" : up ? "" : "off") + '" title="' + esc(tip) + '"' + (on ? ' aria-current="true"' : "") + ">" + (ICON[a.id] || ICON.other) + "<span>" + esc(a.name) + "</span>" + (a.need && !on ? '<u role="img" aria-label="needs attention"></u>' : "") + "</a>";
      }).join("") + link("collect", "/#collect", "Collect") + '<span class="lgrow"></span><button type="button" class="lfind" aria-haspopup="dialog">' + FIND + "<span>Search<em>&nbsp;alerts, devices, incidents and pages</em></span><kbd>Ctrl K</kbd></button>" + link("settings", "/#settings", "Settings") + (me ? '<a href="' + HOME + '/#settings/account" data-to="account" class="lme" title="Your account, and signing out">' + ICON.account + "<span>" + esc(me) + "</span></a>" : "");
    if (html !== was && !going) { rail.innerHTML = was = html; mark(rail, rail.querySelector(".on")); }
    drawSide();
  }
  /* ---- the security centre: one menu for everything, whichever app it is in ---- */
  var PORT = { "8760": "home", "8795": "watch", "8775": "respond", "8770": "forensics", "8765": "offense", "8790": "console", "8780": "vault" }, side;
  // group, then: app, its page, the name
  var MENU = [["General", ["home", "", "Overview"], ["watch", "boards", "Dashboards"], ["watch", "logs", "Logs"], ["watch", "kql", "Search with KQL"]],
    ["Threat management", ["respond", "incidents", "Incidents"], ["watch", "alerts", "Alerts"], ["forensics", "", "Investigations"], ["offense", "", "Security scans"]],
    ["Devices", ["watch", "devices", "All devices"], ["watch", "weak", "Weaknesses"], ["watch", "checks", "Device checks"], ["watch", "report", "Compliance"], ["watch", "map", "Network map"]],
    ["Configuration", ["watch", "rules", "Detection rules"], ["watch", "autos", "Automation"], ["watch", "settings", "Log collection"]],
    ["Tools", ["vault", "", "Passwords"], ["console", "", "Switch console"], ["home", "collect", "Collect evidence"]],
    ["Administration", ["home", "settings/people", "People and access"], ["home", "settings", "Settings"]]];
  root.dataset.app = PORT[PORTNO] || "";
  function now() { // the page that is open: Home says it in its address, the apps in their row of pages
    if (root.dataset.app === "home") return location.hash.replace(/^#/, "").replace(/^people$/, "settings/people");
    var b = document.querySelector(".nav .nav-item.active"); return b ? b.dataset.view || b.dataset.page || "" : location.hash.replace(/^#/, "");
  }
  function menuOf() {
    var app = root.dataset.app, page = now(), best = "", group = "", out = "";
    MENU.forEach(function (g) {
      var rows = g.slice(1).filter(function (m) {
        if (m[1] === "collect") return collect;
        if (m[1] === "settings/people" && known && job && job !== "admin") return false;
        return m[0] === "home" || apps.some(function (a) { return a.id === m[0]; });
      });
      var html = rows.map(function (m) {
        var a = m[0] === "home" ? { url: HOME + "/", state: "up" } : apps.filter(function (x) { return x.id === m[0]; })[0], same = m[0] === app;
        var on = same && (m[1] === page || !m[1] && app !== "home" || m[1] === "settings" && /^settings/.test(page) && page !== "settings/people" || app === "respond");
        if (on && !best) { best = m[2]; group = g[0]; } else on = false;
        var need = a.need && (m[1] === "alerts" || m[1] === "incidents" || m[0] === "forensics");
        return '<a href="' + esc(a.url) + "#" + m[1] + '"' + (on ? ' class="on" aria-current="page"' : a.state !== "up" ? ' class="off"' : "") + "><span>" + m[2] + "</span>" + (need ? '<u role="img" aria-label="needs attention"></u>' : "") + "</a>";
      }).join("");
      if (html) out += "<h2>" + g[0] + "</h2>" + html;
    });
    return { html: out, crumb: best ? "Elucetic \u203a " + group + " \u203a " + best : "Elucetic" };
  }
  var sideWas = "";
  function drawSide() {
    if (root.dataset.setup !== "soc") { if (side) side.hidden = true; return; }
    if (!side) { side = document.createElement("nav"); side.className = "lside"; side.setAttribute("aria-label", "Everything in Elucetic"); root.appendChild(side); }
    side.hidden = false; var m = menuOf();
    if (m.html !== sideWas && !going) { var y = side.scrollTop; side.innerHTML = sideWas = m.html; side.scrollTop = y; }
    var bar = document.querySelector(".topbar") || document.getElementById("view"); if (bar && bar.dataset.crumb !== m.crumb) bar.dataset.crumb = m.crumb;
  }
  // The menu of apps, in the setup that has one (original).
  function menu(open) { if (open === rail.classList.contains("open")) return; rail.classList.toggle("open", open); draw(); if (open) load(); else { var b = rail.querySelector(".lapps"); if (b && rail.contains(document.activeElement)) b.focus(); } }
  function load() {
    fetch(HOME + "/api/apps", { cache: "no-store", credentials: "include" }).then(function (r) { return r.json(); }).then(function (d) {
      apps = (d.apps || []).filter(ours); me = typeof d.me === "string" ? d.me : ""; job = d.role || ""; collect = d.collect !== false; known = true;
      try { localStorage.setItem("elucetic-apps", JSON.stringify(apps)); } catch (e) {}
      draw();
    }).catch(function () {}); // Home is away, or the browser won't let one app ask another: the row stays as it is
  }

  /* ---- movement ---- */
  var EASE = "cubic-bezier(.2,.75,.25,1)", calm = matchMedia("(prefers-reduced-motion: reduce)");
  var cameFrom = (/(?:^|; )elucetic-from=(\d+)/.exec(document.cookie) || [])[1] || "", going = false, turned = 0, dirNext = 0, holding = 0;
  if (cameFrom) document.cookie = "elucetic-from=; path=/; max-age=0; SameSite=Strict";
  function place(port) { for (var i = 0; i < apps.length; i++) if (apps[i].url.indexOf(":" + port + "/") > 0) return i; return -1; }
  // The light patch behind the chosen one of a list. It belongs to the list, so it can slide.
  function mark(list, item) {
    if (!item || !item.offsetWidth) { list.classList.remove("moves", "glides"); return; }
    var s = list.style; s.setProperty("--x", item.offsetLeft + "px"); s.setProperty("--y", item.offsetTop + "px"); s.setProperty("--w", item.offsetWidth + "px"); s.setProperty("--h", item.offsetHeight + "px");
    if (!list.classList.contains("moves")) { list.classList.add("moves"); requestAnimationFrame(function () { requestAnimationFrame(function () { list.classList.add("glides"); }); }); }
  }
  // Brings in what is on the page now, block by block. dir: 1 from below, -1 from above.
  function turn(dir) {
    if (root.classList.contains("arriving")) { dirNext = dirNext || dir; return; }
    if (calm.matches || performance.now() - turned < 60) return;
    turned = performance.now(); dir = dir || 1;
    var c = document.querySelector(".content"), list = c ? [c] : [];
    while (list.length === 1 && list[0].children.length && !/\b(panel|card)\b/.test(list[0].className)) list = [].filter.call(list[0].children, function (x) { return x.offsetParent && x.tagName !== "SCRIPT"; });
    var step = function (el, y, fade, ms) { el.animate([{ opacity: fade ? 0 : 1, transform: "translateY(" + y + "px)" }, { opacity: 1, transform: "none" }], { duration: ms, easing: EASE }); };
    [].forEach.call(document.querySelectorAll(".topbar > *"), function (x) { step(x, dir * 6, true, 160); });
    if (c) step(c, dir * 8, true, 180); // the whole, because an app may write its blocks anew while they move
    list.slice(0, 8).forEach(function (x, i) { if (x !== c) step(x, dir * (i + 1) * 4, false, 200 + i * 15); });
  }
  function ready() {
    if (!root.classList.contains("arriving")) return;
    root.classList.remove("arriving", "side"); clearTimeout(holding);
    var a = place(cameFrom), b = place(location.port), d = holding ? dirNext : a > b && b >= 0 ? -1 : 1; dirNext = 0; turn(d);
  }
  // A page whose data is on its way: show it when that is there, so that it never says "nothing" first.
  function wait(p) {
    if (!root.classList.contains("arriving") && !calm.matches) { root.classList.add("arriving", "side"); holding = setTimeout(ready, 350); }
    var mine = wait.n = (wait.n || 0) + 1, done = function () { if (wait.n === mine) ready(); };
    p.then(done, done);
  }
  function back() { going = false; root.classList.remove("leaving"); was = ""; draw(); }
  function leave(url) {
    if (going) return;
    if (calm.matches || here(url)) { location.href = url; return; }
    var port = new URL(url).port, a = place(location.port), b = place(port);
    going = true; document.cookie = "elucetic-from=" + location.port + "; path=/; max-age=8; SameSite=Strict";
    root.style.setProperty("--go", b < a ? 1 : -1); root.classList.add("leaving");
    var hash = new URL(url).hash, k = b >= 0 ? apps[b].id : /^#(settings|people)/.test(hash) ? "settings" : hash === "#collect" ? "collect" : "home", to = rail.querySelector('[data-to="' + k + '"]'), on = rail.querySelector(".on");
    if (on) on.classList.remove("on"); if (to) { to.classList.add("on"); mark(rail, to); } else rail.classList.add("nowhere");
    setTimeout(function () { location.href = url; setTimeout(back, 1800); }, 80); // back: if the other page never comes, this one must not stay empty
  }
  addEventListener("pageshow", function (e) { if (e.persisted) back(); });
  // Every plain click on a link to another app, wherever it is. On window: the page itself goes first.
  addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest("a[href]");
    if (!a || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || a.target && a.target !== "_self" || a.hasAttribute("download") || !ours({ url: a.href }) || here(a.href)) return;
    e.preventDefault(); leave(a.href);
  });
  // The sidebar's list is written anew by the app whenever a number in it changes.
  function follow() {
    var nav = document.querySelector(".nav"), last = -1, name = "";
    if (!nav) return;
    var look = function () {
      var on = nav.querySelector(".nav-item.active"), i = on ? [].indexOf.call(nav.children, on) : -1, t = on && on.querySelector("span"), n = t ? t.textContent : "";
      mark(nav, on);
      if (n && n !== name) { if (name) turn(i < last ? -1 : 1); name = n; last = i; }
    };
    new MutationObserver(function (m) { if (m.some(function (x) { return x.target !== nav || x.type === "childList"; })) look(); }).observe(nav, { childList: true, subtree: true, attributes: true, attributeFilter: ["class"] });
    addEventListener("resize", function () { mark(nav, nav.querySelector(".nav-item.active")); mark(rail, rail.querySelector(".on")); });
    look();
  }

  /* ---- search: the apps, the pages of this one, what is in the others, and the themes ---- */
  var box, found = [], deaf = false, asked = 0, timer, at = 0, before;
  var WORDS = [["Customise", "Themes, colours and text size", "/#settings"], ["People", "Who works here", "/#settings/people"], ["Your account", "Password, two-step sign-in, signing out", "/#settings/account"], ["Updates", "", "/#settings/updates"], ["Activity", "What Elucetic has been doing", "/#settings/activity"], ["Stop Elucetic", "Close every app", "/#settings/general"]];
  var THEMES = { ops: "Operations", cycle: "Day cycle", portal: "Portal", graphite: "Graphite", gold: "Black and gold", contrast: "High contrast", violet: "Violet", violetlight: "Violet light", fluent: "Windows dark", fluentlight: "Windows light" }, SETUPS = { soc: "Security centre", full: "Full", minimal: "Minimalistic", focus: "Focus", classic: "Classic", daylight: "Daylight", original: "Original", windows: "Windows" };
  function shut() { if (!box) return; box.remove(); box = null; if (before && before.focus) before.focus(); }
  function list() {
    var q = box.querySelector("input").value.trim().toLowerCase(), hit = function (t) { return !q || t.toLowerCase().indexOf(q) >= 0; }, out = [], n = 0;
    var group = function (name, items) { if (items.length) out.push("<h3>" + name + "</h3>" + items.join("")); };
    var item = function (attr, title, sub, side, need) { n++; return "<a " + attr + ' role="option">' + (need ? "<u></u>" : "") + "<b>" + esc(title) + "</b><span>" + esc(sub || "") + "</span><i>" + esc(side || "") + "</i></a>"; };
    var tabs = [].filter.call(document.querySelectorAll(".nav .nav-item"), function (b) { var s = b.querySelector("span"); return s && hit(s.textContent) && !b.classList.contains("active"); });
    if (q) group("In your apps", found.map(function (f) { return item('href="' + esc(f.url) + '"', f.title, f.sub, f.app, f.need); }));
    if (q && deaf) group("In your apps", [item('href="' + HOME + "/#find=" + encodeURIComponent(box.querySelector("input").value.trim()) + '"', "Search every app", "This browser only allows that from the Overview", "Overview")]);
    group("On this page", tabs.map(function (b) { return item('href="#" data-tab-no="' + [].indexOf.call(b.parentNode.children, b) + '"', b.querySelector("span").textContent); }));
    group("Apps", [{ name: "Overview", url: HOME + "/#" }].concat(apps, [{ name: "Collect", url: HOME + "/#collect" }]).filter(function (a) { return hit(a.name); }).map(function (a, i) { return item('href="' + esc(a.url) + '"', a.name, a.line, i > 0 && i <= apps.length ? "Alt " + i : "", a.need); }));
    group("Settings", WORDS.filter(function (w) { return hit(w[0] + " " + w[1]); }).map(function (w) { return item('href="' + HOME + w[2] + '"', w[0], w[1]); }));
    if (q) group("Themes", Object.keys(THEMES).filter(function (k) { return hit(THEMES[k] + " theme"); }).map(function (k) { return item('href="#" data-skin-to="' + k + '"', THEMES[k], "Change the theme", chosen() === k ? "In use" : ""); }));
    if (q) group("Setups", Object.keys(SETUPS).filter(function (k) { return hit(SETUPS[k] + " setup"); }).map(function (k) { return item('href="#" data-setup-to="' + k + '"', SETUPS[k], "Change the setup", tuned().setup === k ? "In use" : ""); }));
    box.querySelector(".lpall").innerHTML = out.join("") || "<p>" + (asked ? "Searching" : "Nothing found") + "</p>";
    at = Math.max(0, Math.min(at, n - 1)); point();
  }
  function point() { [].forEach.call(box.querySelectorAll(".lpall a"), function (a, i) { a.classList.toggle("at", i === at); a.setAttribute("aria-selected", i === at); if (i === at) a.scrollIntoView({ block: "nearest" }); }); }
  function ask() {
    var q = box.querySelector("input").value.trim(); clearTimeout(timer); at = 0;
    if (q.length < 2) { found = []; asked = 0; list(); return; }
    asked = 1; list();
    timer = setTimeout(function () {
      var mine = ask.n = (ask.n || 0) + 1;
      fetch(HOME + "/api/find?q=" + encodeURIComponent(q), { cache: "no-store", credentials: "include" }).then(function (r) { return r.json(); }).then(function (d) { deaf = false; return (d.items || []).filter(ours); }).catch(function () { deaf = PORTNO !== "8760"; return []; }).then(function (l) { if (mine === ask.n && box) { found = l; asked = 0; list(); } });
    }, 130);
  }
  // text: what to look for at once, when another app sent somebody here to search.
  function find(text) {
    if (box) return shut();
    if (document.querySelector("dialog[open]")) return; // finish that first
    before = document.activeElement; found = []; asked = at = 0; box = document.createElement("div"); box.className = "lpalveil";
    box.innerHTML = '<div class="lpal" role="dialog" aria-modal="true" aria-label="Search"><label>' + FIND + '<input type="text" placeholder="A device, an alert, a case, a page..." aria-label="Search" autocomplete="off" spellcheck="false" maxlength="100"></label><div class="lpall" role="listbox"></div></div>';
    document.body.appendChild(box);
    var i = box.querySelector("input"); i.addEventListener("input", ask); i.focus(); if (typeof text === "string") { i.value = text; ask(); } else list();
    box.addEventListener("keydown", function (e) {
      var n = box.querySelectorAll(".lpall a").length; e.stopPropagation();
      if (e.key === "Escape" || e.key === "k" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); shut(); }
      else if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); if (n) { at = (at + (e.key === "ArrowDown" ? 1 : n - 1)) % n; point(); } }
      else if (e.key === "Enter") { e.preventDefault(); var a = box.querySelector(".lpall .at"); if (a) a.click(); }
      else if (e.key === "Tab") { e.preventDefault(); }
    });
    box.addEventListener("click", function (e) {
      if (e.target === box) return shut();
      var a = e.target.closest(".lpall a"), b; if (!a) return;
      if (a.dataset.skinTo) { e.preventDefault(); set(a.dataset.skinTo); shut(); return; }
      if (a.dataset.setupTo) { e.preventDefault(); tune("setup", a.dataset.setupTo); shut(); return; }
      if (a.dataset.tabNo) { e.preventDefault(); b = document.querySelector(".nav").children[a.dataset.tabNo]; shut(); if (b) b.click(); return; }
      if (e.ctrlKey || e.metaKey || e.shiftKey) return;
      setTimeout(shut); // after the click has been dealt with
    });
  }

  // The lines under what is chosen, after everything has moved.
  function marks() { mark(rail, rail.querySelector(".on")); var nav = document.querySelector(".nav"); if (nav) mark(nav, nav.querySelector(".nav-item.active")); }
  function keep(n, v) { document.cookie = n + "=" + v + "; path=/; max-age=31536000; SameSite=Strict"; }
  function change(fn) { root.classList.remove("blending", "flips"); var now = function () { fn(); paint(); root.classList.remove("blending", "flips"); marks(); dispatchEvent(new Event("elucetic-v3-look")); }; if (document.startViewTransition && !calm.matches) { var t = document.startViewTransition(now); t.ready.catch(function () {}); } else now(); }
  function set(l) { change(function () { trying = null; keep("elucetic-v3-look", l); }); }
  // While somebody turns the colour wheel: kept and shown at once, without a word to the page.
  function accent(hex) { var t = tuned(); t.accent = "x" + hex.slice(1); keep("elucetic-v3-tune", Object.keys(TUNE).map(function (x) { return t[x]; }).join(".")); paint(); }
  // Two setups come in colours of their own. Whoever leaves one gets back the theme they had, unless they chose another meanwhile.
  var OWN = { original: ["violet", "violetlight"], windows: ["fluent", "fluentlight"] };
  function dress(from, to) {
    if (from === to) return; var c = chosen(), b = cookie("elucetic-before"), had = SKINS.indexOf(b) >= 0 && (OWN[from] || []).indexOf(c) >= 0, base = had ? b : c, own = OWN[to];
    if (own && own.indexOf(base) < 0) { keep("elucetic-before", base); keep("elucetic-v3-look", own[to === "windows" && matchMedia("(prefers-color-scheme: light)").matches ? 1 : 0]); return; } // Windows itself is light or dark
    if (had) keep("elucetic-v3-look", base); document.cookie = "elucetic-before=; path=/; max-age=0; SameSite=Strict";
  }
  function tune(k, v) { change(function () { var t = tuned(); if (k === "setup") { trying = null; dress(t.setup, v); } t[k] = v; keep("elucetic-v3-tune", Object.keys(TUNE).map(function (x) { return t[x]; }).join(".")); }); }
  function start() {
    mark(rail, rail.querySelector(".on"));
    follow();
    { setTimeout(function () { root.classList.add("side"); }, 200); setTimeout(ready, 900); } // shown by then, data or not
    load(); addEventListener("elucetic-me", load); setInterval(function () { if (!document.hidden) load(); }, 10000);
    document.addEventListener("click", function (e) { if (e.target.closest && e.target.closest(".lfind")) { menu(false); find(); return; } menu(!!(e.target.closest && e.target.closest(".lapps")) && !rail.classList.contains("open")); });
    addEventListener("hashchange", draw); addEventListener("elucetic-v3-look", drawSide); new MutationObserver(function (l) { if (root.dataset.setup === "soc" && l.some(function (x) { return x.target.closest && x.target.closest(".nav"); })) drawSide(); }).observe(document.body, { childList: true, subtree: true });
    if (document.fonts) document.fonts.ready.then(marks); // the words have their real width now
    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.code === "KeyK" && document.activeElement.id !== "term") { e.preventDefault(); find(); return; } // a switch's own Ctrl+K stays its own
      if (e.key === "Escape") menu(false);
      if (!e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
      if (e.code === "KeyW") { e.preventDefault(); leave(HOME + "/#"); }
      var m = /^Digit([1-9])$/.exec(e.code), a = m && apps[m[1] - 1];
      if (a) { e.preventDefault(); if (!here(a.url)) leave(a.url); }
    });
  }
  // The bar is there from the first moment, before there is a page to put it in.
  if (!calm.matches) root.classList.add("arriving");
  rail = document.createElement("nav"); rail.className = "lrail"; rail.setAttribute("aria-label", "Elucetic apps"); root.appendChild(rail); draw();
  if (document.body) start(); else addEventListener("DOMContentLoaded", start);
  window.Look = { chosen: chosen, set: set, tuned: tuned, tune: tune, accent: accent, readable: function (hex) { return readable(hex, root.dataset.skin); }, themes: THEMES, setups: SETUPS, icons: ICON, mark: MARK, part: part, preview: function (h) { trying = h; paint(); }, find: find, apps: function () { return apps; }, ready: ready, turn: turn, wait: wait, from: cameFrom };
})();
