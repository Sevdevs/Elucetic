/* The sidebar and top bar every Elucetic app shares. Load it in <head>, before the page's
 * own script. The page calls Shell.start() once, then nav(), page() and status() as things
 * change; clicks are handled by the page, through the data- attributes it passes in. The
 * master copy is in Elucetic Home/site/shell. */
(function () {
  "use strict";
  var SHAPE = {
    dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    alerts: '<path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0"/>',
    logs: '<path d="M4 6h16M4 12h16M4 18h10"/>',
    devices: '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/>',
    rules: '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
    shield: '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v4M12 16h.01"/>',
    findings: '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v4M12 16h.01"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    report: '<path d="M7 3h7l5 5v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
    incidents: '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M12 8v4M12 16h.01"/>',
    practice: '<circle cx="12" cy="12" r="8"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/><circle cx="12" cy="12" r="2.5"/>',
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    check: '<path d="M5 12l5 5L20 7"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
    refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>',
    world: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
    map: '<circle cx="12" cy="12" r="2.5"/><circle cx="5" cy="5" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="18" r="2"/><path d="M6.5 6.5l3.6 3.6M17.4 7.3l-3.5 3M7.4 17.5l2.9-3.6M16.6 16.6l-2.8-2.8"/>',
    pulse: '<path d="M2 12h4l3-7 5 14 3-7h5"/>',
    login: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    plug: '<path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5"/>',
    chart: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    bolt: '<path d="M13 2L5 14h6l-1 8 8-12h-6z"/>',
    link: '<path d="M10 14a4 4 0 0 0 5.700 0l3-3a4 4 0 0 0-5.700-5.700l-1 1M14 10a4 4 0 0 0-5.700 0l-3 3A4 4 0 0 0 11 18.700l1-1"/>',
    people: '<circle cx="9" cy="8" r="3.500"/><path d="M2.500 20c.8-3.600 3.300-5.500 6.500-5.500s5.700 1.900 6.500 5.500M16 5a3.500 3.500 0 0 1 0 6.500M18 15c2 .7 3.200 2.400 3.700 5"/>',
    apps: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>'
  };
  var ICON = {};
  Object.keys(SHAPE).forEach(function (k) { ICON[k] = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + SHAPE[k] + "</svg>"; });
  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  var last = {};
  // Write only what changed, so a refresh never takes the focus or a click away.
  function put(id, html) { if (last[id] !== html) { $(id).innerHTML = last[id] = html; } }

  window.Shell = {
    ICON: ICON,
    // app: its name. action: the attributes of the big button, for example 'data-do="new"'.
    start: function (app, label, action) {
      document.querySelector(".sidebar").innerHTML =
        '<a class="brand" href="http://127.0.0.1:8760/" title="Elucetic home: all apps"><div><div class="brand-name">' + esc(app) + '</div><div class="brand-ver" id="brandVer">Elucetic</div></div></a>' +
        '<button class="btn btn-primary btn-new" id="mainAction" ' + action + ">" + ICON.plus + "<span>" + esc(label) + "</span></button>" +
        '<nav class="nav" id="nav" aria-label="Pages"></nav><div class="sidebar-foot"><div class="health-row" id="healthRow" role="status"><span class="status-dot wait"></span>Checking services…</div><a class="who" id="who" href="http://127.0.0.1:8760/#people" title="Change who is working, in Elucetic Home" hidden></a></div>';
      document.querySelector(".topbar").innerHTML = '<div><h1 id="pageTitle"></h1><div class="sub" id="pageSub"></div></div><div class="spacer"></div><div class="top-actions" id="topActions"></div>';
      fetch("/healthz", { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (d) { $("brandVer").textContent = "Version " + d.version; }).catch(function () {});
    },
    // items: { section } or { id, label, icon, count, hot, attr }. Without attr a click is data-view="id".
    nav: function (items, active) {
      put("nav", items.map(function (p) {
        if (p.section) return '<div class="nav-section">' + esc(p.section) + "</div>";
        return '<button class="nav-item' + (p.id === active ? ' active" aria-current="page' : "") + '" ' + (p.attr || 'data-view="' + esc(p.id) + '"') + ">" + (ICON[p.icon || p.id] || "") + "<span>" + esc(p.label) + "</span>" +
          (p.count ? '<span class="count' + (p.hot ? " hot" : "") + '">' + esc(p.count) + "</span>" : "") + "</button>";
      }).join(""));
    },
    page: function (title, sub, actions) { put("pageTitle", esc(title)); $("pageTitle").className = title.length > 32 ? "long" : ""; put("pageSub", esc(sub)); put("topActions", actions || ""); },
    // state: "ok", "bad" or "wait"
    status: function (state, text) { put("healthRow", '<span class="status-dot ' + state + '"></span>' + esc(text)); },
    // Who is working, and what their job is. Not shown while nobody has set up a team.
    me: function (p, team) {
      $("who").hidden = !(team && team.people && (team.people.length > 1 || p.role !== "admin"));
      put("who", "<b>" + esc(p.name) + "</b>" + ({ junior: "Junior analyst", senior: "Senior analyst", manager: "Manager", admin: "Administrator" }[p.role] || ""));
    },
    // need: this is the number to look at first
    stat: function (icon, label, value, foot, need) {
      return '<div class="panel stat' + (need === true ? " need" : "") + '"><div class="stat-label">' + ICON[icon] + esc(label) + '</div><div class="stat-value">' + esc(value) + '</div><div class="stat-foot">' + esc(foot) + "</div></div>";
    }
  };
})();
