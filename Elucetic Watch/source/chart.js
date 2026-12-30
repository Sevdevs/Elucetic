/* Draws the answer of a search: lines over time, bars, a ring, or one big number.
 * Colours come from the theme (--viz-1 to --viz-6); what doesn't fit goes into "Other". */
const Chart = (() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg", MAX = 6;
  const nice = n => { if (n == null) return ""; const a = Math.abs(n); return a >= 1e6 ? +(n / 1e6).toFixed(1) + " M" : a >= 1e4 ? +(n / 1e3).toFixed(1) + " k" : Number.isInteger(n) ? String(n) : String(+n.toFixed(2)); };
  const num = t => t === "long" || t === "real" || t === "int";
  const color = i => `var(--viz-${i < MAX ? i + 1 : 0})`;
  const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + "\u2026" : s;
  function ticks(max, n = 4) { if (max <= 0) max = 1; const r = max / n, p = 10 ** Math.floor(Math.log10(r)), s = [1, 2, 2.5, 5, 10].map(k => k * p).find(k => k >= r); const st = Number.isInteger(max) && s < 1 ? 1 : s, o = []; for (let v = 0; v < max + st; v += st) { o.push(+v.toFixed(6)); if (v >= max) break; } return o; }
  // What there is to draw: x values, and one line of numbers for each series.
  function shape(res) {
    const c = res.cols, ti = c.findIndex(x => x.type === "datetime"), ns = c.map((x, i) => num(x.type) ? i : -1).filter(i => i >= 0), ss = c.map((x, i) => !num(x.type) && x.type !== "datetime" ? i : -1).filter(i => i >= 0);
    if (!ns.length || !res.rows.length) return null;
    const time = ti >= 0, xi = time ? ti : ss.length ? ss[0] : -1, by = time ? ss[0] : ss[1];
    const text = v => v == null || v === "" ? "(empty)" : typeof v === "object" ? JSON.stringify(v) : String(v);
    const xs = [], at = new Map(), lines = new Map();
    const col = r => { const k = xi < 0 ? "" : time ? +new Date(r[xi]) : text(r[xi]); if (!at.has(k)) { at.set(k, xs.length); xs.push(k); } return k; };
    const put = (name, k, v) => { if (!lines.has(name)) lines.set(name, new Map()); const m = lines.get(name); m.set(k, (m.get(k) || 0) + (v ?? 0)); };
    for (const r of res.rows) { const k = col(r); if (by !== undefined && ns.length === 1) put(text(r[by]), k, r[ns[0]]); else for (const n of ns) put(c[n].name, k, r[n]); }
    if (time) xs.sort((a, b) => a - b);
    let list = [...lines].map(([name, m]) => ({ name, m, sum: [...m.values()].reduce((a, b) => a + b, 0) }));
    if (list.length > MAX) {
      list.sort((a, b) => b.sum - a.sum); const rest = list.slice(MAX - 1), o = new Map();
      for (const l of rest) for (const [k, v] of l.m) o.set(k, (o.get(k) || 0) + v);
      list = list.slice(0, MAX - 1).concat({ name: `Other (${rest.length})`, m: o, sum: 0, other: true });
    }
    list.forEach((l, i) => { l.c = l.other ? color(99) : color(i); });
    return { time, xs, list };
  }
  const el = (n, a, p, t) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); if (t !== undefined) e.textContent = t; if (p) p.append(e); return e; };
  const html = (cls, p, t) => { const e = document.createElement("div"); e.className = cls; if (t !== undefined) e.textContent = t; if (p) p.append(e); return e; };
  function legend(box, list) { if (list.length < 2) return; const g = html("c-legend", box); for (const l of list) { const s = html("", g, l.name); s.style.setProperty("--c", l.c); s.title = l.name; } }
  const clock = (t, span) => { const d = new Date(t), hm = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }), dm = d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }); return span < 864e5 * 1.5 ? hm : span < 864e5 * 6 ? dm + " " + hm : dm; };
  function tip(box) { const t = html("c-tip", box); t.hidden = true; return { show(x, y, head, rows) { t.replaceChildren(); html("h", t, head); for (const r of rows) { const l = html("r", t); const n = html("n", l, r[0]); n.style.setProperty("--c", r[2] || "transparent"); html("v", l, r[1]); } t.hidden = false; const w = box.clientWidth; t.style.left = Math.min(Math.max(0, x + 14), Math.max(0, w - t.offsetWidth)) + "px"; if (x + 14 + t.offsetWidth > w) t.style.left = Math.max(0, x - 14 - t.offsetWidth) + "px"; t.style.top = Math.max(0, y) + "px"; }, hide() { t.hidden = true; } }; }

  function lines(box, d, H, area) {
    legend(box, d.list);
    const wrap = html("c-plot", box), W = Math.max(280, wrap.clientWidth || 600), L = 46, R = 14, T = 10, B = 26, svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img" }, wrap);
    const vals = d.list.flatMap(l => [...l.m.values()]), tk = ticks(Math.max(...vals, 0)), top = tk[tk.length - 1], n = d.xs.length, lo = d.xs[0], span = d.time ? d.xs[n - 1] - lo : 0;
    const X = i => n === 1 ? L + (W - L - R) / 2 : L + (d.time ? (d.xs[i] - lo) / span : i / (n - 1)) * (W - L - R), Y = v => T + (1 - v / top) * (H - T - B);
    svg.setAttribute("aria-label", d.list.map(l => l.name).join(", ") + ` from ${n} points`);
    for (const v of tk) { el("line", { x1: L, x2: W - R, y1: Y(v), y2: Y(v), class: v ? "grid" : "base" }, svg); el("text", { x: L - 8, y: Y(v) + 4, "text-anchor": "end" }, svg, nice(v)); }
    const k = Math.max(1, Math.min(6, Math.floor((W - L) / 110)));
    for (let j = 0; j <= k; j++) { if (d.time && n > 1) { const t = lo + span * j / k; el("text", { x: L + (W - L - R) * j / k, y: H - 7, "text-anchor": j === 0 ? "start" : j === k ? "end" : "middle" }, svg, clock(t, span)); } }
    if (!d.time || n === 1) d.xs.forEach((x, i) => { if (i % Math.ceil(n / k) === 0) el("text", { x: X(i), y: H - 7, "text-anchor": "middle" }, svg, d.time ? clock(x, 0) : cut(String(x), 14)); });
    for (const l of d.list) {
      const pts = d.xs.map((x, i) => l.m.has(x) ? [X(i), Y(l.m.get(x))] : null).filter(Boolean), p = pts.map((q, i) => (i ? "L" : "M") + q[0].toFixed(1) + " " + q[1].toFixed(1)).join("");
      if (area && pts.length > 1) el("path", { d: p + `L${pts[pts.length - 1][0]} ${Y(0)}L${pts[0][0]} ${Y(0)}Z`, style: `fill:${l.c};opacity:.16` }, svg);
      el("path", { d: p, class: "line", style: `stroke:${l.c}` }, svg);
      if (pts.length <= 40) for (const q of pts) el("circle", { cx: q[0], cy: q[1], r: 4, class: "pt", style: `fill:${l.c}` }, svg);
    }
    const cross = el("line", { y1: T, y2: H - B, class: "cross", visibility: "hidden" }, svg), t = tip(wrap);
    svg.addEventListener("pointermove", ev => { const r = svg.getBoundingClientRect(), x = (ev.clientX - r.left) * W / r.width; let b = 0; d.xs.forEach((_, i) => { if (Math.abs(X(i) - x) < Math.abs(X(b) - x)) b = i; }); cross.setAttribute("x1", X(b)); cross.setAttribute("x2", X(b)); cross.setAttribute("visibility", "visible"); t.show(X(b) * r.width / W, 8, d.time ? new Date(d.xs[b]).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : String(d.xs[b]), d.list.filter(l => l.m.has(d.xs[b])).map(l => [l.name, nice(l.m.get(d.xs[b])), l.c])); });
    svg.addEventListener("pointerleave", () => { cross.setAttribute("visibility", "hidden"); t.hide(); });
  }
  // Bars lie down: names are long, and there is room for them on the left.
  function bars(box, d, most) {
    legend(box, d.list);
    const rows = d.xs.map(x => ({ x, v: d.list.map(l => l.m.get(x) || 0) })).map(r => ({ ...r, sum: r.v.reduce((a, b) => a + b, 0) })), show = rows.slice(0, most), max = Math.max(...show.map(r => r.sum), 1);
    const wrap = html("c-plot c-bars", box), t = tip(wrap);
    for (const r of show) {
      const label = d.time ? clock(r.x, 864e5 * 3) : String(r.x), line = html("c-bar", wrap), n = html("n", line, label), tr = html("t", line); n.title = label;
      r.v.forEach((v, i) => { if (v > 0) { const b = html("b", tr); b.style.cssText = `width:${(v / max * 100).toFixed(2)}%;background:${d.list[i].c}`; } });
      html("v", line, nice(r.sum));
      line.addEventListener("pointermove", ev => { const q = wrap.getBoundingClientRect(); t.show(ev.clientX - q.left, ev.clientY - q.top + 14, label, d.list.map((l, i) => [l.name, nice(r.v[i]), l.c])); });
      line.addEventListener("pointerleave", t.hide);
    }
    if (rows.length > most) html("hint", box, `The first ${most} of ${rows.length}.`);
  }
  // Columns stand up when they follow time.
  function columns(box, d, H) {
    legend(box, d.list);
    const wrap = html("c-plot", box), W = Math.max(280, wrap.clientWidth || 600), L = 46, R = 8, T = 10, B = 26, svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": d.list.map(l => l.name).join(", ") }, wrap), t = tip(wrap);
    const sums = d.xs.map(x => d.list.reduce((a, l) => a + (l.m.get(x) || 0), 0)), tk = ticks(Math.max(...sums, 0)), top = tk[tk.length - 1], n = d.xs.length, w = (W - L - R) / n, bw = Math.max(1, Math.min(46, w - 2)), Y = v => T + (1 - v / top) * (H - T - B), span = d.time ? d.xs[n - 1] - d.xs[0] : 0;
    for (const v of tk) { el("line", { x1: L, x2: W - R, y1: Y(v), y2: Y(v), class: v ? "grid" : "base" }, svg); el("text", { x: L - 8, y: Y(v) + 4, "text-anchor": "end" }, svg, nice(v)); }
    d.xs.forEach((x, i) => {
      let y = 0; const cx = L + w * (i + .5), hit = el("g", {}, svg); el("rect", { x: L + w * i, y: T, width: w, height: H - T - B, fill: "transparent" }, hit);
      d.list.forEach(l => { const v = l.m.get(x) || 0; if (v <= 0) return; const h = Math.max(1, Y(y) - Y(y + v) - (y ? 2 : 0)); el("rect", { x: cx - bw / 2, y: Y(y + v), width: bw, height: h, rx: Math.min(4, bw / 3, h / 2), style: `fill:${l.c}` }, hit); y += v; });
      if (i % Math.ceil(n / Math.max(2, Math.floor((W - L) / 90))) === 0) el("text", { x: cx, y: H - 7, "text-anchor": "middle" }, svg, d.time ? clock(x, span) : cut(String(x), 12));
      hit.addEventListener("pointermove", ev => { const q = wrap.getBoundingClientRect(); t.show(ev.clientX - q.left, 8, d.time ? new Date(x).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : String(x), d.list.filter(l => l.m.get(x)).map(l => [l.name, nice(l.m.get(x)), l.c])); });
      hit.addEventListener("pointerleave", t.hide);
    });
  }
  function ring(box, d) {
    const l = d.list[0]; let parts = d.list.length > 1 && d.xs.length === 1 ? d.list.map(x => [x.name, x.m.get(d.xs[0]) || 0]) : d.xs.map(x => [d.time ? clock(x, 1e12) : String(x), l.m.get(x) || 0]);
    parts = parts.filter(p => p[1] > 0).sort((a, b) => b[1] - a[1]); const sum = parts.reduce((a, p) => a + p[1], 0); if (!sum) return none(box);
    if (parts.length > MAX) { const r = parts.slice(MAX - 1); parts = parts.slice(0, MAX - 1).concat([[`Other (${r.length})`, r.reduce((a, p) => a + p[1], 0), 1]]); }
    const wrap = html("c-ring", box), svg = el("svg", { viewBox: "0 0 120 120", role: "img", "aria-label": "Shares of " + nice(sum) }, wrap), C = 2 * Math.PI * 46; let a = 0;
    parts.forEach((p, i) => { const len = p[1] / sum * C, gap = parts.length > 1 ? 1.6 : 0; el("circle", { cx: 60, cy: 60, r: 46, fill: "none", "stroke-width": 20, "stroke-dasharray": `${Math.max(.5, len - gap)} ${C}`, "stroke-dashoffset": -a, transform: "rotate(-90 60 60)", style: `stroke:${p[2] ? color(99) : color(i)}` }, svg); a += len; });
    el("text", { x: 60, y: 66, "text-anchor": "middle", class: "mid" }, svg, nice(sum));
    const g = html("c-shares", wrap); parts.forEach((p, i) => { const r = html("", g); const n = html("n", r, p[0]); n.style.setProperty("--c", p[2] ? color(99) : color(i)); n.title = p[0]; html("v", r, nice(p[1])); html("p", r, Math.round(p[1] / sum * 100) + "%"); });
  }
  const none = box => { html("empty", box, "There are no numbers to draw in this answer. End the search with something like: summarize count() by Computer"); };
  const KIND = { timechart: "line", linechart: "line", scatterchart: "line", areachart: "area", stackedareachart: "area", barchart: "bar", columnchart: "column", piechart: "pie", card: "number", table: "table" };

  return {
    kind: k => KIND[k] || k,
    guess: res => { const d = shape(res); return !d ? "table" : res.rows.length === 1 && res.cols.length <= 2 && !d.time ? "number" : d.time ? "line" : "bar"; },
    // draw returns false when the answer can only be shown as a table
    draw(box, res, kind, o = {}) {
      box.replaceChildren();
      const d = kind === "table" ? null : shape(res);
      if (kind === "table") return false;
      if (!d) { if (res.rows.length) none(box); else html("empty", box, "Nothing found"); return true; }
      if (kind === "number") { const c = res.cols.findIndex(x => num(x.type)); const e = html("c-big", box, nice(res.rows[0][c]) || "0"); if (res.rows.length > 1) html("hint", box, `The first of ${res.rows.length} rows`); e.title = res.cols[c].name; }
      else if (kind === "line" || kind === "area") lines(box, d, o.height || 260, kind === "area");
      else if (kind === "column" || (kind === "bar" && d.time)) columns(box, d, o.height || 260);
      else if (kind === "pie") ring(box, d);
      else bars(box, d, o.most || 25);
      return true;
    }
  };
})();
