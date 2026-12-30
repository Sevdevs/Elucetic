/* Elucetic Home's view in the Daylight setup: a sky that fits the hour, hills, and the Wing as the sun coming up
 * behind them. The opening plays once each time Elucetic starts: the night gives way to the
 * hour it is now. After that nothing moves, so the page costs no power while it is open. */
const Scene = (() => {
  "use strict";
  const FE = ["M17.0 88.5L16.8 84.3L16.8 80.1L16.8 75.9L16.8 71.8L17.0 67.7L17.2 63.6L17.5 59.5L17.9 55.4L18.3 51.4L18.8 47.4L19.3 43.3L19.9 39.3L20.6 35.3L21.4 31.3A7.5 7.5 0 0 0 6.6 28.7L6.0 33.2L5.6 37.6L5.3 42.0L5.2 46.4L5.1 50.8L5.2 55.1L5.5 59.5L5.9 63.9L6.4 68.2L7.1 72.5L7.9 76.8L8.8 81.1L9.9 85.3L11.0 89.5A3.0 3.0 0 0 0 17.0 88.5Z", "M27.0 91.7L29.0 86.1L31.0 80.5L33.1 75.0L35.3 69.6L37.6 64.2L40.0 58.9L42.4 53.6L45.0 48.4L47.7 43.2L50.4 38.1L53.3 33.1L56.2 28.0L59.2 23.1L62.3 18.2A8.2 8.2 0 0 0 48.1 9.9L45.3 15.3L42.6 20.9L40.1 26.4L37.7 32.0L35.4 37.7L33.3 43.4L31.3 49.1L29.5 54.9L27.7 60.7L26.2 66.5L24.7 72.4L23.4 78.3L22.2 84.3L21.2 90.3A3.0 3.0 0 0 0 27.0 91.7Z", "M35.2 98.3L39.3 93.4L43.5 88.5L47.8 83.8L52.2 79.2L56.7 74.7L61.2 70.3L65.8 65.9L70.5 61.7L75.3 57.6L80.1 53.6L85.1 49.7L90.1 45.9L95.2 42.2L100.4 38.6A8.5 8.5 0 0 0 90.1 25.1L85.1 29.4L80.1 33.9L75.3 38.4L70.6 43.1L66.0 47.8L61.5 52.7L57.2 57.6L53.0 62.6L48.9 67.8L44.9 73.0L41.1 78.3L37.4 83.8L33.8 89.3L30.3 94.9A3.0 3.0 0 0 0 35.2 98.3Z", "M40.2 107.0L45.1 104.3L50.1 101.6L55.1 99.1L60.1 96.7L65.1 94.4L70.2 92.2L75.3 90.2L80.5 88.2L85.7 86.4L90.9 84.8L96.2 83.2L101.5 81.7L106.8 80.4L112.2 79.2A8.2 8.2 0 0 0 107.9 63.2L102.3 65.1L96.8 67.1L91.3 69.3L85.9 71.5L80.6 74.0L75.4 76.6L70.3 79.3L65.2 82.1L60.2 85.1L55.4 88.3L50.6 91.5L45.9 94.9L41.3 98.5L36.7 102.1A3.0 3.0 0 0 0 40.2 107.0Z", "M41.7 117.0L45.9 116.4L50.1 116.0L54.2 115.6L58.3 115.3L62.4 115.2L66.5 115.1L70.6 115.1L74.6 115.1L78.7 115.3L82.7 115.6L86.7 115.9L90.7 116.3L94.8 116.8L98.8 117.4A7.5 7.5 0 0 0 100.8 102.6L96.3 102.2L91.8 101.9L87.4 101.8L82.9 101.9L78.5 102.1L74.1 102.5L69.7 103.1L65.4 103.8L61.1 104.6L56.8 105.7L52.6 106.8L48.4 108.1L44.2 109.6L40.1 111.2A3.0 3.0 0 0 0 41.7 117.0Z"];
  const PH = {
    dawn: { sky: ["#234470", "#6375a6", "#eab0a0", "#ffdca6"], hill: ["#7787a6", "#48637f", "#1f3b52"], sun: ["#fffbe8", "#ffc26b", "#ff8a4d"], glow: "#ffcf8a", y: .80, s: .95, stars: .12 },
    day: { sky: ["#69bfe0", "#a9dcea", "#dcf1f0", "#fff4d2"], hill: ["#a3cfcf", "#5f9fa7", "#28697a"], sun: ["#ffffff", "#ffeaa0", "#ffc64f"], glow: "#fff0b8", y: .70, s: 1, stars: 0 },
    dusk: { sky: ["#1b2750", "#64487d", "#dd7768", "#ffb56e"], hill: ["#5d4672", "#382f59", "#191a39"], sun: ["#fff0cf", "#ff9a5f", "#e64f5a"], glow: "#ff9d64", y: .86, s: .95, stars: .25 },
    night: { sky: ["#040b16", "#0a1b2d", "#123347", "#1c4a5b"], hill: ["#17394a", "#0d2633", "#06141d"], sun: ["#f4fbff", "#a9cfe0", "#5f8ea6"], glow: "#7fb3c8", y: .76, s: .9, stars: 1 },
    gold: { sky: ["#000000", "#070502", "#171006", "#33240c"], hill: ["#241a0a", "#130d05", "#050402"], sun: ["#fff0c4", "#e9c167", "#a06d18"], glow: "#b98a2e", y: .74, s: 1.02, stars: .35 },
    ops: { sky: ["#070a0e", "#0c131b", "#12202c", "#1c3444"], hill: ["#182633", "#101a24", "#0a1017"], sun: ["#e8f6ff", "#69c3ff", "#24618c"], glow: "#3f86b5", y: .76, s: .95, stars: .7 },
    fluent: { sky: ["#0a1118", "#0f2030", "#16395a", "#1f6fa8"], hill: ["#17334a", "#102435", "#0a1722"], sun: ["#f2fbff", "#60cdff", "#1f78b4"], glow: "#3a96dd", y: .76, s: .95, stars: .6 },
    fluentlight: { sky: ["#a9d1f2", "#c9e2f6", "#e6f2fb", "#fff4dc"], hill: ["#b5d3ea", "#86b3d8", "#5a8fbe"], sun: ["#ffffff", "#ffe3a3", "#f5b04d"], glow: "#ffe9bd", y: .72, s: 1, stars: 0 },
    violet: { sky: ["#0b0914", "#171033", "#2a1a5e", "#5a3aa8"], hill: ["#2f2358", "#1e1739", "#110d22"], sun: ["#f6f0ff", "#bda8ff", "#6d4aff"], glow: "#7d5fff", y: .76, s: .95, stars: .8 },
    violetlight: { sky: ["#cfc6f7", "#e0daf9", "#efeafd", "#fff3ea"], hill: ["#cfc6ec", "#a99bdb", "#7c69c2"], sun: ["#ffffff", "#e2d6ff", "#a78bff"], glow: "#e3d9ff", y: .72, s: 1, stars: 0 },
    portal: { sky: ["#c9dbef", "#dde8f4", "#eef3f9", "#fff6e2"], hill: ["#c2d3e6", "#9db6d2", "#6f90b5"], sun: ["#ffffff", "#ffdf9e", "#f2a33a"], glow: "#ffe9bd", y: .72, s: 1, stars: 0 },
    graphite: { sky: ["#0b0c0e", "#121416", "#1a1d20", "#282d31"], hill: ["#24282c", "#191c1f", "#101214"], sun: ["#ffffff", "#c9d3dc", "#6b7884"], glow: "#7d8993", y: .76, s: .95, stars: .45 },
    contrast: { sky: ["#000000", "#000000", "#000000", "#000000"], hill: ["#000000", "#000000", "#000000"], sun: ["#ffe500", "#ffe500", "#ffe500"], glow: "#000000", y: .84, s: .9, stars: 0 }
  };
  // Which sky: the theme, which may follow the hour.
  const now = () => document.documentElement.dataset.skin in PH ? document.documentElement.dataset.skin : "ops";
  const greeting = () => { const h = new Date().getHours(); return h >= 5 && h < 12 ? "Good morning" : h >= 12 && h < 18 ? "Good afternoon" : h >= 18 && h < 23 ? "Good evening" : "Working late"; };
  const rgb = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16)), L = (a, b, k) => a + (b - a) * k;
  const mix = (a, b, k) => { a = rgb(a); b = rgb(b); return "#" + a.map((v, i) => Math.round(L(v, b[i], k)).toString(16).padStart(2, "0")).join(""); };
  function blend(A, B, k) { const o = { glow: mix(A.glow, B.glow, k) }; for (const q of ["sky", "hill", "sun"]) o[q] = A[q].map((c, i) => mix(c, B[q][i], k)); for (const q of ["y", "s", "stars"]) o[q] = L(A[q], B[q], k); return o; }
  let seed = 9; const R = () => (seed = seed * 16807 % 2147483647) / 2147483647, STARS = Array.from({ length: 170 }, () => [R(), R() * .62, R()]);
  const C = x => x < 0 ? 0 : x > 1 ? 1 : x, part = (t, a, b) => C((t - a) / (b - a)), out = x => 1 - (1 - x) ** 3, both = x => x < .5 ? 4 * x ** 3 : 1 - (-2 * x + 2) ** 3 / 2, back = x => 1 + 2.1 * (x - 1) ** 3 + 1.1 * (x - 1) ** 2;
  const FOLD = [40, 20, 0, -20, -40];
  function hills(W, H, i) { const b = [.70, .775, .86][i] * H, am = [.055, .05, .035][i] * H, f = [1.7, 2.3, 1.3][i], p = [.5, 2.1, 4.2][i]; let d = `M0 ${H}`; for (let x = 0; x <= W + 20; x += 20) { const u = x / W; d += `L${x} ${(b - am * Math.sin(u * Math.PI * f + p) - am * .45 * Math.sin(u * Math.PI * f * 2.3 + p * 1.7)).toFixed(1)}`; } return d + `L${W + 20} ${H}Z`; }

  function paint(S, open, rise, fine) {
    const W = innerWidth, H = innerHeight, cv = document.getElementById("sky"), d = fine === true ? Math.min(2, devicePixelRatio || 1) : fine ? 1 : .6, g = cv.getContext("2d", { willReadFrequently: true });
    cv.width = Math.round(W * d); cv.height = Math.round(H * d); g.scale(d, d);
    let q = g.createLinearGradient(0, 0, 0, H * .9); S.sky.forEach((c, i) => q.addColorStop([0, .36, .68, .92][i], c)); g.fillStyle = q; g.fillRect(0, 0, W, H);
    const X = (W < 900 ? .8 : .745) * W, Y = (S.y + (1 - rise) * .32) * H, h = rgb(S.glow);
    for (const s of STARS) { g.fillStyle = `rgba(255,255,255,${S.stars * .9 * (.25 + .7 * s[2]) * (1 - s[1])})`; g.beginPath(); g.arc(s[0] * W, s[1] * H, .6 + s[2] * 1.3, 0, 7); g.fill(); }
    q = g.createRadialGradient(X, Y, 0, X, Y, W * .62); q.addColorStop(0, `rgba(${h},${.95 * rise})`); q.addColorStop(.18, `rgba(${h},${.55 * rise})`); q.addColorStop(.5, `rgba(${h},${.16 * rise})`); q.addColorStop(1, `rgba(${h},0)`); g.fillStyle = q; g.fillRect(0, 0, W, H);
    if (fine === true) { // a little noise, or the sky shows bands
      const im = g.getImageData(0, 0, cv.width, cv.height), D = im.data; let z = 1234567;
      for (let i = 0; i < D.length; i += 4) { z = (z * 1103515245 + 12345) & 0x7fffffff; const n = ((z >> 16) & 3) - 1.5; D[i] += n; D[i + 1] += n; D[i + 2] += n; }
      g.putImageData(im, 0, 0);
    }
    const k = S.s * H * .0083, wing = FE.map((f, i) => { const o = back(C(open * 1.45 - Math.abs(i - 2) * .16)), op = C(open * 3 - Math.abs(i - 2) * .4); return `<g transform="rotate(${(1 - o) * FOLD[i]} 30 104) translate(30 104) scale(${L(.35, 1, o)}) translate(-30 -104)" opacity="${op}"><path d="${f}" fill="url(#sg)"/><path d="${f}" fill="none" stroke="#fff" stroke-opacity=".5" stroke-width=".5"/></g>`; }).join("");
    const at = `translate(${X} ${Y}) rotate(-41) scale(${k}) translate(-30 -104)`, art = document.getElementById("art"); art.setAttribute("viewBox", `0 0 ${W} ${H}`);
    art.innerHTML = `<defs><radialGradient id="sg" gradientUnits="userSpaceOnUse" cx="30" cy="104" r="108"><stop offset="0" stop-color="${S.sun[0]}"/><stop offset=".45" stop-color="${S.sun[1]}"/><stop offset="1" stop-color="${S.sun[2]}"/></radialGradient>${[0, 1, 2].map(i => `<linearGradient id="h${i}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${mix(S.hill[i], S.glow, [.34, .16, .05][i] * rise)}"/><stop offset=".7" stop-color="${S.hill[i]}"/></linearGradient>`).join("")}<filter id="bl" x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="${H * .03}"/></filter></defs>
      ${fine ? `<g class="rays"><g filter="url(#bl)" opacity=".55"><g transform="${at}">${wing}</g></g></g>` : ""}<g class="rays"><g transform="${at}">${wing}</g></g>${[0, 1, 2].map(i => `<path d="${hills(W, H, i)}" fill="url(#h${i})"/>`).join("")}`;
  }
  let playing = false, shown = "", last = null, turn = 0;
  function still() { if (playing || !document.getElementById("art")) return; const p = now(), key = [p, innerWidth, innerHeight, devicePixelRatio].join(); if (key === shown) return; shown = key; document.documentElement.dataset.sky = p;
    const A = last, B = PH[p], mine = ++turn; last = B;
    if (!A || A === B || !document.documentElement.classList.contains("blending")) return paint(B, 1, 1, true);
    let t0 = 0; const step = ms => { // one time of day turns into the next: the sun moves and the sky changes along with the page
      if (mine !== turn || playing || !document.getElementById("art")) return;
      t0 = t0 || ms; const k = C((ms - t0) / 900); if (k === 1) { last = B; return paint(B, 1, 1, true); }
      last = blend(A, B, k * k * (3 - 2 * k)); paint(last, 1, 1, 1); requestAnimationFrame(step);
    };
    requestAnimationFrame(step); }

  function play(done) {
    const p = now(), S = PH[p], root = document.documentElement, name = document.getElementById("opening"), END = 4700; let t0 = 0, over = false;
    playing = true; root.dataset.sky = p; root.classList.add("opening");
    const stop = () => { if (over) return; over = true; playing = false; root.classList.remove("opening", "rising"); name.style.opacity = 0; removeEventListener("pointerdown", stop, true); removeEventListener("keydown", stop, true); still(); done(); };
    addEventListener("pointerdown", stop, true); addEventListener("keydown", stop, true); setTimeout(stop, 9000); // whatever happens, the page appears
    const frame = ms => {
      if (over) return; if (!document.getElementById("art")) return stop(); // somebody went to another page
      t0 = t0 || ms; const t = (ms - t0) / 1000;
      if (ms - t0 >= END) return stop();
      const own = !["dawn", "day", "dusk"].includes(p), dark = own ? S : PH.night, mid = own ? S : blend(dark, PH.dawn, both(part(t, .3, 2)));
      if (t < 4 || fr.last !== 1) { paint(blend(mid, S, both(part(t, 2.1, 3.7))), part(t, .7, 2.5), out(part(t, .5, 2.6)), false); fr.last = t >= 4 ? 1 : 0; }
      const up = out(part(t, 1.1, 1.9)), gone = both(part(t, 2.75, 3.35)); name.style.opacity = up * (1 - gone); name.style.transform = `translateY(${(1 - up) * 40 - gone * 40}px)`;
      if (t > 3.2) root.classList.add("rising");
      requestAnimationFrame(frame);
    };
    const fr = { last: 0 };
    requestAnimationFrame(frame);
  }
  let wait; addEventListener("resize", () => { clearTimeout(wait); wait = setTimeout(still, 150); });
  addEventListener("elucetic-v3-look", still); addEventListener("elucetic-part", still); setInterval(still, 60000); document.addEventListener("visibilitychange", () => { if (!document.hidden) still(); });
  return { still, play, greeting, fresh() { shown = ""; last = null; still(); } };
})();
