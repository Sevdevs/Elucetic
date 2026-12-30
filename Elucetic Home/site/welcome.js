/* Elucetic Home's view in the Original setup: light that drifts and breathes in the colours of the theme, and small stars
 * rising through it. It is drawn live at the screen's own resolution. It moves in the dark themes only; a light theme has a
 * still glow, high contrast has nothing, and a PC without WebGL 2 keeps the page's own background. With less movement asked
 * for in Windows it stands still. It rests while the page is hidden. Welcome.play is the opening: the Wing unfolds, a glint
 * runs along its feathers, and it flies to its place at the top while the page appears. A click or a key skips it. */
var Welcome = (function () {
  "use strict";
  var root = document.documentElement, TAU = Math.PI * 2, LOOP = 16, FRAME = 1000 / 30; // seconds; ms
  var still = matchMedia("(prefers-reduced-motion: reduce)"), P = null, busy = null;
  // A gradient this wide and this dark has fewer shades than the screen has room for, so its steps would show as rings.
  // The graphics card works the light out exactly, and noise of one shade at most spreads every step.
  var FRAG = "#version 300 es\nprecision highp float; precision highp int; out vec4 o;" +
    "uniform vec2 size; uniform vec3 top, bottom; uniform vec4 place[5], light[5]; uniform uint seed;" +
    "uvec3 noise(uvec3 v){v=v*1664525u+1013904223u;v.x+=v.y*v.z;v.y+=v.z*v.x;v.z+=v.x*v.y;v^=v>>16u;v.x+=v.y*v.z;v.y+=v.z*v.x;v.z+=v.x*v.y;return v;}" +
    "void main(){ vec2 p=vec2(gl_FragCoord.x,size.y-gl_FragCoord.y); vec3 c=mix(top,bottom,p.y/size.y);" +
    " for(int i=0;i<5;i++){ float q=1.-min(1.,length((p-place[i].xy)/max(place[i].zw,1.))); c=mix(c,light[i].rgb,light[i].a*q*q*(3.-2.*q)); }" +
    " vec3 a=vec3(noise(uvec3(gl_FragCoord.xy,seed)))/4294967295., b=vec3(noise(uvec3(gl_FragCoord.xy,seed+7919u)))/4294967295.;" +
    " o=vec4(c+(a+b-1.)/255.,1.); }";

  // Returns draw(width, height, top, bottom, lights, seed), or null without WebGL 2.
  // Colours are [r, g, b] from 0 to 255; a light is [x, y, radius x, radius y, colour, strength], in pixels.
  var glow = function (canvas) {
    var g = canvas.getContext("webgl2", { alpha: false, antialias: false, depth: false, powerPreference: "low-power" });
    if (!g) return null;
    var prog = g.createProgram();
    [[g.VERTEX_SHADER, "#version 300 es\nvoid main(){gl_Position=vec4(vec2(gl_VertexID%2*4-1,gl_VertexID/2*4-1),0,1);}"], [g.FRAGMENT_SHADER, FRAG]].forEach(function (s) {
      var sh = g.createShader(s[0]); g.shaderSource(sh, s[1]); g.compileShader(sh); g.attachShader(prog, sh);
    });
    g.linkProgram(prog);
    if (!g.getProgramParameter(prog, g.LINK_STATUS)) return null;
    g.useProgram(prog); g.disable(g.DITHER);
    var at = {}; ["size", "top", "bottom", "place", "light", "seed"].forEach(function (n) { at[n] = g.getUniformLocation(prog, n); });
    return function (w, h, top, bottom, lights, seed) {
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
      var place = new Float32Array(20), light = new Float32Array(20);
      lights.forEach(function (l, i) { place.set(l.slice(0, 4), i * 4); light.set([l[4][0] / 255, l[4][1] / 255, l[4][2] / 255, l[5]], i * 4); });
      g.viewport(0, 0, w, h); g.uniform2f(at.size, w, h); g.uniform1ui(at.seed, seed || 0);
      g.uniform3f(at.top, top[0] / 255, top[1] / 255, top[2] / 255); g.uniform3f(at.bottom, bottom[0] / 255, bottom[1] / 255, bottom[2] / 255);
      g.uniform4fv(at.place, place); g.uniform4fv(at.light, light);
      g.drawArrays(g.TRIANGLES, 0, 3);
    };
  };

  /* ---- the colours, taken from the theme ---- */
  var probe = document.createElement("canvas"); probe.width = probe.height = 1; probe = probe.getContext("2d", { willReadFrequently: true });
  function read(name) { probe.clearRect(0, 0, 1, 1); probe.fillStyle = "#000"; probe.fillStyle = getComputedStyle(root).getPropertyValue(name).trim(); probe.fillRect(0, 0, 1, 1); return [].slice.call(probe.getImageData(0, 0, 1, 1).data, 0, 3); }
  function toward(a, b, k) { return a.map(function (v, i) { return Math.round(v + (b[i] - v) * k); }); }
  function lum(c) { return c.map(function (v, i) { return Math.pow(v / 255, 2.2) * [.2126, .7152, .0722][i]; }).reduce(function (a, b) { return a + b; }); }
  function palette() {
    var p = read("--primary"), bg = read("--bg"), W = [255, 255, 255], K = [0, 0, 0], own = /^violet/.test(root.dataset.skin) && root.dataset.accent === "own";
    P = { light: root.dataset.theme === "light", none: root.dataset.skin === "contrast", bg: bg, on: read("--on-primary"), tint: own ? [98, 64, 255] : p };
    if (own) { P.dark = [[10, 8, 20], [6, 5, 11]]; P.lights = [[104, 72, 226], [66, 48, 215], [92, 40, 180], [20, 110, 150]]; P.star = "200,188,255"; P.wing = [[189, 168, 255], [143, 110, 255], [92, 54, 242]]; return; }
    // never so bright that words in front of it are hard to read
    var c = p, k = Math.pow(Math.min(1, .085 / Math.max(.001, lum(p))), 1 / 2.2); c = c.map(function (v) { return Math.round(v * k); });
    P.dark = P.light ? [toward(K, c, .16), toward(K, c, .08)] : [toward(bg, K, .1), toward(bg, K, .4)]; P.lights = [c, toward(c, bg, .25), toward(c, read("--need"), .12), toward(c, read("--line-2"), .3)];
    P.star = toward(p, W, .6).join(","); P.wing = [toward(p, W, .5), p, toward(p, K, .22)];
  }

  /* ---- the sky ---- */
  // x, y, radius x, radius y (parts of the window), strength, phase
  var LIGHTS = [[0.50, 0.46, 0.42, 0.66, 0.52, 0], [0.80, 0.16, 0.49, 0.52, 0.30, 1.7], [0.16, 0.84, 0.51, 0.52, 0.24, 3.1], [0.68, 0.94, 0.38, 0.38, 0.12, 4.4]];
  var box, light, stars, draw, A, last = 0, running = false, motes = [];
  for (var i = 0; i < 90; i++) motes.push({ x: Math.random(), y: Math.random(), z: Math.pow(Math.random(), 2.2), p: Math.random(), n: 1 + (i % 2) });
  function paint(t, seed) {
    var d = window.devicePixelRatio || 1, r = box.getBoundingClientRect(), W = Math.round(r.width * d), H = Math.round(r.height * d);
    if (!W || !H) return;
    if (stars.width !== W || stars.height !== H) { stars.width = W; stars.height = H; }
    A.clearRect(0, 0, W, H); box.style.visibility = P.none ? "hidden" : "";
    if (P.none) return;
    if (P.light) { draw(W, H, P.bg, P.bg, [[W * .5, H * .52, 770 * d, 490 * d, P.tint, .16], [W * .8, H * .1, 490 * d, 350 * d, P.tint, .06]], 0); return; }
    var s = t * TAU / LOOP;
    draw(W, H, P.dark[0], P.dark[1], LIGHTS.map(function (l, i) { return [(l[0] + 0.045 * Math.sin(s + l[5])) * W, (l[1] + 0.045 * Math.cos(s + l[5])) * H, l[2] * W, l[3] * H, P.lights[i], l[4] * (1 + 0.1 * Math.sin(2 * s + l[5]))]; }), seed);
    motes.forEach(function (m) {
      var l = (m.p + m.n * t / (LOOP * 2)) % 1, a = Math.sin(Math.PI * l) * (0.25 + 0.6 * m.z), x = (m.x + 0.012 * Math.sin(TAU * l + m.p * 9)) * W, y = (m.y * 1.1 - 0.1 * l) * H, r = (0.7 + 1.5 * m.z) * Math.max(H / 1080, d * 0.7);
      A.fillStyle = "rgba(" + P.star + "," + (a * 0.22).toFixed(3) + ")"; A.beginPath(); A.arc(x, y, r * 2.4, 0, TAU); A.fill();
      A.fillStyle = "rgba(" + P.star + "," + a.toFixed(3) + ")"; A.beginPath(); A.arc(x, y, r, 0, TAU); A.fill();
    });
  }
  function step(ts) {
    if (!box || !box.isConnected) { running = false; return; }
    requestAnimationFrame(step);
    var blending = root.classList.contains("blending"); if (blending) palette();
    if (busy && !root.classList.contains("intro-out") || ts - last < FRAME - 4 || (P.light || P.none || still.matches) && !blending) return;
    last = ts; paint(ts / 1000, Math.floor(ts / FRAME));
  }
  function make() {
    box = document.createElement("div"); box.className = "osky"; box.setAttribute("aria-hidden", "true");
    light = box.appendChild(document.createElement("canvas")); stars = box.appendChild(document.createElement("canvas")); A = stars.getContext("2d");
    try { draw = glow(light); } catch (e) { draw = null; }
    light.addEventListener("webglcontextlost", function () { var at = box.parentNode; box.remove(); box = null; if (at) setTimeout(function () { if (at.isConnected) sky(at); }, 1000); }, { once: true }); // a graphics driver update, for example
  }
  // Puts the sky behind what is in el. There is one sky, which moves along when the page is written anew.
  function sky(el) {
    palette(); if (!box) make(); if (!draw || !A) return;
    el.prepend(box); paint(performance.now() / 1000, 0);
    if (!running) { running = true; requestAnimationFrame(step); }
  }
  function again() { if (box && box.isConnected) { palette(); paint(performance.now() / 1000, 0); } }
  addEventListener("elucetic-v3-look", again); addEventListener("resize", again);

  /* ---- the opening ---- */
  function play() {
    if (busy) return;
    palette(); root.classList.add("intro");
    var UNFOLD = 0.25, GLINT = 1.35, FLY = 2.55, LAND = 3.45, END = 3.75; // seconds
    var TAU = Math.PI * 2, HUB = [30, 104];
    var FOLDED = [50, 24, 0, -22, -45]; // degrees that close each feather onto the middle one
    var mark = document.querySelector("#orig .om"), markSvg = mark.querySelector("svg"), word = document.querySelector("#orig .ow");
    var feathers = [].map.call(markSvg.querySelectorAll("path"), function (p) { return new Path2D(p.getAttribute("d")); });

    function el(tag, css, parent) { var e = document.createElement(tag); e.style.cssText = css; parent.appendChild(e); return e; }
    var box = el("div", "position:fixed;inset:0;z-index:60;overflow:hidden;cursor:pointer", document.body);
    box.setAttribute("aria-hidden", "true");
    var full = "position:absolute;inset:0;width:100%;height:100%;";
    var skyCanvas = el("canvas", full + "background:#0b0914", box), air = el("canvas", full, box);
    var name = el("div", "position:absolute;left:0;top:0;transform-origin:0 0;white-space:nowrap;opacity:0", box);
    "Elucetic".split("").forEach(function (ch) { el("span", "display:inline-block", name).textContent = ch; });
    var cs = getComputedStyle(word);
    name.style.font = cs.font; name.style.letterSpacing = cs.letterSpacing; name.style.lineHeight = cs.lineHeight;
    var halo = document.createElement("canvas"); halo.width = halo.height = 220;
    var sky = (glow(skyCanvas)) || function () {}; // without WebGL 2, the plain gradient
    var A = air.getContext("2d"), G = halo.getContext("2d");

    var sparks = [];
    for (var i = 0; i < 70; i++) sparks.push({ a: -1.75 + Math.random() * 1.95, r: 0.25 + Math.random() * 1.15, z: 0.35 + Math.random(), d: Math.random() * 0.7, w: Math.random() * TAU });
    var motes = [];
    for (i = 0; i < 60; i++) motes.push({ x: Math.random(), y: Math.random(), z: Math.pow(Math.random(), 1.7), p: Math.random() });

    function clamp(x) { return x < 0 ? 0 : x > 1 ? 1 : x; }
    function part(t, a, b) { return clamp((t - a) / (b - a)); }
    function mix(a, b, k) { return a + (b - a) * k; }
    function inOut(x) { return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }
    function out(x) { return 1 - Math.pow(1 - x, 3); }
    function back(x) { var c = 1.25; return 1 + (c + 1) * Math.pow(x - 1, 3) + c * Math.pow(x - 1, 2); }

    // The Wing in its own units (viewBox -2 0 122 122). It turns from violet to the header's white as it lands.
    function wing(c, t, fly, glint) {
      var calm = 1 - fly, white = part(fly, 0.94, 1);
      feathers.forEach(function (f, i) {
        var k = part(t, UNFOLD + i * 0.09, UNFOLD + 0.95 + i * 0.09), open = k ? back(k) : 0;
        if (!k) return;
        var sway = (1.9 * Math.sin(t * 1.9 - i * 0.62)) * calm * part(t, 0.9, 1.8);
        var size = mix(0.12, 1, out(k));
        c.save();
        c.globalAlpha *= part(k, 0, 0.35);
        c.translate(HUB[0], HUB[1]); c.rotate(((1 - open) * FOLDED[i] + sway) * Math.PI / 180); c.scale(size, size); c.translate(-HUB[0], -HUB[1]);
        var g = c.createLinearGradient(8, 8, 104, 122), w = function (r, gr, b) { return "rgb(" + [mix(r, P.on[0], white), mix(gr, P.on[1], white), mix(b, P.on[2], white)].map(Math.round) + ")"; };
        g.addColorStop(0, w.apply(null, P.wing[0])); g.addColorStop(0.45, w.apply(null, P.wing[1])); g.addColorStop(1, w.apply(null, P.wing[2]));
        c.fillStyle = g; c.fill(f);
        var q = part(t, GLINT + i * 0.07, GLINT + 0.75 + i * 0.07);
        if (glint && q > 0 && q < 1) {
          var at = mix(-0.2, 1.2, q), l = c.createRadialGradient(HUB[0], HUB[1], 0, HUB[0], HUB[1], 130);
          [[-0.2, 0], [-0.08, 0.35], [0, 0.95], [0.05, 0.45], [0.13, 0]].forEach(function (s) {
            var o = at + s[0]; l.addColorStop(clamp(o), "rgba(250,246,255," + (o < 0 || o > 1 ? 0 : s[1]) + ")");
          });
          c.fillStyle = l; c.fill(f);
        }
        c.restore();
      });
    }

    function drawSky(t, W, H) {
      var up = out(part(t, 0, 1.3)), burst = 0.35 * Math.sin(Math.PI * part(t, 0.5, 1.7));
      sky(W, H, P.dark[0], P.dark[1], [[0.5, 0.48, 0.36, 0.5, P.lights[0], 0.42 * up * (1 + burst), 0], [0.8, 0.16, 0.36, 0.38, P.lights[1], 0.28 * up, 1.7],
        [0.16, 0.84, 0.38, 0.38, P.lights[2], 0.25 * up, 3.1], [0.68, 0.92, 0.28, 0.28, P.lights[3], 0.10 * up, 4.4]].map(function (o) {
        return [(o[0] + 0.04 * Math.sin(t * 0.7 + o[6])) * W, (o[1] + 0.04 * Math.cos(t * 0.7 + o[6])) * H, o[2] * W * 1.35, o[3] * H * 1.35, o[4], o[5]];
      }), Math.floor(t * 60));
    }
    function drawMotes(t, W, H, show) {
      var up = out(part(t, 0, 1.3)) * show;
      A.globalCompositeOperation = "lighter";
      motes.forEach(function (m) {
        var l = (m.p + t / 9) % 1, a = Math.sin(Math.PI * l) * (0.15 + 0.5 * m.z) * up;
        A.fillStyle = "rgba(" + P.star + "," + a.toFixed(3) + ")"; A.beginPath();
        A.arc((m.x + 0.015 * Math.sin(TAU * l + m.p * 9)) * W, (m.y * 1.1 - 0.12 * l) * H, (0.7 + 1.6 * m.z) * H / 1080, 0, TAU); A.fill();
      });
      A.globalCompositeOperation = "source-over";
    }

    function draw(t) {
      var vw = box.clientWidth, vh = box.clientHeight, d = Math.min(window.devicePixelRatio || 1, 2), W = Math.round(vw * d), H = Math.round(vh * d);
      if (air.width !== W || air.height !== H) { air.width = W; air.height = H; }
      var fly = inOut(part(t, FLY, LAND)), leave = part(t, FLY + 0.1, LAND);
      if (leave < 1) drawSky(t, W, H);
      skyCanvas.style.opacity = 1 - inOut(leave);

      // From the middle of the screen to the logo in the header, on a slight curve.
      var m = markSvg.getBoundingClientRect(), big = Math.min(vh * 0.4, vw * 0.4, 420);
      var size = big * Math.pow(m.width / big, fly), x = mix(vw / 2, m.left + m.width / 2, fly);
      var y = mix(vh * 0.43, m.top + m.height / 2, fly) - Math.sin(Math.PI * fly) * vh * 0.05, k = size / 122;
      A.setTransform(1, 0, 0, 1, 0, 0); A.clearRect(0, 0, W, H);
      if (leave < 1) drawMotes(t, W, H, 1 - inOut(leave));
      var shine = (1 - fly) * part(t, UNFOLD, 1.2) * (1 + 0.45 * Math.sin(Math.PI * part(t, GLINT, GLINT + 1)));
      if (shine > 0.01) {
        G.setTransform(1, 0, 0, 1, 0, 0); G.clearRect(0, 0, 220, 220);
        G.filter = "blur(14px)"; G.setTransform(0.9, 0, 0, 0.9, 110 - 59 * 0.9, 110 - 61 * 0.9); wing(G, t, 0, false); G.filter = "none";
        var gs = size * 2;
        A.setTransform(d, 0, 0, d, 0, 0); A.globalCompositeOperation = "lighter"; A.globalAlpha = Math.min(1, 0.62 * shine);
        A.drawImage(halo, x - gs / 2, y - gs / 2, gs, gs); A.globalAlpha = 1;
        sparks.forEach(function (s) { // thrown off the feathers as they open
          var q = part(t, UNFOLD + 0.2 + s.d * 0.6, UNFOLD + 1.7 + s.d * 0.6); if (!q || q === 1) return;
          var r = out(q) * s.r * size * 0.95 + size * 0.1, px = x - 29 * k + Math.cos(s.a) * r, py = y + 43 * k + Math.sin(s.a) * r + 6 * Math.sin(q * 4 + s.w);
          A.fillStyle = "rgba(" + P.star + "," + (Math.sin(Math.PI * Math.sqrt(q)) * 0.8 * (1 - fly)).toFixed(3) + ")";
          A.beginPath(); A.arc(px, py, s.z * size / 300, 0, TAU); A.fill();
        });
        A.globalCompositeOperation = "source-over";
      }
      A.setTransform(d * k, 0, 0, d * k, d * (x - 59 * k), d * (y - 61 * k)); wing(A, t, fly, true);

      // The name: letters rise one by one, then it shrinks into the header beside the Wing.
      var to = word.getBoundingClientRect(), z = mix(Math.min(2.5, vw * 0.5 / to.width), 1, fly);
      name.style.opacity = 1;
      name.style.color = "color-mix(in srgb, #f3f1fb " + Math.round(100 * (1 - fly)) + "%, " + getComputedStyle(root).getPropertyValue("--text") + ")";
      name.style.transform = "translate(" + (mix(vw / 2 - to.width * z / 2, to.left, fly)) + "px," + (mix(vh * 0.43 + big * 0.62, to.top, fly) - Math.sin(Math.PI * fly) * vh * 0.05) + "px) scale(" + z + ")";
      [].forEach.call(name.children, function (c, i) {
        var q = out(part(t, 1.0 + i * 0.045, 1.55 + i * 0.045)); c.style.opacity = q; c.style.transform = q < 1 ? "translateY(" + (1 - q) * 14 + "px)" : "none";
      });
      if (t >= FLY + 0.5) root.classList.add("intro-out");
      if (t >= LAND) root.classList.add("intro-landed");
    }
    var t0 = 0, skip = 0, over = false;
    function finish() {
      if (over) return;
      over = true; busy = null; var lost = skyCanvas.getContext("webgl2"); if (lost && (lost = lost.getExtension("WEBGL_lose_context"))) lost.loseContext(); box.remove(); root.classList.remove("intro", "intro-out", "intro-landed");
      removeEventListener("keydown", jump, true);
    }
    function now(ts) { return (ts - t0) / 1000 + skip; }
    function jump(e) {
      if (e && e.type === "keydown" && (e.ctrlKey || e.altKey || e.metaKey)) return; // browser shortcuts keep working
      if (e) { e.preventDefault(); e.stopPropagation(); }
      var t = t0 ? now(performance.now()) : 0;
      if (t < FLY) skip += Math.max(FLY, 0) - t;
    }
    box.addEventListener("pointerdown", jump); addEventListener("keydown", jump, true);
    function step(ts) {
      if (over) return;
      if (!t0) t0 = ts;
      var t = now(ts);
      try { if (t < END && markSvg.isConnected) draw(t); else t = END; } catch (e) { t = END; }
      if (t >= END) return finish();
      requestAnimationFrame(step);
    }
    busy = finish; setTimeout(finish, 9000); // whatever happens, the page appears
    // Wait for the font, briefly, so the name doesn't change shape halfway.
    Promise.race([document.fonts ? document.fonts.load("800 28px Inter") : 0, new Promise(function (r) { setTimeout(r, 400); })])
      .catch(function () {}).then(function () { requestAnimationFrame(step); });
  }
  return { sky: sky, play: play, stop: function () { if (busy) busy(); } };
})();
