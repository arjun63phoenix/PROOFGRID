(function () {
  "use strict";
  var cv = document.getElementById("heroCanvas");
  if (!cv) return;
  var ctx = cv.getContext("2d"), W = 0, H = 0, dpr = 1, P = [], pulses = [], mouse = { x: -999, y: -999 };
  var col = { a: "#7c9cff", b: "#35e0a1" }, running = true, last = 0, reduce = window.RK && window.RK.reduce;

  function colors() {
    var s = getComputedStyle(document.documentElement);
    col.a = s.getPropertyValue("--a").trim() || col.a;
    col.b = s.getPropertyValue("--b").trim() || col.b;
  }
  function resize() {
    var r = cv.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = r.width; H = r.height;
    cv.width = W * dpr; cv.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var n = Math.max(18, Math.min(56, Math.round(W / 24)));
    P = [];
    for (var i = 0; i < n; i++) P.push({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .3, vy: (Math.random() - .5) * .3, r: 1.5 + Math.random() * 2 });
    if (reduce) draw();
  }
  function draw() {
    ctx.clearRect(0, 0, W, H);
    var D = 140, i, j, p, q, dx, dy, d;
    ctx.lineWidth = 1;
    for (i = 0; i < P.length; i++) for (j = i + 1; j < P.length; j++) {
      p = P[i]; q = P[j]; dx = p.x - q.x; dy = p.y - q.y; d = dx * dx + dy * dy;
      if (d < D * D) { ctx.globalAlpha = (1 - Math.sqrt(d) / D) * .35; ctx.strokeStyle = col.a; ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke(); }
    }
    ctx.fillStyle = col.a;
    for (i = 0; i < P.length; i++) { p = P[i]; ctx.globalAlpha = .75; ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.2832); ctx.fill(); }
    ctx.fillStyle = col.b;
    for (i = pulses.length - 1; i >= 0; i--) {
      var u = pulses[i], a = P[u.a], b = P[u.b];
      if (!a || !b) { pulses.splice(i, 1); continue; }
      ctx.globalAlpha = 1 - Math.abs(u.t - .5) * 1.2;
      ctx.beginPath(); ctx.arc(a.x + (b.x - a.x) * u.t, a.y + (b.y - a.y) * u.t, 3.2, 0, 6.2832); ctx.fill();
    }
    ctx.globalAlpha = 1;
  }
  function tick(t) {
    if (!running) return;
    var dt = Math.min(48, t - last) / 16; last = t;
    for (var i = 0; i < P.length; i++) {
      var p = P[i], dx = p.x - mouse.x, dy = p.y - mouse.y, d = dx * dx + dy * dy;
      if (d < 10000 && d > 1) { var f = 0.6 / Math.sqrt(d); p.vx += dx * f * .05; p.vy += dy * f * .05; }
      p.vx *= .998; p.vy *= .998;
      p.x += p.vx * dt; p.y += p.vy * dt;
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H) p.vy *= -1;
    }
    if (Math.random() < .05 && pulses.length < 10) pulses.push({ a: (Math.random() * P.length) | 0, b: (Math.random() * P.length) | 0, t: 0 });
    for (i = pulses.length - 1; i >= 0; i--) { pulses[i].t += .012 * dt; if (pulses[i].t >= 1) pulses.splice(i, 1); }
    draw();
    requestAnimationFrame(tick);
  }
  colors(); resize();
  window.addEventListener("resize", resize);
  window.addEventListener("themechange", function () { colors(); if (reduce) draw(); });
  cv.parentNode.addEventListener("pointermove", function (e) { var r = cv.getBoundingClientRect(); mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top; }, { passive: true });
  cv.parentNode.addEventListener("pointerleave", function () { mouse.x = mouse.y = -999; });
  if (!reduce) {
    running = false;
    new IntersectionObserver(function (es) {
      var vis = es[0].isIntersecting;
      if (vis && !running) { running = true; last = performance.now(); requestAnimationFrame(tick); }
      else if (!vis) running = false;
    }).observe(cv.parentNode);
  }
})();
