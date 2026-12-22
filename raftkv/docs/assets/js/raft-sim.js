/* Browser simulation of the Raft protocol (teaching aid; the real implementation is the Go code). */
(function () {
  "use strict";
  var cv = document.getElementById("simCanvas");
  if (!cv) return;
  var ctx = cv.getContext("2d"), N = 5, MAJ = 3;
  var $ = function (s) { return document.querySelector(s); };
  var logsEl = $("#simLogs"), evEl = $("#simEvents"), safeEl = $("#simSafety"), speedEl = $("#speed");
  var nodes, msgs, now, slow, cmdN, W = 600, H = 508, dpr = 1, visible = false, last = 0, sig = [], c = {}, frame = 0;
  var TERMCOL = ["#7c9cff", "#35e0a1", "#ffb454", "#c77dff", "#ff6b7a", "#5cf0ff"];
  var reduce = window.RK && window.RK.reduce;

  function rnd(a, b) { return a + Math.random() * (b - a); }
  function ev(t, cls) {
    var d = document.createElement("div"); d.className = cls || ""; d.textContent = (now / 1000).toFixed(1).padStart(5, " ") + "s  " + t;
    evEl.appendChild(d); while (evEl.children.length > 60) evEl.removeChild(evEl.firstChild);
    evEl.scrollTop = evEl.scrollHeight;
  }
  function timeout() { return rnd(1500, 3000); }

  function reset() {
    nodes = []; msgs = []; now = 0; slow = false; cmdN = 0; sig = [];
    for (var i = 0; i < N; i++) nodes.push({ id: i, alive: true, group: 0, term: 0, role: "follower", votedFor: null, log: [], commit: 0, el: 0, to: timeout(), hb: 0, votes: 0, next: [], match: [] });
    evEl.innerHTML = ""; logsEl.innerHTML = "";
    var sb = document.querySelector('[data-act="slow"]'); sb.setAttribute("aria-pressed", "false");
    for (i = 0; i < N; i++) {
      var r = document.createElement("div"); r.className = "logrow"; r.id = "lr" + i;
      r.innerHTML = "<div class='who'>n" + i + "<small></small></div><div class='cells'></div>"; logsEl.appendChild(r);
    }
    ev("cluster of 5 started — all followers, no leader", "w");
  }

  /* ---- network ---- */
  function send(from, to, type, body) {
    if (!nodes[from].alive) return;
    var lat = (slow ? rnd(650, 950) : rnd(260, 380));
    msgs.push({ from: from, to: to, type: type, body: body, t0: now, t1: now + lat, drop: nodes[from].group !== nodes[to].group });
  }
  function deliver(m) {
    var n = nodes[m.to];
    if (m.drop || !n.alive || nodes[m.from].group !== n.group) return;
    var b = m.body;
    if (m.type === "RV") onRV(n, m.from, b);
    else if (m.type === "RVR") onRVR(n, m.from, b);
    else if (m.type === "AE") onAE(n, m.from, b);
    else onAER(n, m.from, b);
  }

  /* ---- raft ---- */
  function lastIdx(n) { return n.log.length; }
  function lastTerm(n) { return n.log.length ? n.log[n.log.length - 1].term : 0; }
  function stepDown(n, term) {
    if (n.role === "leader") ev("n" + n.id + " steps down (saw term " + term + ")", "w");
    n.term = term; n.role = "follower"; n.votedFor = null; n.votes = 0; n.el = 0; n.to = timeout();
  }
  function startElection(n) {
    n.term++; n.role = "candidate"; n.votedFor = n.id; n.votes = 1; n.el = 0; n.to = timeout();
    ev("n" + n.id + " timed out → candidate, term " + n.term, "w");
    for (var p = 0; p < N; p++) if (p !== n.id) send(n.id, p, "RV", { term: n.term, li: lastIdx(n), lt: lastTerm(n) });
  }
  function onRV(n, from, b) {
    if (b.term > n.term) stepDown(n, b.term);
    var ok = b.term === n.term && (n.votedFor === null || n.votedFor === from) && (b.lt > lastTerm(n) || (b.lt === lastTerm(n) && b.li >= lastIdx(n)));
    if (ok) { n.votedFor = from; n.el = 0; n.to = timeout(); }
    send(n.id, from, "RVR", { term: n.term, granted: ok });
  }
  function onRVR(n, from, b) {
    if (b.term > n.term) { stepDown(n, b.term); return; }
    if (n.role !== "candidate" || b.term !== n.term || !b.granted) return;
    if (++n.votes >= MAJ) becomeLeader(n);
  }
  function becomeLeader(n) {
    n.role = "leader"; n.hb = 0;
    for (var p = 0; p < N; p++) { n.next[p] = lastIdx(n) + 1; n.match[p] = 0; }
    n.log.push({ term: n.term, noop: true, cmd: "no-op" });
    ev("n" + n.id + " wins term " + n.term + " with " + n.votes + " votes → LEADER", "g");
    bcast(n);
  }
  function bcast(n) { for (var p = 0; p < N; p++) if (p !== n.id) sendAE(n, p); n.hb = 0; }
  function sendAE(n, p) {
    var ni = n.next[p], pi = ni - 1;
    send(n.id, p, "AE", { term: n.term, pi: pi, pt: pi > 0 ? n.log[pi - 1].term : 0, ents: n.log.slice(ni - 1), commit: n.commit });
  }
  function onAE(n, from, b) {
    if (b.term < n.term) { send(n.id, from, "AER", { term: n.term, ok: false }); return; }
    if (b.term > n.term || n.role !== "follower") { var was = n.role; stepDown(n, b.term); if (was === "leader") ev("n" + n.id + " (old leader) is now a follower", "w"); }
    n.el = 0; n.to = timeout();
    if (b.pi > n.log.length || (b.pi > 0 && n.log[b.pi - 1].term !== b.pt)) { send(n.id, from, "AER", { term: n.term, ok: false }); return; }
    for (var i = 0; i < b.ents.length; i++) {
      var idx = b.pi + 1 + i, e = b.ents[i];
      if (idx <= n.log.length && n.log[idx - 1].term !== e.term) {
        ev("n" + n.id + " discards " + (n.log.length - idx + 1) + " conflicting entr" + (n.log.length - idx + 1 === 1 ? "y" : "ies"), "r");
        n.log.length = idx - 1;
      }
      if (idx > n.log.length) n.log.push({ term: e.term, noop: e.noop, cmd: e.cmd });
    }
    var m = b.pi + b.ents.length;
    if (b.commit > n.commit) n.commit = Math.min(b.commit, m);
    send(n.id, from, "AER", { term: n.term, ok: true, m: m });
  }
  function onAER(n, from, b) {
    if (b.term > n.term) { stepDown(n, b.term); return; }
    if (n.role !== "leader" || b.term !== n.term) return;
    if (b.ok) {
      n.match[from] = Math.max(n.match[from], b.m); n.next[from] = n.match[from] + 1;
      for (var N2 = n.log.length; N2 > n.commit; N2--) {
        if (n.log[N2 - 1].term !== n.term) break;
        var cnt = 1; for (var p = 0; p < N; p++) if (p !== n.id && n.match[p] >= N2) cnt++;
        if (cnt >= MAJ) { n.commit = N2; ev("n" + n.id + " commits index " + N2, "g"); break; }
      }
    } else { n.next[from] = Math.max(1, n.next[from] - 1); sendAE(n, from); }
  }

  function leaders() { return nodes.filter(function (n) { return n.alive && n.role === "leader"; }).sort(function (a, b) { return b.term - a.term; }); }
  function write(old) {
    var L = leaders(), n = old ? L[L.length - 1] : L[0];
    if (!n || (old && L.length < 2)) { ev(old ? "no stale leader exists right now — partition the leader first, wait for a new election" : "no leader — write rejected (clients retry)", "r"); return; }
    cmdN++;
    n.log.push({ term: n.term, cmd: "set x=" + cmdN });
    ev("client writes x=" + cmdN + " to n" + n.id + (old ? " (STALE leader — cannot reach a majority)" : ""), old ? "w" : "");
    bcast(n);
  }
  function actions(a) {
    var L = leaders(), i;
    if (a === "write") write(false);
    else if (a === "writeOld") write(true);
    else if (a === "killLeader") { if (!L[0]) ev("no leader to kill", "r"); else kill(L[0]); }
    else if (a === "killRandom") { var al = nodes.filter(function (n) { return n.alive; }); if (al.length > 1) kill(al[(Math.random() * al.length) | 0]); }
    else if (a === "partition") {
      if (!L[0]) { ev("no leader to partition", "r"); return; }
      nodes.forEach(function (n) { n.group = n === L[0] ? 1 : 0; });
      ev("network partition: n" + L[0].id + " is cut off from the other 4", "r");
    } else if (a === "heal") {
      var p = nodes.some(function (n) { return n.group !== 0; }), d = nodes.some(function (n) { return !n.alive; });
      nodes.forEach(function (n) { n.group = 0; if (!n.alive) revive(n); });
      if (p || d) ev("healed: partition removed, dead nodes restarted", "g");
    } else if (a === "slow") {
      slow = !slow; document.querySelector('[data-act="slow"]').setAttribute("aria-pressed", slow);
      ev(slow ? "network is slow (≈3× latency)" : "network back to normal", "w");
    } else if (a === "reset") reset();
  }
  function kill(n) { n.alive = false; ev("n" + n.id + " crashed" + (n.role === "leader" ? " (it was the leader)" : ""), "r"); n.role = "follower"; }
  function revive(n) { n.alive = true; n.role = "follower"; n.commit = 0; n.el = 0; n.to = timeout(); n.votes = 0; ev("n" + n.id + " restarted (log and term survive on disk)", "g"); }

  function step(dt) {
    now += dt;
    var i, m;
    for (i = 0; i < msgs.length;) { m = msgs[i]; if (m.t1 <= now) { msgs.splice(i, 1); deliver(m); } else i++; }
    for (i = 0; i < N; i++) {
      var n = nodes[i]; if (!n.alive) continue;
      if (n.role === "leader") { n.hb += dt; if (n.hb >= 600) bcast(n); }
      else { n.el += dt; if (n.el >= n.to) startElection(n); }
    }
  }

  /* ---- safety invariant: committed entries agree everywhere ---- */
  function safe() {
    var mx = 0, i, k, ok = true;
    nodes.forEach(function (n) { mx = Math.max(mx, n.commit); });
    for (k = 1; k <= mx && ok; k++) {
      var ref = null;
      for (i = 0; i < N; i++) if (nodes[i].commit >= k) {
        var e = nodes[i].log[k - 1]; if (!e) { ok = false; break; }
        if (!ref) ref = e; else if (ref.term !== e.term || ref.cmd !== e.cmd) { ok = false; break; }
      }
    }
    safeEl.className = "verdict " + (ok ? "ok" : "bad");
    safeEl.firstChild.innerHTML = ok ? "<b>Safety ✓</b><p>No two nodes disagree about any committed entry.</p>" : "<b>Safety ✗</b><p>Two nodes disagree about a committed entry!</p>";
  }

  /* ---- drawing ---- */
  function css() {
    var s = getComputedStyle(document.documentElement);
    ["a", "b", "warn", "bad", "ink", "mut", "line", "card-solid"].forEach(function (k) { c[k] = s.getPropertyValue("--" + k).trim(); });
  }
  function pos(i) {
    var cx = W / 2, cy = H / 2 + 6, r = Math.min(W, H) * 0.34, a = -Math.PI / 2 + i * 2 * Math.PI / N;
    return { x: cx + Math.cos(a) * r, y: cy + Math.sin(a) * r };
  }
  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    var i, j, p, q, R = Math.max(24, Math.min(W, H) * 0.075);
    ctx.lineWidth = 1; ctx.strokeStyle = c.line;
    for (i = 0; i < N; i++) for (j = i + 1; j < N; j++) {
      p = pos(i); q = pos(j);
      var cut = nodes[i].group !== nodes[j].group;
      ctx.globalAlpha = cut ? .5 : .35; ctx.setLineDash(cut ? [4, 6] : []); ctx.strokeStyle = cut ? c.bad : c.line;
      ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke();
    }
    ctx.setLineDash([]); ctx.globalAlpha = 1;
    msgs.forEach(function (m) {
      var a = pos(m.from), b = pos(m.to), t = (now - m.t0) / (m.t1 - m.t0);
      if (m.drop && t > .5) return;
      var x = a.x + (b.x - a.x) * t, y = a.y + (b.y - a.y) * t;
      ctx.globalAlpha = m.drop ? .4 : 1;
      ctx.fillStyle = m.type === "RV" || m.type === "RVR" ? c.warn : (m.type === "AE" ? c.b : c.a);
      ctx.beginPath(); ctx.arc(x, y, m.type === "AE" || m.type === "RV" ? 5 : 3.2, 0, 6.2832); ctx.fill();
    });
    ctx.globalAlpha = 1;
    nodes.forEach(function (n, i) {
      var p = pos(i), col = n.role === "leader" ? c.b : n.role === "candidate" ? c.warn : c.a;
      ctx.globalAlpha = n.alive ? 1 : .3;
      if (n.alive && n.role !== "leader") {
        ctx.strokeStyle = col; ctx.globalAlpha = .9; ctx.lineWidth = 3;
        ctx.beginPath(); ctx.arc(p.x, p.y, R + 7, -Math.PI / 2, -Math.PI / 2 + 6.2832 * Math.min(1, n.el / n.to)); ctx.stroke();
      } else if (n.alive) {
        var pulse = (n.hb / 600); ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.globalAlpha = 1 - pulse;
        ctx.beginPath(); ctx.arc(p.x, p.y, R + 4 + pulse * 18, 0, 6.2832); ctx.stroke();
      }
      ctx.globalAlpha = n.alive ? 1 : .3; ctx.lineWidth = 2;
      ctx.fillStyle = c["card-solid"]; ctx.strokeStyle = n.group ? c.bad : col; ctx.setLineDash(n.group ? [5, 4] : []);
      ctx.beginPath(); ctx.arc(p.x, p.y, R, 0, 6.2832); ctx.fill(); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle = c.ink; ctx.textAlign = "center"; ctx.textBaseline = "middle";
      ctx.font = "700 " + Math.round(R * .52) + "px ui-monospace,Consolas,monospace"; ctx.fillText("n" + n.id, p.x, p.y - 4);
      ctx.font = "600 " + Math.round(R * .36) + "px ui-monospace,Consolas,monospace"; ctx.fillStyle = c.mut;
      ctx.fillText(n.alive ? "t" + n.term : "dead", p.x, p.y + R * .42);
      if (n.role === "leader" && n.alive) { ctx.fillStyle = col; ctx.font = "700 " + Math.round(R * .34) + "px ui-monospace,Consolas,monospace"; ctx.fillText("LEADER", p.x, p.y - R - 16); }
      ctx.globalAlpha = 1;
    });
    ctx.fillStyle = c.mut; ctx.font = "12px ui-monospace,Consolas,monospace"; ctx.textAlign = "center";
    var L = leaders(); ctx.fillText(L.length ? "current term " + L[0].term : "no leader — election in progress", W / 2, H / 2 + 6);
  }
  function panel() {
    nodes.forEach(function (n, i) {
      var s = n.alive + "|" + n.role + "|" + n.term + "|" + n.commit + "|" + n.group + "|" + n.log.map(function (e) { return e.term; }).join(",");
      if (sig[i] === s) return; sig[i] = s;
      var row = document.getElementById("lr" + i);
      row.className = "logrow" + (n.alive ? "" : " dead");
      row.querySelector("small").textContent = n.alive ? n.role.slice(0, 4) + " t" + n.term : "down";
      row.querySelector(".cells").innerHTML = n.log.map(function (e, k) {
        return "<span class='cell" + (k < n.commit ? " c" : "") + (e.noop ? " noop" : "") + "' style='--tc:" + TERMCOL[e.term % 6] + "' title='index " + (k + 1) + " · term " + e.term + " · " + e.cmd + "'></span>";
      }).join("");
    });
  }

  function loop(t) {
    if (!visible) { last = 0; return; }
    var dt = last ? Math.min(60, t - last) : 16; last = t;
    step(dt * (+speedEl.value || 1));
    if (++frame % 30 === 1) css();
    draw(); panel(); if (frame % 15 === 0) safe();
    requestAnimationFrame(loop);
  }
  function resize() {
    var r = cv.getBoundingClientRect(); if (!r.width) return;
    dpr = Math.min(2, window.devicePixelRatio || 1); W = r.width; H = r.height;
    cv.width = W * dpr; cv.height = H * dpr; css(); draw();
  }

  reset(); css();
  window.addEventListener("resize", resize);
  window.addEventListener("themechange", function () { css(); draw(); });
  if (window.ResizeObserver) new ResizeObserver(resize).observe(cv);
  resize();
  document.querySelectorAll("[data-act]").forEach(function (b) { b.addEventListener("click", function () { actions(b.dataset.act); if (!visible || reduce) { draw(); panel(); safe(); } }); });
  cv.addEventListener("click", function (e) {
    var r = cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top, R = Math.max(24, Math.min(W, H) * .075);
    nodes.forEach(function (n, i) { var p = pos(i); if (Math.hypot(p.x - x, p.y - y) <= R + 8) { if (n.alive) kill(n); else revive(n); } });
  });
  new IntersectionObserver(function (es) {
    var v = es[0].isIntersecting;
    if (v && !visible) { visible = true; last = 0; requestAnimationFrame(loop); } else if (!v) visible = false;
  }, { threshold: 0.05 }).observe(cv);
  window.RaftSim = { step: step, nodes: function () { return nodes; }, leaders: leaders, act: actions, safe: safe };
})();
