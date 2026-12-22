/* Wing & Gong / Lowe linearizability search over a single register (same idea as internal/checker). */
(function () {
  "use strict";
  var tl = document.getElementById("tl");
  if (!tl) return;
  var INF = 1e9;
  // op: {c: client row, k: put|get, v: value (put) / observed value (get), s: start, e: end (INF = indeterminate)}
  var SCEN = [
    { n: "Fresh read", d: "Write 1 finishes, then a read starts. Try changing the read to 0 — a stale read.",
      ops: [{ c: "A", k: "put", v: 1, s: 5, e: 30 }, { c: "B", k: "get", v: 1, s: 42, e: 62 }] },
    { n: "Concurrent ops", d: "Overlapping operations can be ordered either way. The last read may see 1 or 2, but never 0.",
      ops: [{ c: "A", k: "put", v: 1, s: 5, e: 50 }, { c: "B", k: "get", v: 1, s: 20, e: 40 }, { c: "C", k: "put", v: 2, s: 12, e: 62 }, { c: "D", k: "get", v: 2, s: 68, e: 92 }] },
    { n: "Two readers disagree", d: "B saw 1, then C (starting later) saw 0. Time cannot go backwards — a classic stale read.",
      ops: [{ c: "A", k: "put", v: 1, s: 5, e: 95 }, { c: "B", k: "get", v: 1, s: 20, e: 35 }, { c: "C", k: "get", v: 0, s: 52, e: 68 }] },
    { n: "Lost write", d: "Write 2 completed after write 1, so a later read must see 2. Switch the read to 2 to fix it.",
      ops: [{ c: "A", k: "put", v: 1, s: 5, e: 20 }, { c: "B", k: "put", v: 2, s: 32, e: 46 }, { c: "C", k: "get", v: 1, s: 60, e: 82 }] },
    { n: "Indeterminate write", d: "B's put timed out (dashed, no end): it may or may not have happened. Reads of 1 or 2 are both fine — but once C saw 2, D cannot see 1.",
      ops: [{ c: "A", k: "put", v: 1, s: 5, e: 20 }, { c: "B", k: "put", v: 2, s: 30, e: INF }, { c: "C", k: "get", v: 2, s: 48, e: 64 }, { c: "D", k: "get", v: 2, s: 72, e: 90 }] }
  ];
  var cur = 0, ops = [];

  function check(ops) {
    var n = ops.length, seen = {}, best = { len: -1, mask: 0, order: [] }, found = null;
    function rec(mask, state, order) {
      if (found) return;
      var key = mask + ":" + state; if (seen[key]) return; seen[key] = 1;
      if (order.length > best.len) best = { len: order.length, mask: mask, order: order.slice() };
      var rest = [], i;
      for (i = 0; i < n; i++) if (!(mask & (1 << i))) rest.push(i);
      if (rest.every(function (i) { return ops[i].e === INF && ops[i].k === "put"; })) { found = order.slice(); return; }
      var minEnd = Math.min.apply(null, rest.map(function (i) { return ops[i].e; }));
      rest.forEach(function (i) {
        var o = ops[i];
        if (o.s > minEnd) return;                       // some other pending op finished before this one began
        if (o.k === "get" && o.v !== state) return;       // read must see the current register value
        order.push(i); rec(mask | (1 << i), o.k === "put" ? o.v : state, order); order.pop();
      });
    }
    rec(0, 0, []);
    return { ok: !!found, order: found, best: best };
  }

  function render() {
    var s = SCEN[cur]; ops = s.ops.map(function (o) { return Object.assign({}, o); });
    document.getElementById("scenText").textContent = s.d;
    var rows = {}; ops.forEach(function (o) { (rows[o.c] = rows[o.c] || []).push(o); });
    tl.innerHTML = "";
    Object.keys(rows).forEach(function (cn) {
      var row = document.createElement("div"); row.className = "tl-row";
      row.innerHTML = "<div class='tl-lbl'>client " + cn + "</div><div class='tl-track'></div>";
      var tr = row.lastChild;
      rows[cn].forEach(function (o) {
        var el = document.createElement("div"); el.className = "op " + o.k + (o.e === INF ? " info" : "");
        el.style.left = o.s + "%"; el.style.width = ((o.e === INF ? 100 : o.e) - o.s) + "%";
        if (o.k === "put") el.innerHTML = "<span>put(" + o.v + ")" + (o.e === INF ? " …?" : "") + "</span><span class='ord'></span>";
        else {
          el.innerHTML = "<span>get→<select aria-label='value returned by read'><option>0</option><option>1</option><option>2</option></select></span><span class='ord'></span>";
          var sel = el.querySelector("select"); sel.value = o.v;
          sel.addEventListener("change", function () { o.v = +sel.value; run(); });
        }
        o.el = el; tr.appendChild(el);
      });
      tl.appendChild(row);
    });
    run();
  }

  function run() {
    var r = check(ops), v = document.getElementById("verdict");
    ops.forEach(function (o) { o.el.classList.remove("bad"); o.el.querySelector(".ord").textContent = ""; o.el.querySelector(".ord").style.display = "none"; });
    if (r.ok) {
      r.order.forEach(function (i, k) { var b = ops[i].el.querySelector(".ord"); b.textContent = k + 1; b.style.display = "grid"; });
      v.className = "verdict ok";
      v.innerHTML = "<div><b>✓ Linearizable</b><p>A valid order exists: " + (r.order.length ? r.order.map(function (i) { return ops[i].k + "(" + ops[i].v + ")"; }).join(" → ") : "(empty)") + ". Operations not listed were indeterminate and treated as never applied.</p></div>";
    } else {
      var placed = r.best.mask;
      ops.forEach(function (o, i) { if (!(placed & (1 << i)) && !(o.e === INF && o.k === "put")) o.el.classList.add("bad"); });
      r.best.order.forEach(function (i, k) { var b = ops[i].el.querySelector(".ord"); b.textContent = k + 1; b.style.display = "grid"; });
      v.className = "verdict bad";
      v.innerHTML = "<div><b>✗ NOT linearizable</b><p>No ordering exists. The search got as far as " + r.best.len + " operation" + (r.best.len === 1 ? "" : "s") + " (numbered); the red operations cannot be placed consistently with real-time order.</p></div>";
    }
  }

  var sc = document.getElementById("scen");
  SCEN.forEach(function (s, i) {
    var b = document.createElement("button"); b.type = "button"; b.className = "btn small"; b.textContent = s.n;
    b.setAttribute("aria-pressed", i === 0);
    b.addEventListener("click", function () { cur = i; Array.prototype.forEach.call(sc.children, function (x, j) { x.setAttribute("aria-pressed", j === i); }); render(); });
    sc.appendChild(b);
  });
  render();
  window.LinCheck = { check: check, scen: SCEN };
})();
