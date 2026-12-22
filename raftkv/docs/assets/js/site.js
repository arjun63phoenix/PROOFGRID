(function () {
  "use strict";
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var SITE = window.SITE || {};
  window.RK = { reduce: reduce, $: $, $$: $$ };

  /* ---- config ---- */
  $$("[data-site]").forEach(function (el) { var v = SITE[el.dataset.site]; if (v) el.textContent = v; });
  $$("[data-link]").forEach(function (el) {
    var k = el.dataset.link, v = SITE[k];
    if (!v) { el.style.display = "none"; return; }
    el.href = k === "email" ? "mailto:" + v : v;
  });
  var av = $("#avatar"); if (av && SITE.name) av.textContent = SITE.name.trim().charAt(0).toUpperCase();
  $("#year").textContent = new Date().getFullYear();

  /* ---- theme ---- */
  var themes = [["aurora", "Aurora"], ["terminal", "Terminal"], ["paper", "Paper"]];
  var ti = 0;
  function applyTheme(i) {
    ti = i; var t = themes[i];
    document.documentElement.setAttribute("data-theme", t[0]);
    $("#themeName").textContent = t[1];
    try { localStorage.setItem("rk-theme", t[0]); } catch (e) {}
    window.dispatchEvent(new Event("themechange"));
  }
  var saved = null; try { saved = localStorage.getItem("rk-theme"); } catch (e) {}
  var start = themes.findIndex(function (t) { return t[0] === saved; });
  if (start < 0) start = window.matchMedia("(prefers-color-scheme: light)").matches ? 2 : 0;
  applyTheme(start);
  $("#themeBtn").addEventListener("click", function () { applyTheme((ti + 1) % themes.length); });

  /* ---- nav ---- */
  var burger = $("#burger"), menu = $("#menu");
  burger.addEventListener("click", function () {
    var o = menu.classList.toggle("open"); burger.setAttribute("aria-expanded", o);
  });
  $$("#menu a").forEach(function (a) { a.addEventListener("click", function () { menu.classList.remove("open"); burger.setAttribute("aria-expanded", "false"); }); });
  var links = $$("#menu a");
  var spy = new IntersectionObserver(function (es) {
    es.forEach(function (e) {
      if (e.isIntersecting) links.forEach(function (l) { l.classList.toggle("active", l.getAttribute("href") === "#" + e.target.id); });
    });
  }, { rootMargin: "-45% 0px -50% 0px" });
  $$("main section[id]").forEach(function (s) { spy.observe(s); });

  /* ---- reveal / counters / bars ---- */
  function onVisible(els, fn, th) {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { fn(e.target); io.unobserve(e.target); } });
    }, { threshold: th || 0.15 });
    els.forEach(function (el) { io.observe(el); });
  }
  onVisible($$(".reveal"), function (el) { el.classList.add("in"); }, 0.08);
  function count(el) {
    var to = +el.dataset.count, t0 = performance.now(), d = 1400;
    if (reduce || to === 0) { el.textContent = to.toLocaleString("en-US"); return; }
    (function f(t) {
      var p = Math.min(1, (t - t0) / d), e = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(to * e).toLocaleString("en-US");
      if (p < 1) requestAnimationFrame(f);
    })(t0);
  }
  onVisible($$("[data-count]"), count, 0.3);

  var runs = [["seed 31 · 3 nodes", 33235], ["seed 32 · 5 nodes", 34569], ["seed 33 · kills", 53123], ["seed 34 · -race", 19639], ["race · partitions", 11131], ["seed 5 · mixed", 25817], ["Windows · 2 min", 8344]];
  var max = Math.max.apply(null, runs.map(function (r) { return r[1]; }));
  var bars = $("#bars");
  runs.forEach(function (r) {
    var d = document.createElement("div"); d.className = "bar";
    d.innerHTML = "<span></span><div class='track'><div class='fill'></div></div><span class='v'></span>";
    d.children[0].textContent = r[0]; d.children[2].textContent = r[1].toLocaleString("en-US");
    d.firstChild.nextSibling.firstChild.dataset.w = (r[1] / max * 100).toFixed(1);
    bars.appendChild(d);
  });
  onVisible([bars], function () { $$(".fill", bars).forEach(function (f, i) { setTimeout(function () { f.style.width = f.dataset.w + "%"; }, reduce ? 0 : i * 90); }); }, 0.2);

  /* ---- features + marquee ---- */
  var feats = [
    ["⚖", "Raft consensus", "Leader election, log replication and the §5.4.2 commit rule, written from scratch."],
    ["💾", "Crash-safe storage", "fsynced JSON-lines WAL that repairs torn writes; snapshots with atomic-rename compaction."],
    ["⚡", "ReadIndex reads", "Linearizable GETs without touching the log — concurrent reads share one heartbeat round."],
    ["🔁", "Exactly-once writes", "(clientID, seq) sessions deduplicate retries, even across snapshots and restarts."],
    ["🧪", "Chaos tester", "Kills, partitions and delays through per-link TCP proxies, fully seeded and replayable."],
    ["🔍", "Linearizability checker", "Wing & Gong / Lowe search with memoisation handles indeterminate operations."],
    ["📊", "Live dashboards", "Interactive chaos console plus a per-node UI and Prometheus /metrics."],
    ["🛡", "Hardened controls", "Same-origin guard on state-changing endpoints; UI escapes all values."],
    ["🪟", "Cross-platform", "Tested on Windows and Linux; CI runs gofmt, vet, -race tests and a chaos run."]
  ];
  $("#featGrid").innerHTML = feats.map(function (f) {
    return "<div class='card feat tilt reveal'><div class='ico'>" + f[0] + "</div><h3>" + f[1] + "</h3><p>" + f[2] + "</p></div>";
  }).join("");
  onVisible($$("#featGrid .reveal"), function (el) { el.classList.add("in"); }, 0.08);
  var mq = ["Raft", "WAL", "fsync", "Snapshots", "InstallSnapshot", "ReadIndex", "Linearizability", "Chaos testing", "Partitions", "Idempotent writes", "Go", "Zero deps"];
  $("#marquee").innerHTML = mq.concat(mq).map(function (t) { return "<span>" + t + "</span>"; }).join("");

  /* ---- cursor glow + tilt ---- */
  var g = $(".glow-cursor");
  if (!reduce && window.matchMedia("(pointer:fine)").matches) {
    window.addEventListener("pointermove", function (e) { g.style.setProperty("--mx", e.clientX + "px"); g.style.setProperty("--my", e.clientY + "px"); }, { passive: true });
    document.addEventListener("pointermove", function (e) {
      var c = e.target.closest && e.target.closest(".tilt");
      $$(".tilt").forEach(function (t) { if (t !== c) t.style.transform = ""; });
      if (!c) return;
      var r = c.getBoundingClientRect(), x = (e.clientX - r.left) / r.width - .5, y = (e.clientY - r.top) / r.height - .5;
      c.style.transform = "perspective(700px) rotateX(" + (-y * 7).toFixed(2) + "deg) rotateY(" + (x * 9).toFixed(2) + "deg) translateY(-3px)";
    }, { passive: true });
  }

  /* ---- hero terminal (real run output) ---- */
  var lines = [
    ["$ ./bin/chaos -seed 5 -duration 30s -ui 127.0.0.1:9090", "t-m"],
    ["cluster up: 3 nodes, 8 clients, 8 keys", ""],
    ["faults=[kill partition delay] seed=5 readIndex=true snapEvery=500", "t-m"],
    ["  1.8s FAULT partition [0] | rest", "t-f"],
    ["  4.7s HEAL  partition", "t-h"],
    ["  5.8s FAULT delay 204ms", "t-f"],
    ["  8.8s HEAL  delay", "t-h"],
    [" 15.5s FAULT kill n2 (SIGKILL)", "t-f"],
    [" 17.6s HEAL  restart n2", "t-h"],
    [" 19.3s FAULT partition [1] | rest", "t-f"],
    [" 21.9s HEAL  partition", "t-h"],
    ["faults injected: map[delay:3 kill:1 partition:2]", ""],
    ["operations: 25817 (0 indeterminate); checked in 91ms", ""],
    ["RESULT: LINEARIZABLE ✓", "t-ok"]
  ];
  var term = $("#heroTerm");
  function esc(s) { return s.replace(/[&<>]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]; }); }
  var out = "";
  function addLine(l) { out += "<span class='" + l[1] + "'>" + esc(l[0]) + "</span>\n"; }
  if (reduce) { lines.forEach(addLine); term.innerHTML = out; }
  else {
    var li = 0;
    (function next() {
      if (li >= lines.length) { term.innerHTML = out + "<span class='caret'></span>"; return; }
      var l = lines[li++], i = 0, typed = li === 1;
      if (typed) {
        (function ty() { i += 2; term.innerHTML = out + "<span class='" + l[1] + "'>" + esc(l[0].slice(0, i)) + "</span><span class='caret'></span>"; if (i < l[0].length) setTimeout(ty, 18); else { addLine(l); setTimeout(next, 250); } })();
      } else { addLine(l); term.innerHTML = out + "<span class='caret'></span>"; setTimeout(next, 230 + Math.random() * 160); }
    })();
  }

  /* ---- architecture stepper ---- */
  var A = {
    "Write path": [
      ["Client sends PUT", "The request carries (clientID, seq) so retries are safe.", ["client", "leader"], ["cl"]],
      ["Leader appends + fsyncs", "The entry is written to the leader's WAL before anything else.", ["leader", "wal"], ["lw"]],
      ["Replicate (AppendEntries)", "Entries go to both followers, which fsync their own WALs.", ["leader", "fa", "fb"], ["la", "lb"]],
      ["Majority ack → commit → apply", "Once a majority has it, the leader commits and applies to the KV state machine.", ["leader", "kv"], ["lk"]],
      ["Reply to client", "Result is recorded in the client's session for deduplication.", ["client", "leader"], ["cl"]]
    ],
    "Linearizable read": [
      ["Client sends GET", "No log entry is written for a read.", ["client", "leader"], ["cl"]],
      ["Record readIndex", "Leader notes its current commit index.", ["leader"], []],
      ["Confirm leadership", "A heartbeat round acked by a majority proves no newer leader exists. Concurrent reads share it.", ["leader", "fa", "fb"], ["la", "lb"]],
      ["Wait applied ≥ readIndex", "Then read local state — it is guaranteed fresh.", ["leader", "kv"], ["lk"]],
      ["Reply", "Linearizable without a disk write.", ["client", "leader"], ["cl"]]
    ],
    "Snapshot": [
      ["Log grows past threshold", "Every N applied entries (-snapshot-every).", ["leader", "wal"], ["lw"]],
      ["Serialise state", "KV map plus client sessions are captured.", ["kv"], []],
      ["Atomic write", "Written to a temp file, fsynced, renamed over raft.snap.", ["kv", "snap"], ["ks"]],
      ["Compact WAL", "Entries covered by the snapshot are dropped.", ["wal"], []],
      ["Lagging follower?", "Send the snapshot with InstallSnapshot instead of old entries.", ["leader", "fa"], ["la"]]
    ],
    "Crash recovery": [
      ["Node is SIGKILLed", "No graceful shutdown — in-memory state is gone.", ["fb"], []],
      ["Load snapshot", "Restart reads raft.snap to restore KV state and sessions.", ["snap", "kv"], ["ks"]],
      ["Replay WAL", "Remaining entries are replayed; a torn last line is dropped.", ["wal"], []],
      ["Rejoin as follower", "The leader's heartbeats find the match point.", ["leader", "fb"], ["lb"]],
      ["Catch up", "Missing entries (or a snapshot) are sent until it is current.", ["leader", "fb", "kv"], ["lb", "lk"]]
    ]
  };
  var tabsEl = $("#archTabs"), stepsEl = $("#archSteps"), cur = "Write path", step = 0, timer = null, userTouched = false, archVisible = false;
  function showStep() {
    var s = A[cur][step];
    $$("#archSvg .box").forEach(function (b) { b.classList.remove("on"); });
    $$("#archSvg .flow").forEach(function (f) { f.classList.remove("on"); });
    s[2].forEach(function (n) { var r = $("#n-" + n + " .box"); if (r) r.classList.add("on"); });
    s[3].forEach(function (f) { $("#f-" + f).classList.add("on"); });
    $$("li", stepsEl).forEach(function (li, i) { li.classList.toggle("on", i === step); });
  }
  function build() {
    stepsEl.innerHTML = A[cur].map(function (s, i) { return "<li data-i='" + i + "'><strong>" + s[0] + "</strong><br>" + s[1] + "</li>"; }).join("");
    $$("li", stepsEl).forEach(function (li) { li.addEventListener("click", function () { userTouched = true; step = +li.dataset.i; showStep(); }); });
    $$(".tab", tabsEl).forEach(function (b) { b.setAttribute("aria-selected", b.textContent === cur); });
    step = 0; showStep();
  }
  Object.keys(A).forEach(function (k) {
    var b = document.createElement("button"); b.className = "btn small tab"; b.type = "button"; b.setAttribute("role", "tab"); b.textContent = k;
    b.addEventListener("click", function () { cur = k; userTouched = true; build(); });
    tabsEl.appendChild(b);
  });
  build();
  if (!reduce) {
    timer = setInterval(function () { if (archVisible && !userTouched) { step = (step + 1) % A[cur].length; showStep(); } }, 3200);
    new IntersectionObserver(function (es) { archVisible = es[0].isIntersecting; }).observe($("#architecture"));
  }

  /* ---- copy / lightbox / toast ---- */
  var toast = $("#toast"), tt;
  function say(m) { toast.textContent = m; toast.classList.add("show"); clearTimeout(tt); tt = setTimeout(function () { toast.classList.remove("show"); }, 1600); }
  $$(".copy").forEach(function (b) {
    b.addEventListener("click", function () {
      var txt = $("pre", b.parentNode).innerText;
      (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () { say("Copied ✓"); }, function () { say("Select the text and press Ctrl+C"); });
    });
  });
  var lb = $("#lightbox");
  $$(".shot").forEach(function (im) { im.addEventListener("click", function () { $("img", lb).src = im.src; lb.classList.add("open"); }); });
  lb.addEventListener("click", function () { lb.classList.remove("open"); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") lb.classList.remove("open"); });
})();
