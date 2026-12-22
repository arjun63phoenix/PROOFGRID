(() => {
  let latestCkptSize = 0;
  let eventsCache = [];
  let incidentsCache = [];

  // Tab switching
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
    });
  });

  function esc(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtTime(unixSec) {
    if (!unixSec) return '—';
    return new Date(unixSec * 1000).toLocaleTimeString();
  }

  function renderLive() {
    const tbody = document.getElementById('live-tbody');
    if (!eventsCache.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty">Waiting for signed device events...</td></tr>';
      return;
    }
    tbody.innerHTML = eventsCache.slice(0, 80).map((ev) => {
      const covered = latestCkptSize >= ev.idx;
      const proofBadge = covered
        ? `<span class="badge ok">Checkpoint #${latestCkptSize}</span>`
        : `<span class="badge pending">Pending</span>`;
      const clockBadge = ev.clock_skew
        ? `<span class="badge warn">Skew ${ev.skew_sec}s</span>`
        : `<span class="badge ok">Synced</span>`;
      let payloadPreview = ev.body;
      try {
        const parsed = JSON.parse(ev.body);
        payloadPreview = JSON.stringify(parsed.data || {});
      } catch (_) {}
      return `<tr>
        <td><code>#${ev.idx}</code></td>
        <td><strong>${esc(ev.node)}</strong></td>
        <td>${ev.seq}</td>
        <td><code>${esc(ev.type)}</code></td>
        <td>${proofBadge}</td>
        <td>${clockBadge}</td>
        <td><code>${esc(payloadPreview)}</code></td>
      </tr>`;
    }).join('');
  }

  function renderIncidents() {
    document.getElementById('stat-incidents').textContent = incidentsCache.length;
    const tbody = document.getElementById('incidents-tbody');
    if (!incidentsCache.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">No incidents recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = incidentsCache.map((inc) => {
      const sevClass = inc.severity === 'high' ? 'high' : 'warn';
      return `<tr>
        <td><code>${esc(inc.id)}</code></td>
        <td><span class="badge ${sevClass}">${esc(inc.severity.toUpperCase())}</span></td>
        <td>${esc(inc.rule)}</td>
        <td>${(inc.event_idxs || []).join(', ')}</td>
        <td class="actions">
          <button class="btn secondary" data-inspect="${esc(inc.id)}">Inspect</button>
          <a class="btn brown" href="/api/incidents/${encodeURIComponent(inc.id)}/bundle?download=1">Export bundle</a>
        </td>
      </tr>`;
    }).join('');

    tbody.querySelectorAll('[data-inspect]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const inc = incidentsCache.find((x) => x.id === btn.dataset.inspect);
        if (!inc) return;
        document.getElementById('incident-detail').innerHTML = `
          <div><strong>ID:</strong> ${esc(inc.id)} (${esc(inc.severity)})</div>
          <div><strong>Rule:</strong> ${esc(inc.rule)}</div>
          <div><strong>Summary:</strong> ${esc(inc.summary)}</div>
          <div><strong>Opened:</strong> ${fmtTime(inc.opened_unix)}</div>
          <div><strong>Event Idxs:</strong> ${(inc.event_idxs || []).join(', ')}</div>
          <div style="margin-top:8px;">
            <a class="btn brown" href="/api/incidents/${encodeURIComponent(inc.id)}/bundle?download=1">Download bundle-${esc(inc.id)}.json</a>
          </div>`;
      });
    });
  }

  async function refreshAll() {
    try {
      const [hRes, eRes, nRes, iRes, cRes] = await Promise.all([
        fetch('/api/health').then((r) => r.json()),
        fetch('/api/events?limit=80').then((r) => r.json()),
        fetch('/api/nodes').then((r) => r.json()),
        fetch('/api/incidents').then((r) => r.json()),
        fetch('/api/cluster').then((r) => r.json()),
      ]);

      latestCkptSize = hRes.checkpoint_size || 0;
      document.getElementById('stat-head').textContent = hRes.head ?? 0;
      document.getElementById('stat-ckpt').textContent = latestCkptSize > 0 ? `#${latestCkptSize}` : 'None';

      eventsCache = eRes.events || [];
      renderLive();

      const nodes = nRes.nodes || [];
      const nTbody = document.getElementById('nodes-tbody');
      if (!nodes.length) {
        nTbody.innerHTML = '<tr><td colspan="8" class="empty">No registered nodes seen yet.</td></tr>';
      } else {
        nTbody.innerHTML = nodes.map((n) => `<tr>
          <td><strong>${esc(n.node)}</strong></td>
          <td>${esc(n.role)}</td>
          <td><code>${esc(n.alg)}</code></td>
          <td>${n.online ? '<span class="badge ok">Online</span>' : '<span class="badge offline">Offline</span>'}</td>
          <td>${n.last_seq || 0}</td>
          <td>${esc(n.last_state || '—')}</td>
          <td>${n.has_temp ? n.temp_c.toFixed(1) + ' °C' : '—'}</td>
          <td>${fmtTime(n.last_seen_unix)}</td>
        </tr>`).join('');
      }

      incidentsCache = iRes.incidents || [];
      renderIncidents();

      const clusterNodes = cRes.nodes || [];
      const leaderNode = clusterNodes.find((x) => x.online && x.role === 'leader');
      document.getElementById('stat-leader').textContent = leaderNode ? leaderNode.id : 'Electing...';

      const raftHtml = clusterNodes.map((cn, idx) => {
        const label = cn.id || `n${idx}`;
        return `<tr>
          <td><strong>${esc(label)}</strong></td>
          <td><code>${esc(cn.addr)}</code></td>
          <td>${cn.online ? '<span class="badge ok">UP</span>' : '<span class="badge high">DOWN</span>'}</td>
          <td>${esc(cn.role || '—')}</td>
          <td>${cn.term ?? '—'}</td>
          <td>${cn.online ? `${cn.commit} / ${cn.applied}` : '—'}</td>
          <td>${cn.online ? cn.wal_bytes : '—'}</td>
        </tr>`;
      }).join('');
      document.getElementById('raft-tbody').innerHTML = raftHtml || '<tr><td colspan="7" class="empty">No RaftKV cluster configured.</td></tr>';

      const notice = document.getElementById('chaos-notice');
      if (!cRes.managed) {
        notice.textContent = 'Gateway is connected to external RaftKV nodes. Start gateway with -manage-raft to enable one-click Kill / Restart from this panel.';
      }
      document.getElementById('chaos-tbody').innerHTML = clusterNodes.map((cn, idx) => {
        const id = cn.id || `n${idx}`;
        return `<tr>
          <td><strong>${esc(id)}</strong></td>
          <td>${cn.online ? '<span class="badge ok">Running</span>' : '<span class="badge high">Stopped</span>'}</td>
          <td>${esc(cn.role || '—')}</td>
          <td>${cn.term ?? '—'}</td>
          <td>${cn.online ? `${cn.commit} / ${cn.last_index}` : '—'}</td>
          <td class="actions">
            <button class="btn danger" data-kill="${esc(id)}" ${!cRes.managed ? 'disabled' : ''}>Kill</button>
            <button class="btn" data-restart="${esc(id)}" ${!cRes.managed ? 'disabled' : ''}>Restart</button>
          </td>
        </tr>`;
      }).join('');

      document.querySelectorAll('[data-kill]').forEach((b) => {
        b.addEventListener('click', () => chaosOp('/api/chaos/kill', b.dataset.kill));
      });
      document.querySelectorAll('[data-restart]').forEach((b) => {
        b.addEventListener('click', () => chaosOp('/api/chaos/restart', b.dataset.restart));
      });
    } catch (err) {
      console.error('refresh error', err);
    }
  }

  async function chaosOp(endpoint, id) {
    const box = document.getElementById('chaos-feedback');
    box.textContent = `Sending ${endpoint} for ${id}...`;
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id }),
      });
      const data = await res.json();
      box.textContent = JSON.stringify(data);
      setTimeout(refreshAll, 500);
    } catch (e) {
      box.textContent = 'Error: ' + e;
    }
  }

  document.getElementById('btn-checkpoint').addEventListener('click', async () => {
    const res = await fetch('/api/checkpoint', { method: 'POST' });
    const data = await res.json();
    if (data.size) {
      latestCkptSize = data.size;
      refreshAll();
    } else {
      alert(data.error || 'No new events to checkpoint');
    }
  });

  // Live SSE stream
  const sse = new EventSource('/api/stream');
  sse.addEventListener('event', (msg) => {
    try {
      const ev = JSON.parse(msg.data);
      eventsCache.unshift(ev);
      if (eventsCache.length > 100) eventsCache.length = 100;
      document.getElementById('stat-head').textContent = ev.idx;
      renderLive();
    } catch (_) {}
  });
  sse.addEventListener('checkpoint', (msg) => {
    try {
      const ckpt = JSON.parse(msg.data);
      latestCkptSize = ckpt.size;
      document.getElementById('stat-ckpt').textContent = `#${ckpt.size}`;
      renderLive();
    } catch (_) {}
  });
  sse.addEventListener('incident', () => {
    refreshAll();
  });

  refreshAll();
  setInterval(refreshAll, 4000);
})();
