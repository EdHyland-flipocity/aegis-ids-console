// public/js/alerts.js
// Alerts view: polls /api/alerts every 2s for the parsed alert_fast feed,
// renders a live list plus a rolling timeline and top-messages/top-source
// summaries. Also owns the unified top-nav view switching, since it's the
// last script loaded and needs to coordinate polling across both this
// view and the Live Monitor view.

const ALERTS_POLL_MS = 2000;

const alertState = {
  polling: false,
  timer: null,
  logPath: '/var/log/snort/aegis-alert-fast.log',
};

async function alertsApi(path) {
  const res = await fetch(path);
  return res.json();
}

function escapeAlert(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function priorityClass(p) {
  if (p === 1) return 'prio-high';
  if (p === 2) return 'prio-med';
  return 'prio-low';
}

function renderAlertsShell() {
  const el = document.getElementById('view-alerts');
  el.innerHTML = `
    <div class="field-group iface-select">
      <label class="field-label" for="alert-log-path">Alert log file</label>
      <input type="text" id="alert-log-path" value="${escapeAlert(alertState.logPath)}" />
      <div class="field-hint">The file Snort's <code>output alert_fast</code> writes to - defaults to the filename set in Setup, inside Snort's log directory (<code>/var/log/snort/</code> unless you ran Snort with a different <code>-l</code>).</div>
    </div>

    <div class="status-card" id="alerts-status-card">
      <div class="status-dot" id="alerts-status-dot"></div>
      <div>
        <div class="status-text" id="alerts-status-text">Checking for the alert log...</div>
        <div class="status-meta" id="alerts-status-meta"></div>
      </div>
    </div>

    <div class="monitor-grid" style="margin-bottom:24px;">
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Alerts per minute</span><span>last 30 min</span></div>
        <div id="alert-timeline"></div>
      </div>
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Top alert types</span><span></span></div>
        <div id="alert-top-messages" class="top-list"></div>
      </div>
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Top source IPs</span><span></span></div>
        <div id="alert-top-ips" class="top-list"></div>
      </div>
    </div>

    <div class="monitor-card-title" style="margin-bottom:10px;"><span>Live feed</span><span id="alert-total-count"></span></div>
    <div id="alert-feed" class="alert-feed"></div>
  `;

  document.getElementById('alert-log-path').onchange = (e) => {
    alertState.logPath = e.target.value.trim();
  };
}

function renderTopList(container, items, total) {
  if (!items.length) {
    container.innerHTML = `<div class="option-desc">No alerts yet</div>`;
    return;
  }
  const max = Math.max(...items.map((i) => i.count));
  container.innerHTML = items
    .map(
      (i) => `
    <div class="top-list-row">
      <div class="top-list-label">${escapeAlert(i.key)}</div>
      <div class="top-list-bar-track"><div class="top-list-bar" style="width:${(i.count / max) * 100}%"></div></div>
      <div class="top-list-count">${i.count}</div>
    </div>`
    )
    .join('');
}

function renderTimeline(container, timeline) {
  const w = 600;
  const h = 90;
  const padding = 4;
  const counts = timeline.map((t) => t.count);
  const max = Math.max(1, ...counts);
  const barWidth = counts.length ? (w - padding * 2) / counts.length : 0;

  const bars = timeline
    .map((t, i) => {
      const barH = (t.count / max) * (h - padding * 2);
      const x = padding + i * barWidth;
      const y = h - padding - barH;
      return `<rect x="${x}" y="${y}" width="${Math.max(1, barWidth - 2)}" height="${barH}" fill="var(--teal)" opacity="0.75" />`;
    })
    .join('');

  const total = counts.reduce((a, b) => a + b, 0);

  container.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${bars}</svg>
    <div class="monitor-card-value">${total} in window</div>
  `;
}

async function alertsTick() {
  const result = await alertsApi(`/api/alerts?path=${encodeURIComponent(alertState.logPath)}&limit=200`);

  const dot = document.getElementById('alerts-status-dot');
  const text = document.getElementById('alerts-status-text');
  const meta = document.getElementById('alerts-status-meta');

  if (!result.exists) {
    dot.className = 'status-dot stopped';
    text.textContent = "Can't read that log file yet";
    meta.textContent = result.error === 'ENOENT'
      ? "It doesn't exist yet - it's created the first time Snort logs an alert."
      : `Error: ${result.error || 'unknown'}`;
    document.getElementById('alert-feed').innerHTML = '';
    document.getElementById('alert-total-count').textContent = '';
    return;
  }

  dot.className = 'status-dot running';
  text.textContent = 'Reading alert log';
  meta.textContent = `${result.total} total alerts logged`;

  document.getElementById('alert-total-count').textContent = `${result.total} total`;
  renderTimeline(document.getElementById('alert-timeline'), result.summary.timeline);
  renderTopList(document.getElementById('alert-top-messages'), result.summary.topMessages);
  renderTopList(document.getElementById('alert-top-ips'), result.summary.topSourceIps);

  document.getElementById('alert-feed').innerHTML = result.alerts.length
    ? result.alerts
        .map(
          (a) => `
      <div class="alert-row ${priorityClass(a.priority)}">
        <div class="alert-row-time">${escapeAlert(a.timestamp.split('.')[0])}</div>
        <div class="alert-row-main">
          <div class="alert-row-msg">${escapeAlert(a.msg)}</div>
          <div class="alert-row-meta">${escapeAlert(a.proto)} &nbsp;${escapeAlert(a.srcIp)}${a.srcPort ? ':' + a.srcPort : ''} &rarr; ${escapeAlert(a.dstIp)}${a.dstPort ? ':' + a.dstPort : ''}</div>
        </div>
      </div>`
        )
        .join('')
    : `<div class="option-desc" style="padding:16px 0;">No alerts logged yet.</div>`;
}

function startAlertsPolling() {
  if (alertState.polling) return;
  alertState.polling = true;
  alertsTick();
  alertState.timer = setInterval(alertsTick, ALERTS_POLL_MS);
}

function stopAlertsPolling() {
  alertState.polling = false;
  if (alertState.timer) clearInterval(alertState.timer);
  alertState.timer = null;
}

// ---------- Unified top-nav view switching ----------

document.querySelectorAll('.top-nav-btn').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('.top-nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
    const view = btn.dataset.view;

    document.getElementById('view-setup').style.display = view === 'setup' ? 'flex' : 'none';
    document.getElementById('view-monitor').style.display = view === 'monitor' ? 'block' : 'none';
    document.getElementById('view-alerts').style.display = view === 'alerts' ? 'block' : 'none';

    if (view === 'monitor') {
      if (!document.getElementById('mon-status-dot')) renderMonitorShell();
      startMonitorPolling();
    } else {
      stopMonitorPolling();
    }

    if (view === 'alerts') {
      if (!document.getElementById('alerts-status-dot')) renderAlertsShell();
      startAlertsPolling();
    } else {
      stopAlertsPolling();
    }
  };
});
