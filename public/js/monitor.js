// public/js/monitor.js
// Live Monitor view: polls /api/monitor/snapshot once a second, computes
// rates from consecutive raw samples (CPU%, KB/s), and renders rolling
// sparkline graphs - the same visual idea as GNOME System Monitor or the
// Kali dash CPU widget, hand-built as inline SVG so there's no chart
// library dependency for something this simple.

const MON_WINDOW = 60; // seconds of history shown
const MON_POLL_MS = 1000;

const monState = {
  polling: false,
  timer: null,
  ifaceName: '',
  interfaces: [],
  prevSnapshot: null,
  history: { cpu: [], mem: [], rx: [], tx: [] },
};

async function monApi(path) {
  const res = await fetch(path);
  return res.json();
}

function monPush(arr, value) {
  arr.push(value);
  if (arr.length > MON_WINDOW) arr.shift();
}

function formatUptime(seconds) {
  if (seconds == null) return '\u2013';
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function sparklineSvg(values, opts = {}) {
  const { max = null, unit = '', color = 'var(--teal)' } = opts;
  const w = 600;
  const h = 90;
  const padding = 4;

  const effectiveMax = max != null ? max : Math.max(1, ...values);
  const points = values.length > 1 ? values : [0, ...values];

  const stepX = (w - padding * 2) / Math.max(1, points.length - 1);
  const coords = points.map((v, i) => {
    const x = padding + i * stepX;
    const y = h - padding - (Math.min(v, effectiveMax) / effectiveMax) * (h - padding * 2);
    return [x, y];
  });

  const polyline = coords.map((c) => c.join(',')).join(' ');
  const areaPath =
    `M ${padding},${h - padding} L ` +
    coords.map((c) => c.join(',')).join(' L ') +
    ` L ${coords[coords.length - 1][0]},${h - padding} Z`;

  const gridLines = [0.25, 0.5, 0.75]
    .map((f) => `<line x1="${padding}" y1="${h - padding - f * (h - padding * 2)}" x2="${w - padding}" y2="${h - padding - f * (h - padding * 2)}" stroke="var(--line)" stroke-width="1" />`)
    .join('');

  const current = values.length ? values[values.length - 1] : 0;

  return `
    <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      ${gridLines}
      <path d="${areaPath}" fill="${color}" opacity="0.14" stroke="none" />
      <polyline points="${polyline}" fill="none" stroke="${color}" stroke-width="1.75" />
    </svg>
    <div class="monitor-card-value">${current.toFixed(1)}${unit}</div>
  `;
}

function renderMonitorShell() {
  const el = document.getElementById('view-monitor');
  el.innerHTML = `
    <div class="status-card">
      <div class="status-dot" id="mon-status-dot"></div>
      <div>
        <div class="status-text" id="mon-status-text">Checking...</div>
        <div class="status-meta" id="mon-status-meta"></div>
      </div>
    </div>

    <div class="field-group iface-select">
      <label class="field-label" for="mon-iface">Interface to watch</label>
      <select id="mon-iface"><option value="">Loading interfaces...</option></select>
    </div>

    <div class="monitor-grid">
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Snort CPU</span><span>last 60s</span></div>
        <div id="mon-cpu"></div>
      </div>
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Snort memory</span><span>last 60s</span></div>
        <div id="mon-mem"></div>
      </div>
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Network in</span><span>${escapeMon(monState.ifaceName || '')}</span></div>
        <div id="mon-rx"></div>
      </div>
      <div class="monitor-card">
        <div class="monitor-card-title"><span>Network out</span><span>${escapeMon(monState.ifaceName || '')}</span></div>
        <div id="mon-tx"></div>
      </div>
    </div>
  `;

  monApi('/api/system/interfaces').then((ifaces) => {
    monState.interfaces = ifaces;
    const select = document.getElementById('mon-iface');
    select.innerHTML = ifaces.map((i) => `<option value="${escapeMon(i.name)}">${escapeMon(i.name)} (${escapeMon(i.address)})</option>`).join('');
    if (ifaces.length) {
      monState.ifaceName = ifaces[0].name;
      select.value = monState.ifaceName;
    }
    select.onchange = () => {
      monState.ifaceName = select.value;
      monState.history = { cpu: [], mem: [], rx: [], tx: [] };
      monState.prevSnapshot = null;
    };
  });
}

function escapeMon(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

async function monTick() {
  const snap = await monApi(`/api/monitor/snapshot?iface=${encodeURIComponent(monState.ifaceName || '')}`);

  const dot = document.getElementById('mon-status-dot');
  const text = document.getElementById('mon-status-text');
  const meta = document.getElementById('mon-status-meta');

  if (!snap.supported) {
    dot.className = 'status-dot stopped';
    text.textContent = 'Live monitoring is only available on Linux right now';
    meta.textContent = '';
    return;
  }

  dot.className = `status-dot ${snap.running ? 'running' : 'stopped'}`;
  text.textContent = snap.running ? `Snort is running (PID ${snap.pid})` : 'Snort is not running';
  meta.textContent = snap.running ? `Up for ${formatUptime(snap.uptimeSeconds)}` : 'Start Snort to see live stats here';

  const prev = monState.prevSnapshot;
  const dtSeconds = prev ? (snap.timestamp - prev.timestamp) / 1000 : null;

  let cpuPct = 0;
  let memMB = 0;
  if (snap.cpu && prev && prev.cpu && dtSeconds > 0) {
    const deltaTicks = (snap.cpu.utimeTicks + snap.cpu.stimeTicks) - (prev.cpu.utimeTicks + prev.cpu.stimeTicks);
    cpuPct = Math.max(0, (deltaTicks / snap.cpu.clockTicksPerSec / dtSeconds) * 100);
  }
  if (snap.memoryKB) memMB = snap.memoryKB / 1024;

  let rxKBs = 0;
  let txKBs = 0;
  if (snap.iface && prev && prev.iface && dtSeconds > 0) {
    rxKBs = Math.max(0, (snap.iface.rxBytes - prev.iface.rxBytes) / 1024 / dtSeconds);
    txKBs = Math.max(0, (snap.iface.txBytes - prev.iface.txBytes) / 1024 / dtSeconds);
  }

  monPush(monState.history.cpu, cpuPct);
  monPush(monState.history.mem, memMB);
  monPush(monState.history.rx, rxKBs);
  monPush(monState.history.tx, txKBs);

  document.getElementById('mon-cpu').innerHTML = sparklineSvg(monState.history.cpu, { max: 100, unit: '%' });
  document.getElementById('mon-mem').innerHTML = sparklineSvg(monState.history.mem, { unit: ' MB', color: 'var(--gold)' });
  document.getElementById('mon-rx').innerHTML = sparklineSvg(monState.history.rx, { unit: ' KB/s' });
  document.getElementById('mon-tx').innerHTML = sparklineSvg(monState.history.tx, { unit: ' KB/s', color: 'var(--gold)' });

  monState.prevSnapshot = snap;
}

function startMonitorPolling() {
  if (monState.polling) return;
  monState.polling = true;
  monTick();
  monState.timer = setInterval(monTick, MON_POLL_MS);
}

function stopMonitorPolling() {
  monState.polling = false;
  if (monState.timer) clearInterval(monState.timer);
  monState.timer = null;
}

document.querySelectorAll('.top-nav-btn').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('.top-nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
    const view = btn.dataset.view;
    document.getElementById('view-setup').style.display = view === 'setup' ? 'flex' : 'none';
    document.getElementById('view-monitor').style.display = view === 'monitor' ? 'block' : 'none';

    if (view === 'monitor') {
      if (!document.getElementById('mon-status-dot')) renderMonitorShell();
      startMonitorPolling();
    } else {
      stopMonitorPolling();
    }
  };
});
