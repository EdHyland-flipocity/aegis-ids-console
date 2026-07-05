// server/monitor.js
//
// Live status for the "Live Monitor" view - is Snort actually running, and
// how hard is it working. Reads directly from /proc, so this is Linux-only
// for now (matches the rest of the project's current testing scope).
//
// Deliberately stateless: every call returns raw, cumulative counters plus
// a timestamp. The client keeps the previous sample and computes rates
// (CPU%, KB/s) itself between polls - this avoids the server needing to
// track per-client polling state, so multiple windows/tabs polling
// independently just works.

const { execFile } = require('child_process');
const fs = require('fs/promises');

const CLOCK_TICKS_PER_SEC = 100; // standard on Linux; not read from getconf to avoid another shell-out

const execFileP = (cmd, args) =>
  new Promise((resolve) => {
    execFile(cmd, args, { timeout: 4000 }, (error, stdout) => {
      resolve({ error, stdout: stdout || '' });
    });
  });

async function findSnortPid() {
  if (process.platform !== 'linux') return null;
  const { error, stdout } = await execFileP('pgrep', ['-x', 'snort']);
  if (error) return null;
  const pid = parseInt(stdout.trim().split('\n')[0], 10);
  return Number.isFinite(pid) ? pid : null;
}

async function readProcessStats(pid) {
  try {
    const statText = await fs.readFile(`/proc/${pid}/stat`, 'utf8');
    // Fields are space-separated, but field 2 (comm) can itself contain
    // spaces/parens, so split after the last ')' rather than by index.
    const afterComm = statText.slice(statText.lastIndexOf(')') + 2).trim().split(/\s+/);
    // After comm, field index 0 is state(3), so utime is original field 14
    // which is afterComm index 11, stime is afterComm index 12, starttime
    // is afterComm index 19 (field 22 overall).
    const utimeTicks = parseInt(afterComm[11], 10);
    const stimeTicks = parseInt(afterComm[12], 10);
    const startTimeTicks = parseInt(afterComm[19], 10);

    const statusText = await fs.readFile(`/proc/${pid}/status`, 'utf8');
    const rssMatch = statusText.match(/^VmRSS:\s+(\d+)\s+kB/m);
    const rssKB = rssMatch ? parseInt(rssMatch[1], 10) : null;

    const uptimeText = await fs.readFile('/proc/uptime', 'utf8');
    const systemUptimeSeconds = parseFloat(uptimeText.split(' ')[0]);
    const processUptimeSeconds = systemUptimeSeconds - startTimeTicks / CLOCK_TICKS_PER_SEC;

    return { utimeTicks, stimeTicks, rssKB, uptimeSeconds: Math.max(0, Math.round(processUptimeSeconds)) };
  } catch (_) {
    return null; // process disappeared between findSnortPid and here, or /proc unreadable
  }
}

async function readInterfaceCounters(ifaceName) {
  if (!ifaceName) return null;
  try {
    const text = await fs.readFile('/proc/net/dev', 'utf8');
    const line = text.split('\n').find((l) => l.trim().startsWith(`${ifaceName}:`));
    if (!line) return null;
    const fields = line.split(':')[1].trim().split(/\s+/).map(Number);
    // Receive: bytes packets errs drop fifo frame compressed multicast (8 fields)
    // Transmit: bytes packets ... (next 8 fields)
    return { rxBytes: fields[0], txBytes: fields[8] };
  } catch (_) {
    return null;
  }
}

async function getSnapshot(ifaceName) {
  const pid = await findSnortPid();
  const [cpuMem, iface] = await Promise.all([
    pid ? readProcessStats(pid) : Promise.resolve(null),
    readInterfaceCounters(ifaceName),
  ]);

  return {
    timestamp: Date.now(),
    running: !!pid && !!cpuMem,
    pid: pid || null,
    uptimeSeconds: cpuMem ? cpuMem.uptimeSeconds : null,
    cpu: cpuMem ? { utimeTicks: cpuMem.utimeTicks, stimeTicks: cpuMem.stimeTicks, clockTicksPerSec: CLOCK_TICKS_PER_SEC } : null,
    memoryKB: cpuMem ? cpuMem.rssKB : null,
    iface: iface ? { name: ifaceName, ...iface } : null,
    supported: process.platform === 'linux',
  };
}

module.exports = { getSnapshot };
