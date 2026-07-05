// server/alerts.js
//
// Reads and parses Snort's alert_fast log - the plain-text output format
// the wizard configures via `output alert_fast: <file>`. Stateless by
// design (same philosophy as monitor.js): re-reads and re-parses the file
// on every call rather than tracking a byte offset server-side, which is
// simpler and entirely fine at the file sizes a home setup produces.

const fs = require('fs/promises');

// Classic alert_fast line, e.g.:
// 07/05-06:40:12.345678  [**] [1:9000001:1] AEGIS POLICY possible SSH brute force [**] [Classification: (null)] [Priority: 3] {TCP} 203.0.113.5:51234 -> 192.168.12.6:22
const ALERT_RE =
  /^(\d{2}\/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.+?)\s+\[\*\*\]\s+(?:\[Classification:\s*(.*?)\]\s+)?\[Priority:\s*(\d+)\]\s+\{(\w+)\}\s+([\d.]+)(?::(\d+))?\s+->\s+([\d.]+)(?::(\d+))?/;

function parseLine(line, index) {
  const m = line.match(ALERT_RE);
  if (!m) return null;
  const [, timestamp, gid, sid, rev, msg, classification, priority, proto, srcIp, srcPort, dstIp, dstPort] = m;
  return {
    id: `${gid}-${sid}-${rev}-${index}`,
    timestamp,
    gid: Number(gid),
    sid: Number(sid),
    rev: Number(rev),
    msg,
    classification: classification && classification !== '(null)' ? classification : null,
    priority: Number(priority),
    proto,
    srcIp,
    srcPort: srcPort ? Number(srcPort) : null,
    dstIp,
    dstPort: dstPort ? Number(dstPort) : null,
  };
}

function bucketByMinute(alerts) {
  // Returns the last 30 one-minute buckets as counts, oldest first, for a
  // rolling timeline chart. Timestamps in alert_fast have no year, so this
  // buckets by MM/DD-HH:MM (minute resolution) as a string key - fine for
  // a same-day rolling window, which is all this chart shows anyway.
  const counts = new Map();
  for (const a of alerts) {
    const minuteKey = a.timestamp.slice(0, 11); // "MM/DD-HH:MM"
    counts.set(minuteKey, (counts.get(minuteKey) || 0) + 1);
  }
  const keys = [...counts.keys()].sort();
  const last30 = keys.slice(-30);
  return last30.map((k) => ({ minute: k, count: counts.get(k) }));
}

function topBy(alerts, keyFn, limit = 5) {
  const counts = new Map();
  for (const a of alerts) {
    const key = keyFn(a);
    if (!key) continue;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([key, count]) => ({ key, count }));
}

async function readAlerts(logPath, limit = 200) {
  let raw;
  try {
    raw = await fs.readFile(logPath, 'utf8');
  } catch (err) {
    return { exists: false, alerts: [], total: 0, summary: null, error: err.code };
  }

  const lines = raw.split('\n').filter(Boolean);
  const parsed = lines.map(parseLine).filter(Boolean);

  const recent = parsed.slice(-limit).reverse(); // newest first for the feed

  return {
    exists: true,
    alerts: recent,
    total: parsed.length,
    summary: {
      timeline: bucketByMinute(parsed),
      topMessages: topBy(parsed, (a) => a.msg, 5),
      topSourceIps: topBy(parsed, (a) => a.srcIp, 5),
    },
  };
}

module.exports = { readAlerts, parseLine };
