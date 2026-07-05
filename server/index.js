// server/index.js
// Local-only Express server. Serves the wizard frontend and exposes the
// API routes it calls. Never listens on anything but localhost.

const express = require('express');
const path = require('path');
const bridge = require('./snortBridge');
const monitor = require('./monitor');
const alerts = require('./alerts');

function createApp() {
  const app = express();
  app.use(express.json());
  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.get('/api/system/detect', async (req, res) => {
    res.json(await bridge.detectSnort());
  });

  app.get('/api/system/interfaces', (req, res) => {
    res.json(bridge.listInterfaces());
  });

  app.get('/api/rules/catalog', (req, res) => {
    res.json({ rules: bridge.RULE_CATALOG, sensitivity: bridge.SENSITIVITY_PRESETS });
  });

  app.get('/api/system/config-paths', (req, res) => {
    res.json({ candidates: bridge.CANDIDATE_CONFIG_PATHS });
  });

  // Returns the ORIGINAL file plus what it would become, so the UI can
  // show a real diff instead of a from-scratch preview.
  app.post('/api/config/preview', async (req, res) => {
    try {
      const answers = req.body || {};
      const originalConfText = (await bridge.readIfExists(answers.targetPath)) || '';
      const { configText } = bridge.composeChanges(originalConfText, answers);
      res.json({ originalConfText, configText });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/config/validate', async (req, res) => {
    try {
      const answers = req.body || {};
      const originalConfText = (await bridge.readIfExists(answers.targetPath)) || '';
      const rulePath = answers.rulePath;
      const existingLocalRulesText = rulePath
        ? await bridge.readIfExists(path.join(rulePath, 'local.rules'))
        : null;
      const result = await bridge.validateConfig(originalConfText, answers, existingLocalRulesText);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/config/apply', async (req, res) => {
    try {
      const { targetPath, answers } = req.body || {};
      if (!targetPath) return res.status(400).json({ error: 'targetPath is required' });
      const result = await bridge.applyConfig(targetPath, answers || {});
      res.json({ success: !result.needsManualApply, ...result });
    } catch (err) {
      res.status(500).json({ success: false, error: err.message });
    }
  });

  app.get('/api/monitor/snapshot', async (req, res) => {
    const iface = req.query.iface || null;
    res.json(await monitor.getSnapshot(iface));
  });

  app.get('/api/alerts', async (req, res) => {
    const logPath = req.query.path;
    if (!logPath) return res.status(400).json({ error: 'path is required' });
    const limit = Math.min(parseInt(req.query.limit, 10) || 200, 1000);
    res.json(await alerts.readAlerts(logPath, limit));
  });

  return app;
}

function start(port) {
  return new Promise((resolve, reject) => {
    const app = createApp();
    const server = app.listen(port, '127.0.0.1', () => resolve(server));
    server.on('error', reject);
  });
}

module.exports = start;

if (require.main === module) {
  const port = process.env.AEGIS_PORT || 8095;
  start(port).then(() => {
    console.log(`Aegis IDS Console server running at http://localhost:${port}`);
  });
}
