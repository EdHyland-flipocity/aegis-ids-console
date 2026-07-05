// public/js/wizard.js
// Vanilla JS state machine driving the 7-step guided setup (6 in advanced
// mode, where the rule catalog + output steps collapse into one raw editor).
// Talks to the backend purely over fetch() to /api/*.

const state = {
  mode: 'guided', // 'guided' | 'advanced'
  detect: null,
  interfaces: [],
  catalog: null,
  answers: {
    targetPath: '',
    rulePath: '',
    interfaceName: '',
    homeNet: '',
    enabledRuleIds: [],
    sensitivity: 'balanced',
    alertLogFile: 'aegis-alert-fast.log',
    rawConfigOverride: null, // used in advanced mode
  },
  validation: null,
  applyResult: null,
  stepIndex: 0,
};

async function api(path, opts) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  return res.json();
}

// ---------- Step definitions ----------

function getSteps() {
  const guidedMiddle = [
    {
      id: 'network',
      title: 'Define network scope',
      sub: 'HOME_NET and interface',
      render: renderNetworkStep,
      onEnter: ensureInterfacesLoaded,
      canLeave: () => !!state.answers.homeNet && !!state.answers.interfaceName,
    },
    {
      id: 'rules',
      title: 'Select rules and tuning',
      sub: 'Ruleset, sensitivity',
      render: renderRulesStep,
      onEnter: ensureCatalogLoaded,
      canLeave: () => state.answers.enabledRuleIds.length > 0,
    },
    {
      id: 'output',
      title: 'Configure alert output',
      sub: 'Feed for the dashboard',
      render: renderOutputStep,
      canLeave: () => !!state.answers.alertLogFile,
    },
  ];

  const advancedMiddle = [
    {
      id: 'network',
      title: 'Define network scope',
      sub: 'HOME_NET and interface',
      render: renderNetworkStep,
      onEnter: ensureInterfacesLoaded,
      canLeave: () => !!state.answers.homeNet && !!state.answers.interfaceName,
    },
    {
      id: 'raw',
      title: 'Edit configuration directly',
      sub: 'Full snort.conf control',
      render: renderRawEditorStep,
      onEnter: ensureCatalogLoaded,
      canLeave: () => !!state.answers.rawConfigOverride,
    },
  ];

  return [
    {
      id: 'detect',
      title: 'Detect Snort environment',
      sub: 'Version, interfaces, config',
      render: renderDetectStep,
      onEnter: ensureDetectLoaded,
      canLeave: () => !!state.detect && state.detect.installed,
    },
    {
      id: 'path',
      title: 'Choose setup path',
      sub: 'Guided or advanced',
      render: renderPathStep,
      canLeave: () => !!state.answers.targetPath,
    },
    ...(state.mode === 'advanced' ? advancedMiddle : guidedMiddle),
    {
      id: 'review',
      title: 'Review and validate',
      sub: 'Test before applying',
      render: renderReviewStep,
      canLeave: () => !!state.validation && state.validation.success,
    },
    {
      id: 'apply',
      title: 'Apply and launch',
      sub: 'Write config, restart Snort',
      render: renderApplyStep,
      canLeave: () => !!state.applyResult && (state.applyResult.success || state.applyResult.needsManualApply),
    },
  ];
}

// ---------- Data loaders ----------

async function ensureDetectLoaded() {
  if (state.detect) return;
  state.detect = await api('/api/system/detect');
  const paths = await api('/api/system/config-paths');
  if (!state.answers.targetPath) {
    state.answers.targetPath = state.detect.existingConfig || paths.candidates[0];
  }
  if (!state.answers.homeNet && state.detect.currentHomeNet) {
    state.answers.homeNet = state.detect.currentHomeNet;
  }
  if (!state.answers.rulePath) {
    state.answers.rulePath = state.detect.rulePath || '/etc/snort/rules';
  }
}

async function ensureInterfacesLoaded() {
  if (state.interfaces.length) return;
  state.interfaces = await api('/api/system/interfaces');
}

async function ensureCatalogLoaded() {
  if (state.catalog) return;
  state.catalog = await api('/api/rules/catalog');
  if (!state.answers.enabledRuleIds.length) {
    state.answers.enabledRuleIds = state.catalog.rules.filter((r) => r.defaultOn).map((r) => r.id);
  }
}

// ---------- Step renderers ----------

function renderDetectStep(el) {
  const d = state.detect;
  if (!d) {
    el.innerHTML = bannerHtml('neutral', 'Scanning this system for a Snort install...');
    return;
  }

  const bannerType = d.installed ? (d.major === 3 ? 'warn' : 'ok') : 'error';

  el.innerHTML = `
    ${bannerHtml(bannerType, d.message)}
    ${
      d.installed
        ? `<div class="field-group">
             <div class="field-label">Detected version</div>
             <div class="option-desc">Snort ${escapeHtml(d.version)}${
               d.existingConfig ? ` &nbsp;&middot;&nbsp; config found at <code>${escapeHtml(d.existingConfig)}</code>` : ''
             }</div>
             ${
               d.currentHomeNet
                 ? `<div class="option-desc" style="margin-top:6px;">Current HOME_NET: <code>${escapeHtml(d.currentHomeNet)}</code></div>`
                 : ''
             }
             ${
               d.rulePath
                 ? `<div class="option-desc" style="margin-top:6px;">Current RULE_PATH: <code>${escapeHtml(d.rulePath)}</code></div>`
                 : `<div class="option-desc" style="margin-top:6px; color:var(--gold);">No RULE_PATH found in the config - rule category includes may need a manual check.</div>`
             }
           </div>
           ${bannerHtml('neutral', 'Aegis never rewrites your whole config. It only edits HOME_NET/EXTERNAL_NET and a clearly marked block it owns, backing up the original first.')}`
        : `<button class="btn btn-ghost" id="retry-detect">Retry detection</button>`
    }
  `;

  const retryBtn = el.querySelector('#retry-detect');
  if (retryBtn) {
    retryBtn.onclick = async () => {
      state.detect = null;
      renderCurrentStep();
      await ensureDetectLoaded();
      renderCurrentStep();
    };
  }
}

function renderPathStep(el) {
  el.innerHTML = `
    <div class="field-group">
      <div class="field-label">Setup path</div>
      <div class="radio-row">
        ${['guided', 'advanced']
          .map(
            (m) => `
          <div class="radio-pill ${state.mode === m ? 'checked' : ''}" data-mode="${m}">
            ${m === 'guided' ? 'Guided wizard' : 'Advanced (raw config)'}
            <span class="radio-pill-note">${
              m === 'guided' ? 'Plain-language steps, recommended defaults' : 'Edit the merged snort.conf text directly'
            }</span>
          </div>`
          )
          .join('')}
      </div>
    </div>
    <div class="field-group">
      <label class="field-label" for="target-path">Configuration file</label>
      <input type="text" id="target-path" value="${escapeHtml(state.answers.targetPath)}" />
      <div class="field-hint">Aegis edits this file in place (with a backup) rather than replacing it.</div>
    </div>
    <div class="field-group">
      <label class="field-label" for="rule-path">Rule path ($RULE_PATH)</label>
      <input type="text" id="rule-path" value="${escapeHtml(state.answers.rulePath)}" placeholder="e.g. /etc/snort/rules" />
      <div class="field-hint">Where your .rules files and local.rules live. Auto-filled if found in your existing config.</div>
    </div>
  `;

  el.querySelectorAll('[data-mode]').forEach((node) => {
    node.onclick = () => {
      state.mode = node.dataset.mode;
      state.stepIndex = 2;
      renderAll();
    };
  });

  el.querySelector('#target-path').oninput = (e) => {
    state.answers.targetPath = e.target.value.trim();
    updateNavButtons();
  };
  el.querySelector('#rule-path').oninput = (e) => {
    state.answers.rulePath = e.target.value.trim();
    updateNavButtons();
  };
}

function renderNetworkStep(el) {
  if (!state.interfaces.length) {
    el.innerHTML = bannerHtml('neutral', 'Looking at available network interfaces...');
    return;
  }

  el.innerHTML = `
    <div class="field-group">
      <div class="field-label">Interface to monitor</div>
      ${state.interfaces
        .map(
          (i) => `
        <div class="option-card ${state.answers.interfaceName === i.name ? 'checked' : ''}" data-iface="${i.name}" data-cidr="${i.cidr}">
          <input type="radio" name="iface" ${state.answers.interfaceName === i.name ? 'checked' : ''} />
          <div>
            <div class="option-title">${escapeHtml(i.name)}</div>
            <div class="option-desc">${escapeHtml(i.address)} &nbsp;&middot;&nbsp; suggested HOME_NET ${escapeHtml(i.cidr)}</div>
          </div>
        </div>`
        )
        .join('')}
    </div>
    <div class="field-group">
      <label class="field-label" for="home-net">HOME_NET</label>
      <input type="text" id="home-net" value="${escapeHtml(state.answers.homeNet)}" placeholder="e.g. 192.168.1.0/24" />
      <div class="field-hint">${
        state.detect && state.detect.currentHomeNet
          ? `Pre-filled from your existing config (${escapeHtml(state.detect.currentHomeNet)}). Change it if your LAN range is different.`
          : 'Pick the interface above to auto-fill this, or type it directly.'
      }</div>
    </div>
  `;

  el.querySelectorAll('[data-iface]').forEach((node) => {
    node.onclick = () => {
      state.answers.interfaceName = node.dataset.iface;
      state.answers.homeNet = node.dataset.cidr;
      renderCurrentStep();
      updateNavButtons();
    };
  });

  el.querySelector('#home-net').oninput = (e) => {
    state.answers.homeNet = e.target.value.trim();
    updateNavButtons();
  };
}

function renderRulesStep(el) {
  if (!state.catalog) {
    el.innerHTML = bannerHtml('neutral', 'Loading rule catalog...');
    return;
  }

  const presets = state.catalog.sensitivity;
  const needsRuleset = state.catalog.rules.some(
    (r) => state.answers.enabledRuleIds.includes(r.id) && r.requiresRuleset
  );

  el.innerHTML = `
    ${
      needsRuleset
        ? bannerHtml(
            'warn',
            'Some selected categories need rule files under $RULE_PATH that a bare Snort install does not include. Get the free community ruleset or a free registered snort.org account, or Aegis will still write the include lines and validation will tell you exactly which files are missing.'
          )
        : ''
    }
    <div class="field-group">
      <div class="field-label">What should Aegis watch for?</div>
      ${state.catalog.rules
        .map(
          (r) => `
        <div class="option-card ${state.answers.enabledRuleIds.includes(r.id) ? 'checked' : ''}" data-rule="${r.id}">
          <input type="checkbox" ${state.answers.enabledRuleIds.includes(r.id) ? 'checked' : ''} />
          <div>
            <div class="option-title">${escapeHtml(r.label)}${r.generatesLocal ? ' <span style="color:var(--teal); font-size:11px;">(no ruleset needed)</span>' : ''}</div>
            <div class="option-desc">${escapeHtml(r.description)}</div>
          </div>
        </div>`
        )
        .join('')}
    </div>
    <div class="field-group">
      <div class="field-label">Sensitivity</div>
      <div class="radio-row">
        ${Object.entries(presets)
          .map(
            ([key, p]) => `
          <div class="radio-pill ${state.answers.sensitivity === key ? 'checked' : ''}" data-sensitivity="${key}">
            ${p.label}
            <span class="radio-pill-note">${escapeHtml(p.note)}</span>
          </div>`
          )
          .join('')}
      </div>
    </div>
  `;

  el.querySelectorAll('[data-rule]').forEach((node) => {
    node.onclick = () => {
      const id = node.dataset.rule;
      const idx = state.answers.enabledRuleIds.indexOf(id);
      if (idx === -1) state.answers.enabledRuleIds.push(id);
      else state.answers.enabledRuleIds.splice(idx, 1);
      renderCurrentStep();
      updateNavButtons();
    };
  });

  el.querySelectorAll('[data-sensitivity]').forEach((node) => {
    node.onclick = () => {
      state.answers.sensitivity = node.dataset.sensitivity;
      renderCurrentStep();
    };
  });
}

function renderOutputStep(el) {
  el.innerHTML = `
    <div class="field-group">
      <label class="field-label" for="alert-log">Alert log filename</label>
      <input type="text" id="alert-log" value="${escapeHtml(state.answers.alertLogFile)}" />
      <div class="field-hint">Written via Snort's native <code>alert_fast</code> output, inside Snort's log directory. Aegis's dashboard (next phase) will tail this file and parse each line.</div>
    </div>
    ${bannerHtml(
      'neutral',
      'Snort 2.9 does not have a built-in JSON output plugin (that\'s Snort 3 only), so Aegis uses the standard plain-text alert_fast format and parses it on the backend instead.'
    )}
  `;

  el.querySelector('#alert-log').oninput = (e) => {
    state.answers.alertLogFile = e.target.value.trim();
    updateNavButtons();
  };
}

function renderRawEditorStep(el) {
  if (state.answers.rawConfigOverride === null) {
    api('/api/config/preview', { method: 'POST', body: JSON.stringify(state.answers) }).then((res) => {
      state.answers.rawConfigOverride = res.configText;
      renderCurrentStep();
      updateNavButtons();
    });
    el.innerHTML = bannerHtml('neutral', 'Loading your current config to edit...');
    return;
  }

  el.innerHTML = `
    <div class="field-group">
      <label class="field-label" for="raw-editor">snort.conf (full file, edited in place)</label>
      <textarea id="raw-editor" rows="20" style="width:100%; background:var(--void); border:1px solid var(--line); border-radius:8px; color:var(--text); font-family:var(--font-display); font-size:12.5px; padding:14px; line-height:1.6;">${escapeHtml(
        state.answers.rawConfigOverride
      )}</textarea>
    </div>
  `;

  el.querySelector('#raw-editor').oninput = (e) => {
    state.answers.rawConfigOverride = e.target.value;
    updateNavButtons();
  };
}

async function renderReviewStep(el) {
  const preview = await api('/api/config/preview', { method: 'POST', body: JSON.stringify(state.answers) });

  el.innerHTML = `
    <div class="field-group">
      <div class="field-label">What will change in <code>${escapeHtml(state.answers.targetPath)}</code></div>
      <pre class="code-block">${escapeHtml(preview.configText)}</pre>
      <div class="field-hint">Only the HOME_NET/EXTERNAL_NET lines and the Aegis-marked block above are touched. The rest of your existing config is untouched.</div>
    </div>
    <button class="btn btn-primary" id="run-validate">Run validation (snort -T)</button>
    <div id="validate-result" style="margin-top:16px;"></div>
  `;

  const resultEl = el.querySelector('#validate-result');
  el.querySelector('#run-validate').onclick = async () => {
    resultEl.innerHTML = bannerHtml('neutral', 'Running snort -T against a temporary copy of this config...');
    const result = await api('/api/config/validate', { method: 'POST', body: JSON.stringify(state.answers) });
    state.validation = result;
    resultEl.innerHTML = `
      ${bannerHtml(result.success ? 'ok' : 'error', result.success ? 'Config is valid.' : 'Validation failed. Nothing has been applied - check the output below, often a missing rule file under $RULE_PATH.')}
      ${result.stdout || result.stderr ? `<pre class="code-block">${escapeHtml((result.stdout || '') + '\n' + (result.stderr || ''))}</pre>` : ''}
    `;
    updateNavButtons();
  };
}

function renderApplyStep(el) {
  el.innerHTML = `
    ${bannerHtml('warn', `This writes to ${escapeHtml(state.answers.targetPath)} (and local.rules if brute-force detection is enabled). Existing files are backed up first. You'll be asked for your password via a system dialog.`)}
    <button class="btn btn-primary" id="run-apply">Apply configuration</button>
    <div id="apply-result" style="margin-top:16px;"></div>
  `;

  const resultEl = el.querySelector('#apply-result');
  el.querySelector('#run-apply').onclick = async () => {
    resultEl.innerHTML = bannerHtml('neutral', 'Requesting authorization to write the config...');
    const result = await api('/api/config/apply', {
      method: 'POST',
      body: JSON.stringify({ targetPath: state.answers.targetPath, answers: state.answers }),
    });
    state.applyResult = result;

    if (result.success) {
      resultEl.innerHTML = `
        ${bannerHtml('ok', 'Configuration written.')}
        <div class="option-desc">${result.confBackupPath ? `Previous config backed up to <code>${escapeHtml(result.confBackupPath)}</code>.` : 'No previous config existed to back up.'}</div>
        ${result.localWritten ? `<div class="option-desc" style="margin-top:6px;">Local rules written to <code>${escapeHtml(result.localWritten)}</code>${result.localBackupPath ? ` (backup at <code>${escapeHtml(result.localBackupPath)}</code>)` : ''}.</div>` : ''}
        <div class="field-hint" style="margin-top:14px;">Aegis does not restart services for you. Restart Snort with your usual method, e.g. <code>sudo systemctl restart snort</code>, to pick up the new config.</div>
      `;
    } else if (result.needsManualApply) {
      resultEl.innerHTML = `
        ${bannerHtml('warn', `Couldn't write the config automatically (${escapeHtml(result.reason || 'no privilege escalation available')}). Run this command yourself instead:`)}
        <pre class="code-block" id="manual-cmd">${escapeHtml(result.commands.join('\n'))}</pre>
        <button class="btn btn-ghost" id="copy-cmd">Copy command</button>
        <div class="field-hint" style="margin-top:14px;">This backs up your existing files, then writes the same config Aegis just validated. Run it, then restart Snort yourself.</div>
      `;
      el.querySelector('#copy-cmd').onclick = () => {
        navigator.clipboard.writeText(result.commands.join('\n'));
        el.querySelector('#copy-cmd').textContent = 'Copied';
      };
    } else {
      resultEl.innerHTML = bannerHtml('error', `Could not write config: ${escapeHtml(result.error || 'unknown error')}`);
    }
    updateNavButtons();
  };
}

// ---------- Chrome: rail, nav, helpers ----------

function bannerHtml(type, message) {
  return `<div class="banner ${type}">${escapeHtml(message)}</div>`;
}

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function setStatus(text) {
  document.getElementById('step-status').textContent = text;
}

function renderRail() {
  const steps = getSteps();
  const rail = document.getElementById('step-rail');
  rail.innerHTML = steps
    .map((s, i) => {
      const cls = i === state.stepIndex ? 'active' : i < state.stepIndex ? 'done' : '';
      return `
        <div class="rail-item ${cls}">
          <div class="rail-dot">${i < state.stepIndex ? '\u2713' : i + 1}</div>
          <div class="rail-label">
            <div class="rail-title">${escapeHtml(s.title)}</div>
            <div class="rail-sub">${escapeHtml(s.sub)}</div>
          </div>
        </div>`;
    })
    .join('');

  document.querySelectorAll('.mode-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === state.mode);
  });
}

async function renderCurrentStep() {
  const steps = getSteps();
  const step = steps[state.stepIndex];
  const content = document.getElementById('step-content');
  content.innerHTML = `
    <div class="eyebrow">Step ${state.stepIndex + 1} of ${steps.length}</div>
    <h1 class="step-title">${escapeHtml(step.title)}</h1>
    <p class="step-desc">${escapeHtml(step.sub)}</p>
    <div id="step-body"></div>
  `;
  const body = document.getElementById('step-body');

  if (step.onEnter) await step.onEnter();
  await step.render(body);
  updateNavButtons();
}

function updateNavButtons() {
  const steps = getSteps();
  const step = steps[state.stepIndex];
  document.getElementById('btn-back').disabled = state.stepIndex === 0;
  document.getElementById('btn-back').style.visibility = state.stepIndex === 0 ? 'hidden' : 'visible';

  const isLast = state.stepIndex === steps.length - 1;
  const nextBtn = document.getElementById('btn-next');
  nextBtn.textContent = isLast ? 'Finish' : 'Continue';
  nextBtn.disabled = !step.canLeave();
}

async function renderAll() {
  renderRail();
  await renderCurrentStep();
}

document.getElementById('btn-back').onclick = async () => {
  if (state.stepIndex > 0) {
    state.stepIndex -= 1;
    await renderAll();
  }
};

document.getElementById('btn-next').onclick = async () => {
  const steps = getSteps();
  if (state.stepIndex < steps.length - 1) {
    state.stepIndex += 1;
    await renderAll();
  } else {
    setStatus('Setup complete.');
  }
};

document.querySelectorAll('.mode-btn').forEach((btn) => {
  btn.onclick = async () => {
    state.mode = btn.dataset.mode;
    if (state.stepIndex > 2) state.stepIndex = 2;
    await renderAll();
  };
});

renderAll();
