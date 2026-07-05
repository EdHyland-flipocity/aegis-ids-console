// server/snortBridge.js
//
// Everything that touches Snort or the host system lives here. This module
// targets classic Snort 2.9.x config syntax (snort.conf), since that's the
// commonly-deployed version on Ubuntu (apt install snort). Snort 3's .lua
// syntax is a separate, not-yet-built code path - detectSnort() flags the
// mismatch clearly rather than silently generating the wrong thing.
//
// SAFETY MODEL: Aegis never regenerates a person's whole snort.conf. It
// only ever edits (a) the HOME_NET/EXTERNAL_NET var lines and (b) a single
// clearly marked block it owns, bounded by comment markers. Everything
// else in the file - and any of their own local.rules content outside our
// markers - is left exactly as it was. Every write is preceded by a
// timestamped backup of the original file.

const { execFile } = require('child_process');
const os = require('os');
const fs = require('fs/promises');
const path = require('path');

const execFileP = (cmd, args) =>
  new Promise((resolve) => {
    execFile(cmd, args, { timeout: 8000 }, (error, stdout, stderr) => {
      resolve({ error, stdout: stdout || '', stderr: stderr || '' });
    });
  });

const CANDIDATE_CONFIG_PATHS =
  process.platform === 'darwin'
    ? [
        '/usr/local/etc/snort/snort.conf',
        '/opt/homebrew/etc/snort/snort.conf',
        '/etc/snort/snort.conf',
      ]
    : process.platform === 'win32'
    ? ['C:\\Snort\\etc\\snort.conf', 'C:\\Program Files\\Snort\\etc\\snort.conf']
    : [
        '/etc/snort/snort.conf',
        '/usr/local/etc/snort/snort.conf',
        '/etc/snort/snort.lua',
        '/usr/local/etc/snort/snort.lua',
      ];

const MARKER_RULES_START = '# --- AEGIS RULES START (managed by Aegis IDS Console - edits outside this block are preserved) ---';
const MARKER_RULES_END = '# --- AEGIS RULES END ---';
const MARKER_LOCAL_START = '# --- AEGIS LOCAL RULES START (managed by Aegis IDS Console) ---';
const MARKER_LOCAL_END = '# --- AEGIS LOCAL RULES END ---';

async function firstExisting(paths) {
  for (const p of paths) {
    try {
      await fs.access(p);
      return p;
    } catch (_) {
      /* keep looking */
    }
  }
  return null;
}

async function readIfExists(p) {
  try {
    return await fs.readFile(p, 'utf8');
  } catch (_) {
    return null;
  }
}

function extractVar(text, varName) {
  const re = new RegExp(`^\\s*(?:ip)?var\\s+${varName}\\s+(\\S+)`, 'm');
  const lines = text.split('\n').filter((l) => !l.trim().startsWith('#'));
  const match = lines.join('\n').match(re);
  return match ? match[1] : null;
}

async function detectSnort() {
  const { error, stdout, stderr } = await execFileP('snort', ['-V']);

  if (error) {
    return {
      installed: false,
      version: null,
      major: null,
      message:
        'Snort was not found on this system. Install Snort first, then relaunch this wizard.',
    };
  }

  const combined = `${stdout}\n${stderr}`;
  const versionMatch = combined.match(/Version\s+([\d.]+)/i);
  const version = versionMatch ? versionMatch[1] : 'unknown';
  const major = version.startsWith('3') ? 3 : version.startsWith('2') ? 2 : null;

  const existingConfig = await firstExisting(CANDIDATE_CONFIG_PATHS);
  let currentHomeNet = null;
  let rulePath = null;

  if (existingConfig && existingConfig.endsWith('.conf')) {
    const configText = await readIfExists(existingConfig);
    if (configText) {
      currentHomeNet = extractVar(configText, 'HOME_NET');
      rulePath = extractVar(configText, 'RULE_PATH');
    }
  }

  return {
    installed: true,
    version,
    major,
    existingConfig,
    currentHomeNet,
    rulePath,
    message:
      major === 3
        ? `Snort ${version} (Snort 3) detected. This wizard currently targets classic Snort 2.9 config syntax - Snort 3 .lua support isn't built yet, so hold off on Apply until that's added.`
        : `Snort ${version} detected and supported.`,
  };
}

function listInterfaces() {
  const raw = os.networkInterfaces();
  const results = [];
  for (const [name, addrs] of Object.entries(raw)) {
    for (const addr of addrs) {
      if (addr.internal || addr.family !== 'IPv4') continue;
      results.push({
        name,
        address: addr.address,
        netmask: addr.netmask,
        cidr: netmaskToCidr(addr.address, addr.netmask),
      });
    }
  }
  return results;
}

function netmaskToCidr(address, netmask) {
  const maskBits = netmask
    .split('.')
    .map((o) => parseInt(o, 10).toString(2).padStart(8, '0'))
    .join('')
    .split('1').length - 1;
  const networkOctets = address.split('.').map(Number);
  const maskOctets = netmask.split('.').map(Number);
  const network = networkOctets.map((o, i) => o & maskOctets[i]).join('.');
  return `${network}/${maskBits}`;
}

// Plain-language categories mapped to classic Snort rule files. These files
// are NOT included with a bare `apt install snort` - they come from either
// the free community ruleset or a free registered snort.org account. Aegis
// enables/disables the include lines; it does not fetch rule content.
const RULE_CATALOG = [
  {
    id: 'recon',
    label: 'Port scanning and reconnaissance',
    description: 'Detects sweeps and probes looking for open ports or services.',
    ruleFiles: ['scan.rules'],
    defaultOn: true,
    requiresRuleset: true,
  },
  {
    id: 'bruteforce',
    label: 'Brute-force login attempts',
    description: 'Repeated connection attempts to SSH, RDP, and FTP - written as local rules, no ruleset download needed.',
    ruleFiles: [],
    generatesLocal: true,
    defaultOn: true,
    requiresRuleset: false,
  },
  {
    id: 'exploit',
    label: 'Known exploit signatures',
    description: 'Signatures for known vulnerabilities and shellcode.',
    ruleFiles: ['exploit.rules', 'shellcode.rules'],
    defaultOn: true,
    requiresRuleset: true,
  },
  {
    id: 'dos',
    label: 'Denial-of-service patterns',
    description: 'Floods and malformed traffic aimed at exhausting a device.',
    ruleFiles: ['dos.rules', 'ddos.rules'],
    defaultOn: false,
    requiresRuleset: true,
  },
  {
    id: 'protocol',
    label: 'Protocol anomalies',
    description: 'Malformed packets and unusual flag combinations that violate spec.',
    ruleFiles: ['bad-traffic.rules', 'icmp.rules'],
    defaultOn: false,
    requiresRuleset: true,
  },
];

const SENSITIVITY_PRESETS = {
  quiet: { label: 'Quiet', thresholdSeconds: 300, note: 'Fewer alerts, best for a noisy home network.' },
  balanced: { label: 'Balanced', thresholdSeconds: 60, note: 'Recommended starting point.' },
  aggressive: { label: 'Aggressive', thresholdSeconds: 5, note: 'Catches more, expect more noise to review.' },
};

function stripBlock(text, startMarker, endMarker) {
  const startIdx = text.indexOf(startMarker);
  const endIdx = text.indexOf(endMarker);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) return text;
  return text.slice(0, startIdx) + text.slice(endIdx + endMarker.length);
}

function hasDirectiveOutsideManagedBlock(confText, regex) {
  const externalText = stripBlock(confText, MARKER_RULES_START, MARKER_RULES_END);
  return regex.test(externalText);
}

/**
 * Baseline preprocessors every install needs (fragment reassembly + TCP/UDP
 * stream tracking) - without these, Snort logs "No preprocessors configured
 * for policy 0" once per rule/check and, more importantly, can't properly
 * reassemble fragmented or streamed traffic before matching rules against
 * it. Treated like HOME_NET/RULE_PATH: essential hygiene, not an optional
 * detection category, and only added if genuinely missing.
 */
function buildPreprocessorLines(existingConfText) {
  const lines = [];
  if (!hasDirectiveOutsideManagedBlock(existingConfText, /^\s*preprocessor\s+frag3_global/m)) {
    lines.push('preprocessor frag3_global', 'preprocessor frag3_engine');
  }
  if (!hasDirectiveOutsideManagedBlock(existingConfText, /^\s*preprocessor\s+stream5_global/m)) {
    lines.push(
      'preprocessor stream5_global: track_tcp yes, track_udp yes, track_icmp no',
      'preprocessor stream5_tcp: policy first, use_static_footprint_sizes',
      'preprocessor stream5_udp: ignore_any_rules'
    );
  }
  return lines;
}

function isLocalRulesIncluded(confText, localRulesPath) {
  // Only counts as "already included" if that's true OUTSIDE the block
  // Aegis itself manages - otherwise a second wizard run would see its
  // own previous include line right before overwriting it, and conclude
  // (wrongly) that it doesn't need to add it again.
  const externalText = stripBlock(confText, MARKER_RULES_START, MARKER_RULES_END);
  if (/include\s+\$RULE_PATH\/local\.rules/.test(externalText)) return true;
  if (localRulesPath && externalText.includes(localRulesPath)) return true;
  return false;
}

function buildRulesBlock(answers, opts = {}) {
  const { enabledRuleIds = [], sensitivity = 'balanced', alertLogFile = 'aegis-alert-fast.log' } = answers;
  const { localAlreadyIncluded = false, preprocessorLines = [] } = opts;
  const preset = SENSITIVITY_PRESETS[sensitivity] || SENSITIVITY_PRESETS.balanced;

  const includeLines = RULE_CATALOG.filter(
    (r) => enabledRuleIds.includes(r.id) && r.ruleFiles.length
  ).flatMap((r) => r.ruleFiles.map((f) => `include $RULE_PATH/${f}`));

  // If brute-force detection is on, its rules live in local.rules - make
  // sure something actually includes that file. Most stock snort.conf
  // files already do (near the bottom), but the one this was built
  // against didn't, and a written-but-never-included rules file loads
  // silently as zero rules with no error - exactly the kind of failure
  // that's invisible unless you go looking for it.
  if (enabledRuleIds.includes('bruteforce') && !localAlreadyIncluded) {
    includeLines.push('include $RULE_PATH/local.rules');
  }

  const needsRuleset = RULE_CATALOG.some(
    (r) => enabledRuleIds.includes(r.id) && r.requiresRuleset
  );

  const lines = [MARKER_RULES_START];

  if (preprocessorLines.length) {
    lines.push(
      '# Baseline preprocessors (fragment reassembly + stream tracking) -',
      "# added because they weren't already configured. Without these,",
      '# Snort logs "No preprocessors configured for policy 0" and cannot',
      '# properly reassemble fragmented/streamed traffic before matching rules.',
      ...preprocessorLines,
      ''
    );
  }

  if (needsRuleset) {
    lines.push(
      '# The categories below need rule files present under $RULE_PATH.',
      '# Get the free community ruleset or a free registered account at',
      '# https://www.snort.org/downloads - Aegis only manages which',
      '# categories are enabled, it does not download rule content.'
    );
  }

  lines.push(
    ...includeLines,
    '',
    `# Sensitivity preset: ${preset.label}`,
    `event_filter gen_id 0, sig_id 0, type limit, track by_src, count 1, seconds ${preset.thresholdSeconds}`,
    '',
    `output alert_fast: ${alertLogFile}`,
    MARKER_RULES_END
  );

  return lines.join('\n');
}

function buildLocalRulesBlock(answers) {
  const { enabledRuleIds = [] } = answers;
  if (!enabledRuleIds.includes('bruteforce')) return null;

  const lines = [
    MARKER_LOCAL_START,
    '# Flags a source IP making repeated connection attempts to a login',
    '# service in a short window. This does not inspect credentials - it',
    '# only watches connection frequency, so it works over encrypted',
    '# protocols like SSH too.',
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"AEGIS POLICY possible SSH brute force"; flow:to_server,established; detection_filter:track by_src, count 5, seconds 60; sid:9000001; rev:1;)',
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 3389 (msg:"AEGIS POLICY possible RDP brute force"; flow:to_server,established; detection_filter:track by_src, count 5, seconds 60; sid:9000002; rev:1;)',
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 21 (msg:"AEGIS POLICY possible FTP brute force"; flow:to_server,established; detection_filter:track by_src, count 5, seconds 60; sid:9000003; rev:1;)',
    MARKER_LOCAL_END,
  ];

  return lines.join('\n');
}

function upsertBlock(text, startMarker, endMarker, newBlock) {
  const startIdx = text.indexOf(startMarker);
  const endIdx = text.indexOf(endMarker);

  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const before = text.slice(0, startIdx);
    const after = text.slice(endIdx + endMarker.length);
    return `${before}${newBlock}${after}`;
  }

  const sep = text.endsWith('\n') ? '' : '\n';
  return `${text}${sep}\n${newBlock}\n`;
}

function upsertVarLine(text, varName, value, defaultKeyword = 'ipvar') {
  const re = new RegExp(`^(\\s*(?:ip)?var\\s+${varName}\\s+)\\S+`, 'm');
  if (re.test(text)) {
    return text.replace(re, `$1${value}`);
  }
  // No existing declaration - use the given keyword (ipvar for network
  // variables, var for paths like RULE_PATH) and prepend at the top.
  return `${defaultKeyword} ${varName} ${value}\n${text}`;
}

/**
 * Insert newLine immediately after the line declaring varName, rather than
 * blindly prepending to the top of the file. This matters because
 * EXTERNAL_NET is conventionally defined as `!$HOME_NET` - if it gets
 * inserted ABOVE the HOME_NET declaration, Snort fails to parse with
 * "Undefined variable name: HOME_NET".
 */
function insertAfterVarDeclaration(text, varName, newLine) {
  const re = new RegExp(`^.*\\b(?:ip)?var\\s+${varName}\\s+\\S+.*$`, 'm');
  const match = text.match(re);
  if (!match) return `${newLine}\n${text}`;
  const idx = match.index + match[0].length;
  return `${text.slice(0, idx)}\n${newLine}${text.slice(idx)}`;
}

function composeChanges(originalConfText, answers) {
  if (answers.rawConfigOverride) {
    // Advanced mode: the person is editing the full merged file directly.
    // Respect it verbatim - no targeted-edit logic applied on top.
    return { configText: answers.rawConfigOverride, localBlock: null };
  }

  let updated = originalConfText;
  updated = upsertVarLine(updated, 'HOME_NET', answers.homeNet, 'ipvar');
  if (!extractVar(updated, 'EXTERNAL_NET')) {
    updated = insertAfterVarDeclaration(updated, 'HOME_NET', 'ipvar EXTERNAL_NET !$HOME_NET');
  }
  if (answers.rulePath) {
    updated = upsertVarLine(updated, 'RULE_PATH', answers.rulePath, 'var');
  }
  const rulePathForCheck = answers.rulePath || extractVar(updated, 'RULE_PATH');
  const localRulesPathForCheck = rulePathForCheck ? path.join(rulePathForCheck, 'local.rules') : null;
  const localAlreadyIncluded = isLocalRulesIncluded(updated, localRulesPathForCheck);
  const preprocessorLines = buildPreprocessorLines(updated);
  updated = upsertBlock(
    updated,
    MARKER_RULES_START,
    MARKER_RULES_END,
    buildRulesBlock(answers, { localAlreadyIncluded, preprocessorLines })
  );

  const localBlock = buildLocalRulesBlock(answers);

  return { configText: updated, localBlock };
}

async function validateConfig(originalConfText, answers, existingLocalRulesText) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-validate-'));
  const tmpConfPath = path.join(tmpDir, 'snort.conf');

  // Snort resolves `include $RULE_PATH/...` using whatever RULE_PATH
  // literally ends up in the tested config. Pointing RULE_PATH at the
  // REAL rule directory would mean local.rules there is the actual
  // (possibly stale) file on disk, not the merged version we're trying to
  // test - so validation would silently test the wrong content. Instead,
  // mirror the real rule directory into the temp dir (so genuine
  // missing-file errors for other categories still surface correctly),
  // point RULE_PATH at the temp copy, then drop in the merged local.rules.
  const originalRulePath = answers.rulePath;
  if (originalRulePath) {
    try {
      const entries = await fs.readdir(originalRulePath);
      await Promise.all(
        entries
          .filter((name) => name !== 'local.rules')
          .map((name) =>
            fs.copyFile(path.join(originalRulePath, name), path.join(tmpDir, name)).catch(() => {})
          )
      );
    } catch (_) {
      // Real rule dir doesn't exist/isn't readable - fine, that'll surface
      // naturally as missing-file errors from snort -T below.
    }
  }

  const testAnswers = { ...answers, rulePath: tmpDir };
  const { configText, localBlock } = composeChanges(originalConfText, testAnswers);
  await fs.writeFile(tmpConfPath, configText, 'utf8');

  if (localBlock) {
    const baseLocal = existingLocalRulesText || '';
    const mergedLocal = upsertBlock(baseLocal, MARKER_LOCAL_START, MARKER_LOCAL_END, localBlock);
    await fs.writeFile(path.join(tmpDir, 'local.rules'), mergedLocal, 'utf8');
  }

  const { error, stdout, stderr } = await execFileP('snort', ['-T', '-c', tmpConfPath, '-l', tmpDir]);

  await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});

  return { success: !error, stdout, stderr, configText };
}

async function commandExists(cmd) {
  const finder = process.platform === 'win32' ? 'where' : 'which';
  const { error } = await execFileP(finder, [cmd]);
  return !error;
}

function buildPosixScript(steps) {
  return steps.map((s) => `cp '${s.from}' '${s.to}'`).join(' && ');
}

function buildPowerShellScript(steps) {
  return steps.map((s) => `Copy-Item -Path '${s.from}' -Destination '${s.to}' -Force`).join('; ');
}

/**
 * Runs the given copy steps with elevated privileges, using whatever
 * mechanism is native to the current OS:
 *  - Linux: pkexec (PolicyKit graphical prompt)
 *  - macOS: osascript ... with administrator privileges (native prompt)
 *  - Windows: a UAC prompt via PowerShell's Start-Process -Verb RunAs
 * Always returns a manualCommand as a fallback the person can run
 * themselves if the elevated attempt fails or is unavailable.
 */
async function runElevated(steps) {
  if (process.platform === 'win32') {
    const psScript = buildPowerShellScript(steps);
    const tmpPs1 = path.join(os.tmpdir(), `aegis-apply-${Date.now()}.ps1`);
    await fs.writeFile(tmpPs1, psScript, 'utf8');
    const elevateArgs = [
      '-Command',
      `Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','"${tmpPs1}"' -Verb RunAs -Wait`,
    ];
    const { error, stderr } = await execFileP('powershell', elevateArgs);
    return {
      success: !error,
      stderr,
      manualCommand: `powershell -ExecutionPolicy Bypass -File "${tmpPs1}"  (run from an elevated/Administrator PowerShell)`,
    };
  }

  const posixScript = buildPosixScript(steps);
  const manualCommand = `sudo bash -c "${posixScript.replace(/"/g, '\\"')}"`;

  if (process.platform === 'darwin') {
    const escaped = posixScript.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const { error, stderr } = await execFileP('osascript', [
      '-e',
      `do shell script "${escaped}" with administrator privileges`,
    ]);
    return { success: !error, stderr, manualCommand };
  }

  // Linux
  const hasPkexec = await commandExists('pkexec');
  if (!hasPkexec) {
    return { success: false, stderr: 'pkexec is not available on this system.', manualCommand };
  }
  const { error, stderr } = await execFileP('pkexec', ['bash', '-c', posixScript]);
  return { success: !error, stderr, manualCommand };
}

async function applyConfig(targetConfPath, answers) {
  const originalConfText = (await readIfExists(targetConfPath)) || '';
  const rulePath = answers.rulePath || extractVar(originalConfText, 'RULE_PATH');
  const localRulesPath = rulePath ? path.join(rulePath, 'local.rules') : null;
  const existingLocalRulesText = localRulesPath ? await readIfExists(localRulesPath) : null;

  const { configText, localBlock } = composeChanges(originalConfText, answers);
  const mergedLocalText = localBlock
    ? upsertBlock(existingLocalRulesText || '', MARKER_LOCAL_START, MARKER_LOCAL_END, localBlock)
    : null;

  const timestamp = Date.now();
  const confBackupPath = originalConfText ? `${targetConfPath}.bak-${timestamp}` : null;
  const localBackupPath =
    mergedLocalText && existingLocalRulesText !== null ? `${localRulesPath}.bak-${timestamp}` : null;

  // Stage the new content somewhere Aegis (the current user) can always
  // write to, regardless of where the real, likely root-owned, target lives.
  const stagingDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-apply-'));
  const stagedConfPath = path.join(stagingDir, 'snort.conf');
  await fs.writeFile(stagedConfPath, configText, 'utf8');

  let stagedLocalPath = null;
  if (mergedLocalText !== null) {
    stagedLocalPath = path.join(stagingDir, 'local.rules');
    await fs.writeFile(stagedLocalPath, mergedLocalText, 'utf8');
  }

  const steps = [];
  if (confBackupPath) steps.push({ from: targetConfPath, to: confBackupPath });
  steps.push({ from: stagedConfPath, to: targetConfPath });
  if (stagedLocalPath) {
    if (localBackupPath) steps.push({ from: localRulesPath, to: localBackupPath });
    steps.push({ from: stagedLocalPath, to: localRulesPath });
  }

  const result = await runElevated(steps);

  if (result.success) {
    await fs.rm(stagingDir, { recursive: true, force: true }).catch(() => {});
    return {
      appliedVia: process.platform,
      confWritten: targetConfPath,
      confBackupPath,
      localWritten: stagedLocalPath ? localRulesPath : null,
      localBackupPath,
    };
  }

  // Staged files are deliberately kept - the manual command still points
  // at them.
  return {
    needsManualApply: true,
    reason: result.stderr || 'Elevated write did not complete (cancelled, or no authentication agent available).',
    commands: [result.manualCommand],
    stagingDir,
  };
}

module.exports = {
  detectSnort,
  listInterfaces,
  RULE_CATALOG,
  SENSITIVITY_PRESETS,
  composeChanges,
  validateConfig,
  applyConfig,
  CANDIDATE_CONFIG_PATHS,
  readIfExists,
};
