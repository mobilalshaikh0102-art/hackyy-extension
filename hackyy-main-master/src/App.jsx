import React, { useState, useEffect, useCallback } from 'react';

// ── Chrome storage wrapper ──
const storage = {
  get: (keys) => new Promise(res => {
    if (typeof chrome !== 'undefined' && chrome.storage) {
      chrome.storage.local.get(keys, res);
    } else {
      const result = {};
      (Array.isArray(keys) ? keys : Object.keys(keys)).forEach(k => {
        const v = localStorage.getItem('sp_' + k);
        result[k] = v ? JSON.parse(v) : (typeof keys === 'object' ? keys[k] : undefined);
      });
      res(result);
    }
  }),
  set: (data) => new Promise(res => {
    if (typeof chrome !== 'undefined' && chrome.storage) {
      chrome.storage.local.set(data, res);
    } else {
      Object.entries(data).forEach(([k, v]) => localStorage.setItem('sp_' + k, JSON.stringify(v)));
      res();
    }
  }),
};

const sendMsg = (type, data) => new Promise(res => {
  if (typeof chrome !== 'undefined' && chrome.runtime) {
    try { chrome.runtime.sendMessage({ type, data }, r => res(r || {})); }
    catch { res({}); }
  } else res({});
});

// ══════════════════════════════════
// SVG ICON LIBRARY
// ══════════════════════════════════
const Icon = ({ name, size = 16, color = 'currentColor' }) => {
  const icons = {
    shield: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
    ),
    key: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="7.5" cy="15.5" r="5.5" />
        <path d="M21 2l-9.6 9.6M15.5 7.5l3 3" />
      </svg>
    ),
    lock: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
      </svg>
    ),
    token: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="2" y="7" width="20" height="14" rx="2" /><path d="M16 7V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2" />
        <line x1="12" y1="12" x2="12" y2="16" /><circle cx="12" cy="12" r="1" fill={color} />
      </svg>
    ),
    certificate: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="8" r="6" /><path d="M15.477 12.89L17 22l-5-3-5 3 1.523-9.11" />
      </svg>
    ),
    card: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="1" y="4" width="22" height="16" rx="2" ry="2" />
        <line x1="1" y1="10" x2="23" y2="10" />
      </svg>
    ),
    person: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
        <circle cx="12" cy="7" r="4" />
      </svg>
    ),
    database: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <ellipse cx="12" cy="5" rx="9" ry="3" /><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3" />
        <path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5" />
      </svg>
    ),
    cloud: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z" />
      </svg>
    ),
    encrypt: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="5" y="11" width="14" height="10" rx="2" />
        <path d="M8 11V7a4 4 0 0 1 8 0v4" />
        <circle cx="12" cy="16" r="1" fill={color} />
      </svg>
    ),
    network: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="10" />
        <line x1="2" y1="12" x2="22" y2="12" />
        <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
      </svg>
    ),
    medical: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
      </svg>
    ),
    document: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" /><line x1="16" y1="13" x2="8" y2="13" /><line x1="16" y1="17" x2="8" y2="17" />
      </svg>
    ),
    code: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="16 18 22 12 16 6" /><polyline points="8 6 2 12 8 18" />
      </svg>
    ),
    fingerprint: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M2 12C2 6.477 6.477 2 12 2s10 4.477 10 10" />
        <path d="M5 12a7 7 0 0 1 14 0" /><path d="M8 12a4 4 0 0 1 8 0" />
        <line x1="12" y1="12" x2="12" y2="20" />
      </svg>
    ),
    brain: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M9.5 2A2.5 2.5 0 0 1 12 4.5v15a2.5 2.5 0 0 1-4.96-.44 2.5 2.5 0 0 1-2.96-3.08 3 3 0 0 1-.34-5.58 2.5 2.5 0 0 1 1.32-4.24 2.5 2.5 0 0 1 4.44-1.66z" />
        <path d="M14.5 2A2.5 2.5 0 0 0 12 4.5v15a2.5 2.5 0 0 0 4.96-.44 2.5 2.5 0 0 0 2.96-3.08 3 3 0 0 0 .34-5.58 2.5 2.5 0 0 0-1.32-4.24 2.5 2.5 0 0 0-4.44-1.66z" />
      </svg>
    ),
    target: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="10" /><circle cx="12" cy="12" r="6" /><circle cx="12" cy="12" r="2" fill={color} />
      </svg>
    ),
    dashboard: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" />
        <rect x="14" y="14" width="7" height="7" /><rect x="3" y="14" width="7" height="7" />
      </svg>
    ),
    settings: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
      </svg>
    ),
    info: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="10" /><line x1="12" y1="16" x2="12" y2="12" /><line x1="12" y1="8" x2="12.01" y2="8" />
      </svg>
    ),
    check: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="20 6 9 17 4 12" />
      </svg>
    ),
    alert: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
        <line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" />
      </svg>
    ),
    terminal: (
      <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" />
      </svg>
    ),
  };
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', width: size, height: size, flexShrink: 0 }}>
      {React.cloneElement(icons[name] || icons.shield, { width: size, height: size })}
    </span>
  );
};

// Category → icon mapping
const CAT_ICONS = {
  'API Keys': 'key',
  'Passwords': 'lock',
  'Auth Tokens': 'token',
  'Private Keys': 'certificate',
  'Financial': 'card',
  'PII': 'person',
  'Connection Strings': 'database',
  'Cloud Secrets': 'cloud',
  'Encryption': 'encrypt',
  'Network': 'network',
  'Medical': 'medical',
  'Legal': 'document',
  'Code Secrets': 'code',
  'Authentication': 'fingerprint',
  'Contextual': 'brain',
  'Heuristic': 'target',
};

// ── Constants ──
const CATEGORIES = [
  { id: 'API Keys', desc: 'AWS, Google, OpenAI, Stripe, GitHub...' },
  { id: 'Passwords', desc: 'Plaintext passwords & credentials' },
  { id: 'Auth Tokens', desc: 'JWT, Bearer, OAuth, session tokens' },
  { id: 'Private Keys', desc: 'RSA, SSH, PGP, EC private keys' },
  { id: 'Financial', desc: 'Credit cards, IBAN, crypto wallets' },
  { id: 'PII', desc: 'Email, phone, SSN, passport, Aadhaar' },
  { id: 'Connection Strings', desc: 'PostgreSQL, MySQL, MongoDB, Redis...' },
  { id: 'Cloud Secrets', desc: 'Env vars, GCP, Azure, K8s secrets' },
  { id: 'Encryption', desc: 'AES keys, bcrypt hashes, salts' },
  { id: 'Network', desc: 'Private IPs, SSH commands, FTP creds' },
  { id: 'Medical', desc: 'HIPAA: MRN, insurance IDs, DEA' },
  { id: 'Legal', desc: 'CONFIDENTIAL, TOP SECRET markings' },
  { id: 'Code Secrets', desc: 'Webhooks, signing secrets, seed phrases' },
  { id: 'Authentication', desc: 'TOTP/2FA, recovery codes, PINs' },
  { id: 'Contextual', desc: 'Smart: any value near sensitive keywords' },
  { id: 'Heuristic', desc: 'Entropy analysis — catches unknown secrets' },
];

const ALL_CATS = CATEGORIES.map(c => c.id);

const SENS = {
  low: { label: 'Low', desc: 'Only high & critical severity. Fewer alerts, may miss subtle leaks.' },
  medium: { label: 'Medium', desc: 'Balanced. Catches medium, high, and critical. Recommended.' },
  high: { label: 'High', desc: 'Maximum protection. Detects all patterns including low-risk ones.' },
};

const PLATFORMS = [
  'ChatGPT', 'Gemini', 'Claude', 'Copilot',
  'Poe', 'HuggingFace', 'Mistral', 'Perplexity',
];

// ── Helpers ──
function fmt(n = 0) {
  if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
  return String(n);
}

// ══════════════════════════════════
// Dashboard
// ══════════════════════════════════
function Dashboard({ stats, activity, enabled, onClear }) {
  const S = stats || {};
  const score = Math.max(0, 100 - ((S.threatsDetected || 0) * 8));
  const scoreColor = score > 80 ? '#10b981' : score > 50 ? '#f59e0b' : '#ef4444';

  const termRef = React.useRef(null);
  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = 0;
  }, [activity]);

  return (
    <div className="dashboard-advanced">
      {/* Security Radar */}
      <div className={`radar-card anim-in ${!enabled ? 'off' : ''}`}>
        <div className="radar-left">
          <div className={`radar-ring ${score < 80 && enabled ? 'pulse-alert' : ''}`} style={{ borderColor: enabled ? scoreColor : '#475569' }}>
            <div className="radar-score" style={{ color: enabled ? scoreColor : '#475569' }}>{enabled ? score : 'OFF'}</div>
          </div>
        </div>
        <div className="radar-right">
          <div className="radar-title">{enabled ? 'System Security Posture' : 'Protection Disabled'}</div>
          <div className="radar-desc">
            {!enabled ? 'Enable to start monitoring' : S.threatsDetected === 0 ? 'Optimal. No leaks detected.' : 'Vulnerabilities detected & blocked.'}
          </div>
          <div className="radar-stats">
            <div><span style={{ color: enabled ? '#10b981' : '#475569' }}>{fmt(S.totalScans)}</span> Scans</div>
            <div><span style={{ color: enabled ? '#ef4444' : '#475569' }}>{fmt(S.threatsDetected)}</span> Threats</div>
            <div><span style={{ color: enabled ? '#10b981' : '#475569' }}>{fmt(S.threatsBlocked)}</span> Blocked</div>
          </div>
        </div>
      </div>

      {/* Terminal Log */}
      <div className="section-title" style={{ marginTop: '14px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: 6, color: '#10b981' }}>
          <Icon name="terminal" size={12} color="#10b981" /> LIVE INTERCEPTION LOG
        </span>
        {activity && activity.length > 0 && <span className="btn-clear" onClick={onClear}>[CLEAR]</span>}
      </div>

      <div className="terminal-window">
        <div className="term-header">
          <span className="term-dot r"></span><span className="term-dot y"></span><span className="term-dot g"></span>
          <span className="term-title">root@safeprompt:~# tail -f /var/log/interceptions</span>
        </div>
        <div className="term-body" ref={termRef}>
          {(!activity || activity.length === 0) ? (
            <div className="term-line">
              <span className="t-time">[{new Date().toLocaleTimeString()}]</span>
              <span className="t-sys"> SYSTEM_READY</span>: SafePrompt monitoring active. Awaiting input stream...
            </div>
          ) : (
            activity.map((a, i) => {
              const actionLabel = a.action === 'redacted'
                ? 'INTERCEPTED & REDACTED'
                : a.action === 'blocked'
                  ? 'INTERCEPTED & BLOCKED'
                  : 'INTERCEPTED';
              return (
                <div className="term-item anim-type" key={i}>
                  <div className="term-line">
                    <span className="t-time">[{new Date(a.timestamp).toLocaleTimeString()}]</span>
                    <span className="t-warn"> [DETECT]</span> {a.findingsCount} threat(s) on <span className="t-site">{a.site}</span>
                  </div>
                  <div className="term-line indent">
                    &rarr; <span className="t-lbl">Details:</span> <span className="t-crit">{a.specificTypes?.join(', ') || a.categories?.join(', ')}</span>
                  </div>
                  <div className="term-line indent">
                    &rarr; <span className="t-lbl">Action:</span> <span className={`t-act ${a.action === 'redacted' || a.action === 'blocked' ? 't-act-redacted' : ''}`}>{actionLabel}</span>
                  </div>
                </div>
              );
            })
          )}
          <div className="term-line"><span className="cursor-blink">|</span></div>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════
// Settings
// ══════════════════════════════════
function Settings({ sensitivity, enabledCats, categoryCounts, onSens, onCatToggle }) {
  const sensMap = { low: 0, medium: 1, high: 2 };
  const revSensMap = ['low', 'medium', 'high'];

  return (
    <div>
      <div className="section-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <Icon name="settings" size={12} color="var(--text-muted)" /> Detection Sensitivity
      </div>
      <div className="sens-card anim-in">
        <div className="sens-head">
          <span className="sens-lbl">Sensitivity Level</span>
          <span className={`sens-pill ${sensitivity}`}>{SENS[sensitivity]?.label}</span>
        </div>
        <input
          type="range" min="0" max="2" className="slider"
          value={sensMap[sensitivity] ?? 1}
          onChange={e => onSens(revSensMap[e.target.value])}
        />
        <div className="sens-desc">{SENS[sensitivity]?.desc}</div>
      </div>

      <div className="cat-header-row">
        <div className="section-title" style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 6 }}>
          <Icon name="shield" size={12} color="var(--text-muted)" /> Detection Categories
        </div>
        <span className="cat-count-badge">{enabledCats.size}/{CATEGORIES.length} active</span>
      </div>
      <div style={{ marginTop: 8 }}>
        {CATEGORIES.map(cat => (
          <div className="cat-item" key={cat.id}>
            <div className="cat-left">
              <span className="cat-icon-wrap">
                <Icon name={CAT_ICONS[cat.id] || 'shield'} size={14} color="var(--accent)" />
              </span>
              <div>
                <div className="cat-name">{cat.id}</div>
                <div className="cat-desc">{cat.desc}</div>
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {categoryCounts?.[cat.id] > 0 && (
                <span className="count-dot">{categoryCounts[cat.id]}</span>
              )}
              <label className="tog-sm">
                <input type="checkbox" checked={enabledCats.has(cat.id)} onChange={() => onCatToggle(cat.id)} />
                <span className="tog-track" />
                <span className="tog-thumb" />
              </label>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ══════════════════════════════════
// About
// ══════════════════════════════════
function About() {
  return (
    <div>
      <div className="about-hero anim-in">
        <div className="about-logo-wrap">
          <Icon name="shield" size={36} color="#fff" />
        </div>
        <div className="about-name">SafePrompt</div>
        <div className="about-ver">v2.0 Beta · Enterprise Zero-Trust Edition</div>
        <div className="about-desc">
          Browser-based protection against sensitive data leakage in AI prompts.
          All scanning happens locally — your data never leaves your browser.
        </div>
        <div className="feature-grid">
          {[
            '130+ regex patterns across 16 detection categories',
            'Contextual scanner: 100+ sensitive keywords detected',
            'Shannon entropy analysis catches unknown secrets',
            'Real-time monitoring on 8+ AI platforms',
            '100% local processing — zero data transmitted',
            'Auto-redaction strips sensitive data instantly',
            'Email, phone, SSN, PAN, Aadhaar, financial data',
            'Medical/HIPAA, legal markings, infrastructure keys',
          ].map((f, i) => (
            <div className="feature-row" key={i}>
              <span className="feature-check-icon"><Icon name="check" size={12} color="#10b981" /></span>
              {f}
            </div>
          ))}
        </div>
      </div>

      <div className="section-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <Icon name="network" size={12} color="var(--text-muted)" /> Supported AI Platforms
      </div>
      <div className="platforms-wrap">
        {PLATFORMS.map((name, i) => (
          <div className="platform-card" key={i}>
            <Icon name="terminal" size={13} color="var(--accent)" />
            <span>{name}</span>
            <span className="platform-status">Active</span>
          </div>
        ))}
      </div>


    </div>
  );
}

// ══════════════════════════════════
// Root App
// ══════════════════════════════════
export default function App() {
  const [tab, setTab] = useState('dashboard');
  const [enabled, setEnabled] = useState(true);
  const [sensitivity, setSensitivity] = useState('medium');
  const [enabledCats, setEnabledCats] = useState(new Set(ALL_CATS));
  const [stats, setStats] = useState({ totalScans: 0, threatsDetected: 0, threatsBlocked: 0, sessionsProtected: 0, lastDetection: null, categoryCounts: {} });
  const [activity, setActivity] = useState([]);

  useEffect(() => {
    (async () => {
      const r = await storage.get(['enabled', 'sensitivityLevel', 'enabledCategories', 'stats', 'recentActivity']);
      if (r.enabled !== undefined) setEnabled(r.enabled);
      if (r.sensitivityLevel) setSensitivity(r.sensitivityLevel);
      if (r.enabledCategories) setEnabledCats(new Set(r.enabledCategories));
      if (r.stats) setStats(r.stats);
      if (r.recentActivity) setActivity(r.recentActivity);
    })();

    const iv = setInterval(async () => {
      const r = await storage.get(['stats', 'recentActivity']);
      if (r.stats) setStats(r.stats);
      if (r.recentActivity) setActivity(r.recentActivity);
    }, 3000);
    return () => clearInterval(iv);
  }, []);

  const saveSettings = useCallback(async (patch) => {
    await storage.set(patch);
    await sendMsg('UPDATE_SETTINGS', patch);
  }, []);

  const handleMasterToggle = async () => {
    const next = !enabled;
    setEnabled(next);
    await saveSettings({ enabled: next });
  };
  const handleSensitivity = async (val) => {
    setSensitivity(val);
    await saveSettings({ sensitivityLevel: val });
  };
  const handleCatToggle = async (cat) => {
    const next = new Set(enabledCats);
    if (next.has(cat)) next.delete(cat); else next.add(cat);
    setEnabledCats(next);
    await saveSettings({ enabledCategories: [...next] });
  };
  const handleClear = async () => {
    await sendMsg('CLEAR_STATS');
    setStats({ totalScans: 0, threatsDetected: 0, threatsBlocked: 0, sessionsProtected: 0, lastDetection: null, categoryCounts: {} });
    setActivity([]);
  };

  const NAV_TABS = [
    { id: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
    { id: 'settings', label: 'Settings', icon: 'settings' },
    { id: 'about', label: 'About', icon: 'info' },
  ];

  return (
    <div id="app">
      {/* Header */}
      <div className="header">
        <div className="header-brand">
          <div className="header-logo">
            <Icon name="shield" size={20} color="#fff" />
          </div>
          <div>
            <div className="header-name">SafePrompt</div>
            <div className="header-ver">v2.0 Beta — Enterprise Zero-Trust AI Shield</div>
          </div>
        </div>
        <div className="header-right">
          <span className={`master-label${enabled ? '' : ' off'}`}>{enabled ? 'ON' : 'OFF'}</span>
          <label className="toggle" title="Toggle protection">
            <input type="checkbox" checked={enabled} onChange={handleMasterToggle} />
            <span className="toggle-track" />
            <span className="toggle-thumb" />
          </label>
        </div>
      </div>

      {/* Nav */}
      <nav className="nav">
        {NAV_TABS.map(t => (
          <button key={t.id} className={`nav-tab${tab === t.id ? ' active' : ''}`} onClick={() => setTab(t.id)}>
            <Icon name={t.icon} size={13} color={tab === t.id ? 'var(--accent)' : 'var(--text-faint)'} />
            {t.label}
          </button>
        ))}
      </nav>

      {/* Panels */}
      <div className={`tab-panel${tab === 'dashboard' ? ' active' : ''}`} id="tab-dashboard">
        <Dashboard stats={stats} activity={activity} enabled={enabled} onClear={handleClear} />
      </div>
      <div className={`tab-panel${tab === 'settings' ? ' active' : ''}`} id="tab-settings">
        <Settings sensitivity={sensitivity} enabledCats={enabledCats} categoryCounts={stats.categoryCounts} onSens={handleSensitivity} onCatToggle={handleCatToggle} />
      </div>
      <div className={`tab-panel${tab === 'about' ? ' active' : ''}`} id="tab-about">
        <About />
      </div>
    </div>
  );
}
