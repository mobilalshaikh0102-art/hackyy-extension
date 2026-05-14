/**
 * SafePrompt — Content Script (3-Layer Detection Engine)
 * Works directly from the extension folder — no build step needed.
 */

(function () {
  'use strict';

  // ── Config ──
  const DEBOUNCE_MS = 500;
  const MIN_LEN = 3; // lowered so scans fire earlier while typing

  // ── Early-warning API key prefixes — detected the MOMENT they appear ──
  // Even a partial key fragment is enough to warn the user.
  const EARLY_WARNING_PREFIXES = [
    { prefix: 'sk-', name: 'OpenAI API Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'sk-ant-', name: 'Anthropic Claude Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'sk-proj-', name: 'OpenAI Project Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'AIza', name: 'Google API Key', severity: 'high', category: 'API Keys' },
    { prefix: 'AKIA', name: 'AWS Access Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'ASIA', name: 'AWS Temporary Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'ghp_', name: 'GitHub Personal Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'gho_', name: 'GitHub OAuth Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'ghs_', name: 'GitHub App Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'ghr_', name: 'GitHub Refresh Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'ghu_', name: 'GitHub User-to-Server', severity: 'critical', category: 'API Keys' },
    { prefix: 'github_pat_', name: 'GitHub Fine-Grained PAT', severity: 'critical', category: 'API Keys' },
    { prefix: 'glpat-', name: 'GitLab Access Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'xoxb-', name: 'Slack Bot Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'xoxp-', name: 'Slack User Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'xoxa-', name: 'Slack App Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'xoxr-', name: 'Slack Refresh Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'xoxs-', name: 'Slack Internal Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'SG.', name: 'SendGrid API Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'hf_', name: 'HuggingFace Token', severity: 'high', category: 'API Keys' },
    { prefix: 'dop_v1_', name: 'DigitalOcean Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'npm_', name: 'npm Access Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'shpat_', name: 'Shopify Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'lin_api_', name: 'Linear API Key', severity: 'high', category: 'API Keys' },
    { prefix: 'pul-', name: 'Pulumi Access Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'pypi-AgEI', name: 'PyPI Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'pat[', name: 'Airtable Token', severity: 'critical', category: 'API Keys' },
    { prefix: 'pk.ey', name: 'Mapbox Token', severity: 'medium', category: 'API Keys' },
    { prefix: 'eyJhbGci', name: 'JWT / Supabase Key', severity: 'high', category: 'API Keys' },
    { prefix: 'eyJ', name: 'JWT Token', severity: 'critical', category: 'Auth Tokens' },
    { prefix: 'Bearer ', name: 'Bearer Auth Token', severity: 'critical', category: 'Auth Tokens' },
    { prefix: 'sq0atp-', name: 'Square API Key', severity: 'critical', category: 'API Keys' },
    { prefix: 'sq0csp-', name: 'Square API Secret', severity: 'critical', category: 'API Keys' },
    { prefix: '-----BEGIN', name: 'Private Key / Certificate', severity: 'critical', category: 'Private Keys' },
  ];

  /**
   * Fast early-warning scan: checks if the text contains any known API key prefix.
   * Returns a synthetic finding array or empty array.
   * This fires IMMEDIATELY (no debounce) so the warning appears as soon as
   * the user types even the prefix of a secret.
   */
  function scanEarlyWarnings(text) {
    if (!isEnabled) return [];
    const findings = [];
    const ltext = text; // keep original case for prefix matching
    for (const { prefix, name, severity, category } of EARLY_WARNING_PREFIXES) {
      if (!enabledCategories.has(category)) continue;
      const idx = ltext.indexOf(prefix);
      if (idx === -1) continue;
      // Extract up to 60 chars from the match point for the snippet
      const snippet = ltext.slice(idx, idx + 60);
      findings.push({
        type: name + ' (partial — key detected while typing)',
        category,
        severity,
        match: snippet,
        redacted: redact(snippet),
        position: idx,
        length: snippet.length,
        description: `API key prefix "${prefix}" detected — stop typing and remove this secret before sending.`
      });
    }
    return findings;
  }

  // ── Country calling codes → name + valid national number lengths ──
  const COUNTRY_CODES = {
    '1': { name: 'USA/Canada', lens: [10] },
    '7': { name: 'Russia', lens: [10] },
    '20': { name: 'Egypt', lens: [10] },
    '27': { name: 'South Africa', lens: [9] },
    '30': { name: 'Greece', lens: [10] },
    '31': { name: 'Netherlands', lens: [9] },
    '32': { name: 'Belgium', lens: [9] },
    '33': { name: 'France', lens: [9] },
    '34': { name: 'Spain', lens: [9] },
    '36': { name: 'Hungary', lens: [9] },
    '39': { name: 'Italy', lens: [9, 10] },
    '40': { name: 'Romania', lens: [9, 10] },
    '41': { name: 'Switzerland', lens: [9] },
    '43': { name: 'Austria', lens: [10, 11, 13] },
    '44': { name: 'United Kingdom', lens: [10, 11] },
    '45': { name: 'Denmark', lens: [8] },
    '46': { name: 'Sweden', lens: [7, 8, 9, 10] },
    '47': { name: 'Norway', lens: [8] },
    '48': { name: 'Poland', lens: [9] },
    '49': { name: 'Germany', lens: [10, 11] },
    '51': { name: 'Peru', lens: [9] },
    '52': { name: 'Mexico', lens: [10] },
    '53': { name: 'Cuba', lens: [8] },
    '54': { name: 'Argentina', lens: [10] },
    '55': { name: 'Brazil', lens: [10, 11] },
    '56': { name: 'Chile', lens: [9] },
    '57': { name: 'Colombia', lens: [10] },
    '58': { name: 'Venezuela', lens: [10] },
    '60': { name: 'Malaysia', lens: [9, 10] },
    '61': { name: 'Australia', lens: [9] },
    '62': { name: 'Indonesia', lens: [9, 10, 11, 12] },
    '63': { name: 'Philippines', lens: [10] },
    '64': { name: 'New Zealand', lens: [8, 9, 10] },
    '65': { name: 'Singapore', lens: [8] },
    '66': { name: 'Thailand', lens: [9] },
    '81': { name: 'Japan', lens: [10, 11] },
    '82': { name: 'South Korea', lens: [9, 10] },
    '84': { name: 'Vietnam', lens: [9, 10] },
    '86': { name: 'China', lens: [11] },
    '90': { name: 'Turkey', lens: [10] },
    '91': { name: 'India', lens: [10] },
    '92': { name: 'Pakistan', lens: [10] },
    '93': { name: 'Afghanistan', lens: [9] },
    '94': { name: 'Sri Lanka', lens: [9] },
    '95': { name: 'Myanmar', lens: [8, 9, 10] },
    '98': { name: 'Iran', lens: [10] },
    '212': { name: 'Morocco', lens: [9] },
    '213': { name: 'Algeria', lens: [9] },
    '216': { name: 'Tunisia', lens: [8] },
    '218': { name: 'Libya', lens: [9, 10] },
    '220': { name: 'Gambia', lens: [7] },
    '221': { name: 'Senegal', lens: [9] },
    '233': { name: 'Ghana', lens: [9] },
    '234': { name: 'Nigeria', lens: [10] },
    '249': { name: 'Sudan', lens: [9] },
    '250': { name: 'Rwanda', lens: [9] },
    '251': { name: 'Ethiopia', lens: [9] },
    '252': { name: 'Somalia', lens: [7, 8] },
    '254': { name: 'Kenya', lens: [9, 10] },
    '255': { name: 'Tanzania', lens: [9] },
    '256': { name: 'Uganda', lens: [9] },
    '260': { name: 'Zambia', lens: [9] },
    '263': { name: 'Zimbabwe', lens: [9] },
    '351': { name: 'Portugal', lens: [9] },
    '352': { name: 'Luxembourg', lens: [8, 9] },
    '353': { name: 'Ireland', lens: [7, 8, 9] },
    '354': { name: 'Iceland', lens: [7, 9] },
    '358': { name: 'Finland', lens: [9, 10] },
    '370': { name: 'Lithuania', lens: [8] },
    '371': { name: 'Latvia', lens: [8] },
    '372': { name: 'Estonia', lens: [7, 8] },
    '380': { name: 'Ukraine', lens: [9] },
    '381': { name: 'Serbia', lens: [8, 9] },
    '385': { name: 'Croatia', lens: [8, 9] },
    '386': { name: 'Slovenia', lens: [8] },
    '420': { name: 'Czech Republic', lens: [9] },
    '421': { name: 'Slovakia', lens: [9] },
    '852': { name: 'Hong Kong', lens: [8] },
    '853': { name: 'Macau', lens: [8] },
    '855': { name: 'Cambodia', lens: [8, 9] },
    '856': { name: 'Laos', lens: [8, 10] },
    '880': { name: 'Bangladesh', lens: [10] },
    '886': { name: 'Taiwan', lens: [9, 10] },
    '960': { name: 'Maldives', lens: [7] },
    '961': { name: 'Lebanon', lens: [7, 8] },
    '962': { name: 'Jordan', lens: [9] },
    '963': { name: 'Syria', lens: [9] },
    '964': { name: 'Iraq', lens: [10] },
    '965': { name: 'Kuwait', lens: [8] },
    '966': { name: 'Saudi Arabia', lens: [9] },
    '967': { name: 'Yemen', lens: [9] },
    '968': { name: 'Oman', lens: [8] },
    '970': { name: 'Palestine', lens: [9] },
    '971': { name: 'UAE', lens: [9] },
    '972': { name: 'Israel', lens: [9] },
    '973': { name: 'Bahrain', lens: [8] },
    '974': { name: 'Qatar', lens: [8] },
    '975': { name: 'Bhutan', lens: [8] },
    '976': { name: 'Mongolia', lens: [8] },
    '977': { name: 'Nepal', lens: [10] },
    '992': { name: 'Tajikistan', lens: [9] },
    '993': { name: 'Turkmenistan', lens: [8] },
    '994': { name: 'Azerbaijan', lens: [9] },
    '995': { name: 'Georgia', lens: [9] },
    '996': { name: 'Kyrgyzstan', lens: [9] },
    '998': { name: 'Uzbekistan', lens: [9] },
  };

  /**
   * Identify country from a phone number string.
   * Returns { country, code, valid } or null if not identifiable.
   */
  function identifyCountry(phoneStr) {
    const digits = phoneStr.replace(/[\s\-().+]/g, '');
    // Try matching 3-digit, 2-digit, then 1-digit country codes
    for (const len of [3, 2, 1]) {
      const code = digits.slice(0, len);
      const info = COUNTRY_CODES[code];
      if (info) {
        const national = digits.slice(len);
        const valid = info.lens.includes(national.length);
        return { country: info.name, code, nationalLen: national.length, valid, expectedLens: info.lens };
      }
    }
    return null;
  }
  let isEnabled = true;
  let sensitivityLevel = 'medium';
  let enabledCategories = new Set([
    'API Keys', 'Passwords', 'Auth Tokens', 'Private Keys', 'Financial', 'PII',
    'Connection Strings', 'Cloud Secrets', 'Encryption', 'Network', 'Medical',
    'Legal', 'Code Secrets', 'Authentication', 'Contextual', 'Heuristic'
  ]);
  let currentOverlay = null;
  let currentFindings = [];
  let scanTimer = null;

  // ══════════════════════════════════════════════════════
  // LAYER 1 — KNOWN REGEX PATTERNS (130+ patterns)
  // ══════════════════════════════════════════════════════
  const PATTERNS = [
    // API Keys
    { n: 'AWS Access Key', r: /(?:AKIA|ASIA)[0-9A-Z]{16}/g, s: 'critical', c: 'API Keys', d: 'Amazon AWS access key' },
    { n: 'AWS Secret Key', r: /(?:aws_secret(?:_access)?_key|secret_access_key)\s*[=:]\s*[A-Za-z0-9\/+=]{40}/gi, s: 'critical', c: 'API Keys', d: 'AWS secret access key' },
    { n: 'Google API Key', r: /AIza[0-9A-Za-z\-_]{35}/g, s: 'high', c: 'API Keys', d: 'Google Cloud API key' },
    { n: 'OpenAI Key', r: /sk-(?:proj-)?[A-Za-z0-9]{20,}/g, s: 'critical', c: 'API Keys', d: 'OpenAI API key' },
    { n: 'Stripe Key', r: /[sp]k_(?:live|test)_[0-9a-zA-Z]{24,}/g, s: 'critical', c: 'API Keys', d: 'Stripe API key' },
    { n: 'GitHub Token', r: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}/g, s: 'critical', c: 'API Keys', d: 'GitHub personal access token' },
    { n: 'GitHub PAT', r: /github_pat_[A-Za-z0-9_]{22,}/g, s: 'critical', c: 'API Keys', d: 'GitHub fine-grained PAT' },
    { n: 'GitLab Token', r: /glpat-[A-Za-z0-9\-_]{20,}/g, s: 'critical', c: 'API Keys', d: 'GitLab access token' },
    { n: 'Slack Token', r: /xox[bpras]-[0-9A-Za-z\-]{24,}/g, s: 'critical', c: 'API Keys', d: 'Slack API token' },
    { n: 'Slack Webhook', r: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{24,}/g, s: 'high', c: 'API Keys', d: 'Slack webhook URL' },
    { n: 'Discord Token', r: /[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}/g, s: 'critical', c: 'API Keys', d: 'Discord bot token' },
    { n: 'Discord Webhook', r: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+/g, s: 'high', c: 'API Keys', d: 'Discord webhook' },
    { n: 'Twilio SID', r: /AC[a-zA-Z0-9]{32}/g, s: 'high', c: 'API Keys', d: 'Twilio Account SID' },
    { n: 'Twilio Key', r: /SK[0-9a-fA-F]{32}/g, s: 'high', c: 'API Keys', d: 'Twilio API key' },
    { n: 'SendGrid Key', r: /SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{43,}/g, s: 'critical', c: 'API Keys', d: 'SendGrid API key' },
    { n: 'Mailgun Key', r: /key-[0-9a-zA-Z]{32}/g, s: 'high', c: 'API Keys', d: 'Mailgun API key' },
    { n: 'Anthropic Key', r: /sk-ant-[A-Za-z0-9\-_]{40,}/g, s: 'critical', c: 'API Keys', d: 'Anthropic Claude key' },
    { n: 'HuggingFace Token', r: /hf_[A-Za-z0-9]{34,}/g, s: 'high', c: 'API Keys', d: 'HuggingFace token' },
    { n: 'DigitalOcean Token', r: /dop_v1_[a-f0-9]{64}/g, s: 'critical', c: 'API Keys', d: 'DigitalOcean token' },
    { n: 'npm Token', r: /npm_[A-Za-z0-9]{36}/g, s: 'critical', c: 'API Keys', d: 'npm access token' },
    { n: 'Shopify Token', r: /shpat_[a-fA-F0-9]{32}/g, s: 'critical', c: 'API Keys', d: 'Shopify access token' },
    { n: 'Mapbox Token', r: /pk\.ey[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+/g, s: 'medium', c: 'API Keys', d: 'Mapbox token' },
    { n: 'Supabase JWT', r: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+/g, s: 'high', c: 'API Keys', d: 'Supabase/JWT key' },
    { n: 'PyPI Token', r: /pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}/g, s: 'critical', c: 'API Keys', d: 'PyPI token' },
    { n: 'Linear Key', r: /lin_api_[A-Za-z0-9]{40,}/g, s: 'high', c: 'API Keys', d: 'Linear API key' },
    { n: 'Firebase Key', r: /AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}/g, s: 'critical', c: 'API Keys', d: 'Firebase Cloud Messaging key' },
    { n: 'Cloudinary Key', r: /cloudinary:\/\/[0-9]+:[A-Za-z0-9_-]+@[a-z0-9-]+/g, s: 'high', c: 'API Keys', d: 'Cloudinary URL with credentials' },
    { n: 'Square Key', r: /sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43}/g, s: 'critical', c: 'API Keys', d: 'Square API key' },
    { n: 'Datadog Key', r: /(?:dd-api-key|DATADOG_API_KEY|DD_API_KEY)[=:\s]+[a-fA-F0-9]{32}/gi, s: 'critical', c: 'API Keys', d: 'Datadog API key' },
    { n: 'Notion Token', r: /secret_[A-Za-z0-9]{43}/g, s: 'critical', c: 'API Keys', d: 'Notion integration token' },
    { n: 'Airtable Key', r: /pat[A-Za-z0-9]{14}\.[a-f0-9]{64}/g, s: 'critical', c: 'API Keys', d: 'Airtable personal access token' },
    { n: 'Pinecone Key', r: /[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/g, s: 'medium', c: 'API Keys', d: 'Pinecone API key (UUID format)' },
    { n: 'Vercel Token', r: /(?:vercel_token|VERCEL_TOKEN)[=:\s]+[A-Za-z0-9]{24}/gi, s: 'critical', c: 'API Keys', d: 'Vercel API token' },
    { n: 'Netlify Token', r: /(?:netlify)[_-](?:token|api)[=:\s]+[a-f0-9]{40}/gi, s: 'critical', c: 'API Keys', d: 'Netlify auth token' },
    { n: 'Terraform API Token', r: /[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{67}/g, s: 'critical', c: 'API Keys', d: 'Terraform Cloud / HCP API token' },
    { n: 'Vault Token', r: /(?:s|hvs|hvb|hvr)\.[A-Za-z0-9]{24,}/g, s: 'critical', c: 'API Keys', d: 'HashiCorp Vault token' },
    { n: 'Pulumi Token', r: /pul-[a-f0-9]{40}/g, s: 'critical', c: 'API Keys', d: 'Pulumi access token' },
    // Bare/unlabeled key assignment — catches ANY variable name holding a key-shaped value
    // This is the key pattern for code: const myVar = "sk-abc123..." or token = 'ghp_xyz...'
    { n: 'Hardcoded API Value', r: /(?:const|let|var|def|val|export)\s+\w+\s*=\s*["'](?:sk-|ghp_|ghs_|AIza|AKIA|SG\.|xox[bpas]-|eyJ)[A-Za-z0-9\-_.+/]{16,}["']/gi, s: 'critical', c: 'API Keys', d: 'Hardcoded API key/token in variable assignment' },
    // Env file style: ANY_NAME=sk-... or ANY_NAME="long-secret"
    { n: 'Env File Secret', r: /^[A-Z_][A-Z0-9_]{2,}=["']?(?:sk-|ghp_|ghs_|AIza|AKIA|SG\.|xox|eyJ)[A-Za-z0-9\-_.]{16,}["']?$/gim, s: 'critical', c: 'API Keys', d: 'Secret in .env file format' },

    // Passwords
    { n: 'Password Assignment', r: /(?:password|passwd|pwd|pass|passphrase)\s*[=:]\s*['"]?[^\s'"]{3,}['"]?/gi, s: 'critical', c: 'Passwords', d: 'Plaintext password' },
    { n: 'Password in URL', r: /(?:https?|ftp):\/\/[^:]+:[^@\s]{3,}@[^\s]+/g, s: 'critical', c: 'Passwords', d: 'Credentials in URL' },
    { n: 'Basic Auth Header', r: /(?:Authorization|authorization)\s*[=:]\s*['"]?Basic\s+[A-Za-z0-9+\/=]{8,}['"]?/g, s: 'critical', c: 'Passwords', d: 'HTTP Basic auth' },
    { n: 'Hardcoded Credential', r: /(?:const|let|var|def|val)\s+\w*(?:password|passwd|pwd|secret|token)\w*\s*=\s*['"][^'"]{3,}['"]/gi, s: 'critical', c: 'Passwords', d: 'Hardcoded password in code' },

    // Auth Tokens
    { n: 'JWT Token', r: /eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+/g, s: 'critical', c: 'Auth Tokens', d: 'JSON Web Token (JWT)' },
    { n: 'Bearer Token', r: /(?:Bearer|bearer)\s+[A-Za-z0-9\-_\.~+\/]+=*/g, s: 'critical', c: 'Auth Tokens', d: 'Bearer auth token' },
    { n: 'OAuth Client Secret', r: /(?:client[_\-]?secret|CLIENT[_\-]?SECRET)\s*[=:]\s*['"]?[A-Za-z0-9\-_]{16,}['"]?/g, s: 'critical', c: 'Auth Tokens', d: 'OAuth client secret' },
    { n: 'Session Token', r: /(?:session[_\-]?(?:token|id|key))\s*[=:]\s*['"]?[A-Za-z0-9\-_\.]{16,}['"]?/gi, s: 'high', c: 'Auth Tokens', d: 'Session token' },
    { n: 'Refresh Token', r: /(?:refresh[_\-]?token)\s*[=:]\s*['"]?[A-Za-z0-9\-_\.\/+=]{16,}['"]?/gi, s: 'critical', c: 'Auth Tokens', d: 'OAuth refresh token' },

    // Private Keys
    { n: 'RSA Private Key', r: /-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA )?PRIVATE KEY-----/g, s: 'critical', c: 'Private Keys', d: 'RSA private key' },
    { n: 'EC Private Key', r: /-----BEGIN EC PRIVATE KEY-----[\s\S]{20,}?-----END EC PRIVATE KEY-----/g, s: 'critical', c: 'Private Keys', d: 'EC private key' },
    { n: 'SSH Private Key', r: /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]{20,}?-----END OPENSSH PRIVATE KEY-----/g, s: 'critical', c: 'Private Keys', d: 'SSH private key' },
    { n: 'PGP Private Key', r: /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]{20,}?-----END PGP PRIVATE KEY BLOCK-----/g, s: 'critical', c: 'Private Keys', d: 'PGP private key' },
    { n: 'Certificate', r: /-----BEGIN CERTIFICATE-----[\s\S]{20,}?-----END CERTIFICATE-----/g, s: 'medium', c: 'Private Keys', d: 'X.509 certificate' },

    // Financial
    { n: 'Credit Card', r: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|3(?:0[0-5]|[68][0-9])[0-9]{11})\b/g, s: 'critical', c: 'Financial', d: 'Credit/debit card number' },
    { n: 'Card with Dashes', r: /\b(?:\d{4}[\s\-]){3}\d{4}\b/g, s: 'critical', c: 'Financial', d: 'Card number with separators' },
    { n: 'CVV', r: /(?:cvv|cvc|cv2|security[_\-\s]?code)\s*[=:]\s*['"]?\d{3,4}['"]?/gi, s: 'critical', c: 'Financial', d: 'Card CVV code' },
    { n: 'Bank Account', r: /(?:account[_\-\s]?(?:number|no|num)|acct[_\-\s]?(?:no|num))\s*[=:]\s*['"]?\d{8,17}['"]?/gi, s: 'critical', c: 'Financial', d: 'Bank account number' },
    { n: 'IBAN', r: /\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?){0,16}\b/g, s: 'critical', c: 'Financial', d: 'International Bank Account Number' },
    { n: 'SWIFT/BIC', r: /(?:swift|bic)[_\-\s]?(?:code)?\s*[=:]\s*['"]?[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?['"]?/gi, s: 'high', c: 'Financial', d: 'SWIFT/BIC code' },
    { n: 'Bitcoin Address', r: /\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b/g, s: 'medium', c: 'Financial', d: 'Bitcoin wallet address' },
    { n: 'Ethereum Address', r: /\b0x[a-fA-F0-9]{40}\b/g, s: 'medium', c: 'Financial', d: 'Ethereum wallet address' },

    // PII
    { n: 'Email Address', r: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g, s: 'high', c: 'PII', d: 'Email address' },
    // --- PHONE DETECTION (global, all countries) ---
    // 1. Labeled phone: keyword + number (catches any country format)
    { n: 'Phone Number (Labeled)', r: /(?:phone|mobile|tel|cell|fax|contact|whatsapp|viber|signal|ph|mob)\s*[#:\-=.\s]+\+?[\d][\d\s\-\.()]{7,20}\d/gi, s: 'high', c: 'PII', d: 'Phone number with label (global)' },
    // 2. International: +countrycode followed by any digit string (with or without separators)
    { n: 'International Phone', r: /\+[1-9]\d{0,2}[\s\-.]?[\d][\d\s\-().]{5,18}\d\b/g, s: 'high', c: 'PII', d: 'International phone number (all countries)' },
    // 3. Indian Mobile (needs +91/91/0 prefix, validated in isFP)
    { n: 'Indian Mobile', r: /(?:\+91[\s\-]?|91[\s\-]?|0)[6-9]\d{9}\b/g, s: 'high', c: 'PII', d: 'Indian mobile number' },
    // 4. US Phone: lookbehind prevents matching after international country code like +968
    { n: 'US Phone', r: /(?<!\+\d{1,3}\s?)(?:\+?1[\-.\s]?)?\(?[2-9]\d{2}\)?[\-.\s]?[2-9]\d{2}[\-.\s]?\d{4}\b/g, s: 'medium', c: 'PII', d: 'US/Canada phone number' },
    { n: 'SSN', r: /\b\d{3}[\-\s]\d{2}[\-\s]\d{4}\b/g, s: 'critical', c: 'PII', d: 'Social Security Number' },
    // Passport: labeled form (passport no: A1234567) AND bare Indian passport format (letter + 7 digits)
    { n: 'Passport Number', r: /(?:passport[_\-\s]?(?:number|no|num|#))[\s=:]*[A-Z0-9]{6,9}/gi, s: 'critical', c: 'PII', d: 'Passport number (labeled)' },
    { n: 'Indian Passport', r: /\b[A-Z][1-9]\d{6}\b/g, s: 'critical', c: 'PII', d: 'Indian passport number (1 letter + 7 digits)' },
    { n: 'Driver License', r: /(?:driver'?s?[_\-\s]?licen[sc]e[_\-\s]?(?:number|no|num)?|DL[_\-\s]?(?:number|no|num))\s*[=:]\s*['"]?[A-Z0-9]{4,12}['"]?/gi, s: 'critical', c: 'PII', d: "Driver's license" },
    { n: 'Date of Birth', r: /(?:date[_\-\s]?of[_\-\s]?birth|dob|birth[_\-\s]?date)\s*[=:]\s*['"]?\d{1,4}[\-\/\.]\d{1,2}[\-\/\.]\d{1,4}['"]?/gi, s: 'high', c: 'PII', d: 'Date of birth' },
    { n: 'Aadhaar Number', r: /\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b/g, s: 'critical', c: 'PII', d: 'Indian Aadhaar number' },
    // PAN Card: case-insensitive, 4th char validates entity type
    { n: 'PAN Card', r: /\b[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z]\b/gi, s: 'high', c: 'PII', d: 'Indian PAN card' },
    { n: 'Tax ID / EIN', r: /(?:tax[_\-\s]?(?:id|identification)|EIN|TIN)\s*[=:]\s*['"]?\d{2}[\-\s]?\d{7}['"]?/gi, s: 'critical', c: 'PII', d: 'Tax ID number' },
    { n: 'Full Name', r: /(?:full[_\-\s]?name|first[_\-\s]?name|last[_\-\s]?name|surname|student[_\-\s]?name|candidate[_\-\s]?name|applicant[_\-\s]?name)\s*[=:\-]\s*['"]?[A-Z][a-z]+(?:\s+[A-Za-z]+)+['"]?/gi, s: 'high', c: 'PII', d: 'Personal name' },

    // ── Form-field PII (personal details forms, government docs, IDs) ──
    { n: 'Person Name (Form)', r: /\bname\s*[:\-\|]\s*([A-Z][a-z]{1,20}\s+[A-Z][a-z]{1,25}(?:\s+[A-Z][a-z]{1,20})?)\b/gi, s: 'high', c: 'PII', d: 'Full name in form field' },
    // Date of Birth — covers all formats with any label form uses
    { n: 'Date of Birth', r: /(?:d\.?o\.?b|date\s*of\s*birth|birth\s*date|born\s*on|dob)\s*[:\-\|]?\s*\d{1,2}[\-\/\. ]\d{1,2}[\-\/\. ]\d{2,4}/gi, s: 'high', c: 'PII', d: 'Date of birth' },
    // Date only (bare DD/MM/YYYY or MM-DD-YYYY in forms)
    { n: 'Date Value (Form)', r: /\b(?:0?[1-9]|[12]\d|3[01])[\-\/](0?[1-9]|1[0-2])[\-\/](19|20)\d{2}\b/g, s: 'medium', c: 'PII', d: 'Date value in form (may be DOB or reference date)' },
    // Bare Indian Mobile (10 digits starting with 6-9, no prefix needed)
    { n: 'Indian Mobile (Bare)', r: /\b[6-9]\d{9}\b/g, s: 'high', c: 'PII', d: 'Indian mobile number (10-digit)' },
    // Physical address
    { n: 'Address', r: /(?:address|addr|residence|flat|plot|house|village|city|locality|district|pin\s*code|postal)\s*[:\-\|]\s*[^\n]{8,120}/gi, s: 'high', c: 'PII', d: 'Physical address details' },
    // Gender
    { n: 'Gender', r: /(?:gender|sex)\s*[:\-\|]\s*(?:male|female|other|m|f|transgender)\b/gi, s: 'medium', c: 'PII', d: 'Gender information' },
    // Nationality / Citizenship
    { n: 'Nationality', r: /(?:nationality|citizenship|country\s*of\s*origin)\s*[:\-\|]\s*[A-Za-z\s]{3,30}/gi, s: 'medium', c: 'PII', d: 'Nationality / citizenship' },
    // Religion / Caste
    { n: 'Religion / Caste', r: /(?:religion|caste|community|sub[-\s]?caste|denomination)\s*[:\-\|]\s*[A-Za-z\s]{2,30}/gi, s: 'high', c: 'PII', d: 'Religion or caste — sensitive personal information' },
    // Blood Group
    { n: 'Blood Group', r: /(?:blood\s*(?:group|type))\s*[:\-\|]?\s*(?:A|B|AB|O)[+-]/gi, s: 'medium', c: 'PII', d: 'Blood group — medical PII' },
    // Marital Status
    { n: 'Marital Status', r: /(?:marital\s*status|relationship\s*status)\s*[:\-\|]\s*(?:single|married|divorced|widowed|separated|unmarried|engaged)/gi, s: 'medium', c: 'PII', d: 'Marital status — personal information' },
    // Age
    { n: 'Age', r: /(?:^|\s)age\s*[:\-\|]\s*\d{1,3}(?:\s*(?:years?|yrs?))?\b/gim, s: 'low', c: 'PII', d: 'Age information' },
    // Occupation / Profession
    { n: 'Occupation', r: /(?:occupation|profession|designation|job\s*title|employment)\s*[:\-\|]\s*[A-Za-z\s]{3,60}/gi, s: 'low', c: 'PII', d: 'Occupation or profession' },
    // Father / Mother / Guardian name
    { n: 'Family Member Name', r: /(?:father'?s?\s*name|mother'?s?\s*name|guardian'?s?\s*name|parent'?s?\s*name|spouse\s*name)\s*[:\-\|]\s*[A-Z][a-z]+(?:\s+[A-Za-z]+)+/gi, s: 'high', c: 'PII', d: 'Family member personal name' },
    // Voter ID / Electoral Card
    { n: 'Voter ID', r: /(?:voter\s*(?:id|card|number)|electoral\s*(?:id|number)|epic\s*(?:no|number))\s*[:\-\|]?\s*[A-Z]{3}[0-9]{7}\b/gi, s: 'critical', c: 'PII', d: 'Indian Voter ID number' },
    // Indian Vehicle Registration
    { n: 'Vehicle Number', r: /\b[A-Z]{2}[0-9]{2}[A-Z]{1,2}[0-9]{4}\b/g, s: 'medium', c: 'PII', d: 'Indian vehicle registration number' },
    // Any labeled ID field
    { n: 'ID Number (Labeled)', r: /(?:id\s*(?:no|number|num)|identification\s*(?:no|number)|roll\s*(?:no|number)|registration\s*(?:no|number)|enrollment\s*(?:no|number))\s*[:\-\|]\s*[A-Z0-9\-\/]{4,20}/gi, s: 'medium', c: 'PII', d: 'Identification or registration number' },


    { n: 'PostgreSQL URI', r: /postgres(?:ql)?:\/\/[^\s'"<>]{8,}/gi, s: 'critical', c: 'Connection Strings', d: 'PostgreSQL connection' },
    { n: 'MySQL URI', r: /mysql:\/\/[^\s'"<>]{8,}/gi, s: 'critical', c: 'Connection Strings', d: 'MySQL connection' },
    { n: 'MongoDB URI', r: /mongodb(?:\+srv)?:\/\/[^\s'"<>]{8,}/gi, s: 'critical', c: 'Connection Strings', d: 'MongoDB connection' },
    { n: 'Redis URI', r: /rediss?:\/\/[^\s'"<>]{6,}/gi, s: 'critical', c: 'Connection Strings', d: 'Redis connection' },
    { n: 'SQL Server', r: /(?:Server|Data Source)\s*=\s*[^;]+;\s*(?:User ID|uid)\s*=\s*[^;]+;\s*(?:Password|pwd)\s*=\s*[^;]+/gi, s: 'critical', c: 'Connection Strings', d: 'SQL Server connection string' },
    { n: 'JDBC URI', r: /jdbc:[a-z]+:\/\/[^\s'"<>]{8,}/gi, s: 'critical', c: 'Connection Strings', d: 'JDBC connection' },
    { n: 'LDAP URI', r: /ldaps?:\/\/[^\s'"<>]{6,}/gi, s: 'high', c: 'Connection Strings', d: 'LDAP connection' },

    // Cloud Secrets
    { n: 'GCP Service Account', r: /"type"\s*:\s*"service_account"[\s\S]{1,200}?"private_key"/g, s: 'critical', c: 'Cloud Secrets', d: 'GCP service account key' },
    { n: 'Azure Storage Key', r: /(?:DefaultEndpointsProtocol|AccountKey)=[^\s;'"<>]+/g, s: 'critical', c: 'Cloud Secrets', d: 'Azure Storage credential' },
    { n: 'Docker Password', r: /(?:docker[_\-]?(?:password|passwd|token))\s*[=:]\s*['"]?[^\s'"]+['"]?/gi, s: 'critical', c: 'Cloud Secrets', d: 'Docker registry password' },
    { n: 'AWS ARN', r: /arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:\d{12}:[^\s'"<>]+/g, s: 'medium', c: 'Cloud Secrets', d: 'AWS Resource Name' },
    { n: 'S3 Bucket', r: /(?:https?:\/\/)?(?:[a-z0-9\-]+\.)?s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com[^\s'"<>]*/g, s: 'medium', c: 'Cloud Secrets', d: 'AWS S3 bucket URL' },
    { n: 'Env Variable Block', r: /^[A-Z][A-Z0-9_]{3,}\s*=\s*['"]?[^\s'"]{6,}['"]?\s*$/gm, s: 'high', c: 'Cloud Secrets', d: 'Environment variable (.env content)' },
    { n: 'CI/CD Secret', r: /(?:CI_|GITHUB_|GITLAB_|CIRCLE_|TRAVIS_|JENKINS_)(?:TOKEN|SECRET|KEY|PASSWORD)[A-Z_]*\s*[=:]\s*['"]?[^\s'"]+['"]?/g, s: 'critical', c: 'Cloud Secrets', d: 'CI/CD pipeline secret' },

    // Encryption
    { n: 'Encryption Key', r: /(?:encryption[_\-]?key|aes[_\-]?key|cipher[_\-]?key)\s*[=:]\s*['"]?[a-fA-F0-9]{32,}['"]?/gi, s: 'critical', c: 'Encryption', d: 'Encryption key (hex)' },
    { n: 'Bcrypt Hash', r: /\$2[aby]?\$\d{2}\$[A-Za-z0-9.\/]{53}/g, s: 'medium', c: 'Encryption', d: 'Bcrypt password hash' },

    // Network
    { n: 'Private IP', r: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g, s: 'medium', c: 'Network', d: 'Private/internal IP address' },
    { n: 'SSH Command', r: /ssh\s+(?:-[A-Za-z]\s+)*[A-Za-z0-9._]+@[A-Za-z0-9.\-]+/g, s: 'high', c: 'Network', d: 'SSH connection command' },
    { n: 'FTP Credentials', r: /ftp:\/\/[^:]+:[^@\s]{3,}@[^\s]+/g, s: 'critical', c: 'Network', d: 'FTP with credentials' },
    { n: 'Internal URL', r: /https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|internal|intranet|staging\.)[^\s'"<>]+/g, s: 'medium', c: 'Network', d: 'Internal/staging URL' },

    // Medical
    { n: 'Medical Record Number', r: /(?:MRN|medical[_\-\s]?record[_\-\s]?(?:number|no|num))\s*[=:]\s*['"]?[A-Z0-9\-]{4,}['"]?/gi, s: 'critical', c: 'Medical', d: 'Medical record number (HIPAA)' },
    { n: 'Insurance ID', r: /(?:insurance[_\-\s]?(?:id|number|no)|member[_\-\s]?id|policy[_\-\s]?(?:number|no))\s*[=:]\s*['"]?[A-Z0-9\-]{6,}['"]?/gi, s: 'critical', c: 'Medical', d: 'Health insurance ID' },

    // Legal
    { n: 'Confidential Marking', r: /\b(?:CONFIDENTIAL|PROPRIETARY|TRADE SECRET|TOP SECRET|CLASSIFIED|INTERNAL ONLY|DO NOT DISTRIBUTE|RESTRICTED|SENSITIVE)\b/g, s: 'high', c: 'Legal', d: 'Confidential document marking' },

    // Code Secrets
    { n: 'Webhook URL', r: /(?:webhook[_\-]?(?:url|endpoint))\s*[=:]\s*['"]?https?:\/\/[^\s'"]+['"]?/gi, s: 'high', c: 'Code Secrets', d: 'Webhook URL' },
    { n: 'Signing Secret', r: /(?:signing[_\-]?secret|SIGNING[_\-]?SECRET)\s*[=:]\s*['"]?[A-Za-z0-9\-_.\/+=]{16,}['"]?/g, s: 'critical', c: 'Code Secrets', d: 'Cryptographic signing secret' },
    { n: 'Seed Phrase', r: /(?:seed[_\-\s]?phrase|mnemonic|recovery[_\-\s]?phrase)\s*[=:]\s*['"]?(?:[a-z]+\s+){11,}[a-z]+['"]?/gi, s: 'critical', c: 'Code Secrets', d: 'Crypto seed/mnemonic phrase' },

    // Authentication
    { n: 'TOTP Secret', r: /(?:totp[_\-]?secret|2fa[_\-]?(?:secret|key)|otp[_\-]?secret)\s*[=:]\s*['"]?[A-Z2-7]{16,}['"]?/gi, s: 'critical', c: 'Authentication', d: 'TOTP / 2FA secret' },
    { n: 'Recovery Codes', r: /(?:recovery|backup)[_\-\s]?codes?\s*[=:]\s*['"]?\[?(?:\s*['"]?[A-Za-z0-9\-]+['"]?\s*,?\s*){2,}['"]?\]?/gi, s: 'critical', c: 'Authentication', d: 'Account recovery codes' },
    { n: 'PIN', r: /\b(?:pin|PIN)[_\-\s]?(?:number|code|num)?\s*[=:]\s*['"]?\d{4,8}['"]?/g, s: 'high', c: 'Authentication', d: 'PIN number' },
  ];

  // ══════════════════════════════════════════════════════
  // LAYER 2 — CONTEXTUAL KEYWORD SCANNER
  // Flags ANY value assigned to a sensitive keyword
  // ══════════════════════════════════════════════════════
  const SENSITIVE_KEYWORDS = [
    'api_key', 'apikey', 'api_secret', 'api_token', 'access_key', 'access_token', 'access_secret',
    'secret_key', 'secret_token', 'secret', 'private_key', 'private_token',
    'auth_key', 'auth_token', 'auth_secret', 'auth_password',
    'token', 'credential', 'credentials', 'password', 'passwd', 'pwd', 'pass', 'passphrase',
    'username', 'user_name', 'login', 'email', 'phone', 'mobile',
    'encryption_key', 'master_key', 'signing_key', 'hmac_secret', 'jwt_secret', 'jwt_key',
    'database_url', 'db_url', 'db_password', 'db_pass', 'db_user', 'connection_string', 'dsn',
    'smtp_password', 'smtp_pass', 'mail_password', 'sendgrid_key', 'mailgun_key',
    'aws_access_key', 'aws_secret', 'aws_key', 'aws_token',
    'azure_key', 'azure_secret', 'azure_token', 'azure_password',
    'gcp_key', 'google_key', 'google_secret', 'firebase_key', 'firebase_token',
    'stripe_key', 'stripe_secret', 'paypal_secret', 'paypal_token',
    'github_token', 'gitlab_token', 'bitbucket_token', 'npm_token',
    'slack_token', 'discord_token', 'twilio_sid', 'twilio_token',
    'ssh_key', 'ssh_password', 'ftp_password', 'ftp_pass', 'sftp_password',
    'vpn_password', 'proxy_password', 'proxy_key',
    'root_password', 'admin_password', 'admin_pass', 'admin_token',
    { kw: 'api_key', category: 'API Keys', severity: 'critical' },
    { kw: 'apikey', category: 'API Keys', severity: 'critical' },
    { kw: 'api_secret', category: 'API Keys', severity: 'critical' },
    { kw: 'api_token', category: 'API Keys', severity: 'critical' },
    { kw: 'access_key', category: 'API Keys', severity: 'critical' },
    { kw: 'access_token', category: 'API Keys', severity: 'critical' },
    { kw: 'access_secret', category: 'API Keys', severity: 'critical' },
    { kw: 'secret_key', category: 'API Keys', severity: 'critical' },
    { kw: 'secret_token', category: 'API Keys', severity: 'critical' },
    { kw: 'secret', category: 'API Keys', severity: 'critical' },
    { kw: 'private_key', category: 'Private Keys', severity: 'critical' },
    { kw: 'private_token', category: 'API Keys', severity: 'critical' },
    { kw: 'auth_key', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'auth_token', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'auth_secret', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'auth_password', category: 'Passwords', severity: 'critical' },
    { kw: 'token', category: 'Auth Tokens', severity: 'high' },
    { kw: 'credential', category: 'Auth Tokens', severity: 'high' },
    { kw: 'credentials', category: 'Auth Tokens', severity: 'high' },
    { kw: 'password', category: 'Passwords', severity: 'critical' },
    { kw: 'passwd', category: 'Passwords', severity: 'critical' },
    { kw: 'pwd', category: 'Passwords', severity: 'critical' },
    { kw: 'pass', category: 'Passwords', severity: 'critical' },
    { kw: 'passphrase', category: 'Passwords', severity: 'critical' },
    { kw: 'username', category: 'PII', severity: 'medium' },
    { kw: 'user_name', category: 'PII', severity: 'medium' },
    { kw: 'login', category: 'PII', severity: 'medium' },
    { kw: 'email', category: 'PII', severity: 'high' },
    { kw: 'phone', category: 'PII', severity: 'high' },
    { kw: 'mobile', category: 'PII', severity: 'high' },
    { kw: 'encryption_key', category: 'Encryption', severity: 'critical' },
    { kw: 'master_key', category: 'Encryption', severity: 'critical' },
    { kw: 'signing_key', category: 'Code Secrets', severity: 'critical' },
    { kw: 'hmac_secret', category: 'Code Secrets', severity: 'critical' },
    { kw: 'jwt_secret', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'jwt_key', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'database_url', category: 'Connection Strings', severity: 'critical' },
    { kw: 'db_url', category: 'Connection Strings', severity: 'critical' },
    { kw: 'db_password', category: 'Passwords', severity: 'critical' },
    { kw: 'db_pass', category: 'Passwords', severity: 'critical' },
    { kw: 'db_user', category: 'PII', severity: 'medium' },
    { kw: 'connection_string', category: 'Connection Strings', severity: 'critical' },
    { kw: 'dsn', category: 'Connection Strings', severity: 'critical' },
    { kw: 'smtp_password', category: 'Passwords', severity: 'critical' },
    { kw: 'smtp_pass', category: 'Passwords', severity: 'critical' },
    { kw: 'mail_password', category: 'Passwords', severity: 'critical' },
    { kw: 'sendgrid_key', category: 'API Keys', severity: 'critical' },
    { kw: 'mailgun_key', category: 'API Keys', severity: 'high' },
    { kw: 'aws_access_key', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'aws_secret', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'aws_key', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'aws_token', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'azure_key', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'azure_secret', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'azure_token', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'azure_password', category: 'Passwords', severity: 'critical' },
    { kw: 'gcp_key', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'google_key', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'google_secret', category: 'Cloud Secrets', severity: 'critical' },
    { kw: 'firebase_key', category: 'API Keys', severity: 'critical' },
    { kw: 'firebase_token', category: 'API Keys', severity: 'critical' },
    { kw: 'stripe_key', category: 'API Keys', severity: 'critical' },
    { kw: 'stripe_secret', category: 'API Keys', severity: 'critical' },
    { kw: 'paypal_secret', category: 'API Keys', severity: 'critical' },
    { kw: 'paypal_token', category: 'API Keys', severity: 'critical' },
    { kw: 'github_token', category: 'API Keys', severity: 'critical' },
    { kw: 'gitlab_token', category: 'API Keys', severity: 'critical' },
    { kw: 'bitbucket_token', category: 'API Keys', severity: 'critical' },
    { kw: 'npm_token', category: 'API Keys', severity: 'critical' },
    { kw: 'slack_token', category: 'API Keys', severity: 'critical' },
    { kw: 'discord_token', category: 'API Keys', severity: 'critical' },
    { kw: 'twilio_sid', category: 'API Keys', severity: 'high' },
    { kw: 'twilio_token', category: 'API Keys', severity: 'high' },
    { kw: 'ssh_key', category: 'Private Keys', severity: 'critical' },
    { kw: 'ssh_password', category: 'Passwords', severity: 'critical' },
    { kw: 'ftp_password', category: 'Passwords', severity: 'critical' },
    { kw: 'ftp_pass', category: 'Passwords', severity: 'critical' },
    { kw: 'sftp_password', category: 'Passwords', severity: 'critical' },
    { kw: 'vpn_password', category: 'Passwords', severity: 'critical' },
    { kw: 'proxy_password', category: 'Passwords', severity: 'critical' },
    { kw: 'proxy_key', category: 'API Keys', severity: 'critical' },
    { kw: 'root_password', category: 'Passwords', severity: 'critical' },
    { kw: 'admin_password', category: 'Passwords', severity: 'critical' },
    { kw: 'admin_pass', category: 'Passwords', severity: 'critical' },
    { kw: 'admin_token', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'cert_password', category: 'Passwords', severity: 'critical' },
    { kw: 'keystore_password', category: 'Passwords', severity: 'critical' },
    { kw: 'trust_password', category: 'Passwords', severity: 'critical' },
    { kw: 'app_secret', category: 'Code Secrets', severity: 'critical' },
    { kw: 'app_key', category: 'Code Secrets', severity: 'critical' },
    { kw: 'app_id', category: 'Code Secrets', severity: 'medium' },
    { kw: 'consumer_key', category: 'Code Secrets', severity: 'critical' },
    { kw: 'consumer_secret', category: 'Code Secrets', severity: 'critical' },
    { kw: 'client_id', category: 'Auth Tokens', severity: 'medium' },
    { kw: 'client_secret', category: 'Auth Tokens', severity: 'critical' },
    { kw: 'tenant_id', category: 'Cloud Secrets', severity: 'medium' },
    { kw: 'subscription_key', category: 'API Keys', severity: 'critical' },
    { kw: 'deploy_key', category: 'Code Secrets', severity: 'critical' },
    { kw: 'deploy_token', category: 'Code Secrets', severity: 'critical' },
    { kw: 'webhook_secret', category: 'Code Secrets', severity: 'critical' },
    { kw: 'webhook_token', category: 'Code Secrets', severity: 'critical' },
    { kw: 'encryption_iv', category: 'Encryption', severity: 'high' },
    { kw: 'salt', category: 'Encryption', severity: 'high' },
    { kw: 'nonce', category: 'Encryption', severity: 'medium' },
    { kw: 'pepper', category: 'Encryption', severity: 'high' },
    { kw: 'master_password', category: 'Passwords', severity: 'critical' },
    { kw: 'recovery_key', category: 'Authentication', severity: 'critical' },
    { kw: 'backup_key', category: 'Authentication', severity: 'critical' },
    { kw: 'security_code', category: 'Financial', severity: 'critical' },
    { kw: 'pin_code', category: 'Authentication', severity: 'high' },
    { kw: 'cvv', category: 'Financial', severity: 'critical' },
    { kw: 'cvc', category: 'Financial', severity: 'critical' },
    { kw: 'security_answer', category: 'Passwords', severity: 'high' },
    { kw: 'ssn', category: 'PII', severity: 'critical' },
    { kw: 'social_security', category: 'PII', severity: 'critical' },
    { kw: 'tax_id', category: 'PII', severity: 'critical' },
    { kw: 'ein', category: 'PII', severity: 'critical' },
    { kw: 'tin', category: 'PII', severity: 'critical' },
    { kw: 'national_id', category: 'PII', severity: 'critical' },
    { kw: 'aadhaar', category: 'PII', severity: 'critical' },
    { kw: 'account_number', category: 'Financial', severity: 'critical' },
    { kw: 'routing_number', category: 'Financial', severity: 'critical' },
    { kw: 'iban', category: 'Financial', severity: 'critical' },
    { kw: 'swift', category: 'Financial', severity: 'high' },
    { kw: 'card_number', category: 'Financial', severity: 'critical' },
    { kw: 'credit_card', category: 'Financial', severity: 'critical' },
    { kw: 'member_id', category: 'Medical', severity: 'critical' },
    { kw: 'patient_id', category: 'Medical', severity: 'critical' },
    { kw: 'policy_number', category: 'Medical', severity: 'critical' },
    { kw: 'insurance_id', category: 'Medical', severity: 'critical' },
    { kw: 'medical_id', category: 'Medical', severity: 'critical' },
    { kw: 'license_key', category: 'Code Secrets', severity: 'medium' },
    { kw: 'serial_key', category: 'Code Secrets', severity: 'medium' },
    { kw: 'activation_key', category: 'Code Secrets', severity: 'medium' },
    { kw: 'product_key', category: 'Code Secrets', severity: 'medium' },
    { kw: 'private', category: 'Legal', severity: 'high' },
    { kw: 'confidential', category: 'Legal', severity: 'high' },
    { kw: 'sensitive', category: 'Legal', severity: 'high' },
    { kw: 'restricted', category: 'Legal', severity: 'high' },
    { kw: 'internal', category: 'Legal', severity: 'medium' },
    { kw: 'otp', category: 'Authentication', severity: 'critical' },
    { kw: 'totp', category: 'Authentication', severity: 'critical' },
    { kw: 'mfa_secret', category: 'Authentication', severity: 'critical' },
    { kw: 'two_factor_secret', category: 'Authentication', severity: 'critical' },
    { kw: 'recovery_code', category: 'Authentication', severity: 'critical' },
    { kw: 'backup_code', category: 'Authentication', severity: 'critical' },
  ];

  function scanContextual(text) {
    const findings = [];
    for (const item of SENSITIVE_KEYWORDS) {
      if (!enabledCategories.has('Contextual')) break;
      const kw = typeof item === 'string' ? item : item.kw;
      const category = typeof item === 'string' ? 'Contextual' : item.category;
      const severity = typeof item === 'string' ? 'medium' : item.severity;
      if (!kw) continue;
      const escaped = kw.replace(/_/g, '[_\\-\\s]?');
      const regexes = [
        new RegExp(`(?:^|[\\s,;{([])${escaped}\\s*[=:]\\s*['"\`]?([^\\s'"\`\\n,;}{)\\]]{3,})['"\`]?`, 'gim'),
        new RegExp(`["']${escaped}["']\\s*:\\s*["']([^"'\\n]{3,})["']`, 'gim'),
      ];
      for (const rx of regexes) {
        let m;
        while ((m = rx.exec(text)) !== null) {
          const val = (m[1] || m[0]).trim();
          if (val.length < 3 || val.length > 300) continue;
          const vl = val.toLowerCase();
          if (['null', 'none', 'undefined', 'true', 'false', 'n/a', 'na', '...', 'omitted'].some(p => vl === p)) continue;
          if (vl.startsWith('<') || vl.startsWith('{') || vl.startsWith('$')) continue;
          if (['example', 'sample', 'placeholder', 'your_', 'dummy', 'fixme', 'test'].some(p => vl.includes(p))) continue;
          findings.push({
            type: `${category}: ${kw.replace(/_/g, ' ')}`,
            category: category,
            severity: severity,
            match: m[0].trim(),
            redacted: redact(m[0].trim()),
            position: m.index,
            length: m[0].length,
            description: `${kw.replace(/_/g, ' ')} detected — this is ${category} data that should never be shared with AI systems.`
          });
        }
      }
    }
    return findings;
  }

  // ══════════════════════════════════════════════════════
  // LAYER 3 — SHANNON ENTROPY (catches unknown secrets)
  // ══════════════════════════════════════════════════════
  function entropy(s) {
    const f = {};
    for (const c of s) f[c] = (f[c] || 0) + 1;
    return Object.values(f).reduce((e, v) => { const p = v / s.length; return e - p * Math.log2(p); }, 0);
  }

  function scanEntropy(text) {
    if (!enabledCategories.has('Heuristic')) return [];
    const findings = [];
    // Require quoted/assigned strings of 20+ chars to reduce noise
    const regexes = [
      /['\"`]([A-Za-z0-9\-_./+=]{20,})['\"`]/g,
      /[=:]\s*['\"`]?([A-Za-z0-9\-_./+=]{24,})['\"`]?(?=\s|$|[,;\)])/g,
      /\b([a-fA-F0-9]{32,64})\b/g,
    ];
    // Sensitive context keywords that raise confidence for entropy findings
    const CONTEXT_KEYWORDS = /key|secret|token|password|auth|api|bearer|access|credential|pass|pwd/i;

    for (const rx of regexes) {
      let m;
      while ((m = rx.exec(text)) !== null) {
        const s = (m[1] || m[0]).trim();
        if (s.length < 20) continue;                           // min length 20
        if (/^\d+$/.test(s)) continue;                        // pure numbers
        if (/^https?:\/\//.test(s)) continue;                 // URLs
        if (/^[A-Z0-9_]+$/.test(s) && s.length < 40) continue; // env var names / SQL IDs
        if (/^[A-Z]+$/.test(s)) continue;                     // all uppercase = PDF/binary id
        if ((s.match(/=/g) || []).length / s.length > 0.5) continue; // >50% padding = base64 image data
        // Must have mixed character classes (API keys are not all-lowercase words)
        const hasLower = /[a-z]/.test(s);
        const hasUpper = /[A-Z]/.test(s);
        const hasDigit = /[0-9]/.test(s);
        if (!hasLower && !hasDigit) continue;                  // all uppercase with no digits = identifier
        if (/^[a-z]+$/.test(s) && s.length < 30) continue;   // plain lowercase word

        const sl = s.toLowerCase();
        if (['example', 'placeholder', 'undefined', 'function', 'return', 'import', 'window',
          'document', 'object', 'string', 'number', 'boolean', 'prototype', 'constructor',
          'application', 'javascript', 'stylesheet', 'description', 'background',
          'animation', 'transform', 'transition', 'position', 'container',
          'modification', 'configuration', 'implementation', 'authentication'].some(p => sl.includes(p))) continue;
        if (s.includes(' ') || /<[a-z]/.test(s)) continue;

        const e = entropy(s);
        // Raised threshold: 4.8 (was 4.6) — avoids triggering on document serial numbers
        if (e >= 4.8) {
          // Check context: ±100 chars around match site for sensitive keywords
          const ctx = text.slice(Math.max(0, m.index - 100), m.index + s.length + 100);
          const hasContext = CONTEXT_KEYWORDS.test(ctx);
          findings.push({
            type: 'High-Entropy String (Possible Secret)',
            category: 'Heuristic',
            severity: e >= 5.0 ? 'critical' : e >= 4.5 ? 'high' : 'medium',
            match: s,
            redacted: redact(s),
            position: m.index,
            length: m[0].length,
            description: `High randomness (entropy ${e.toFixed(1)} bits) — may be a token, key, or password`
          });
        }
      }
    }
    return findings;
  }

  // ══════════════════════════════════════════════════════
  // CORE SCANNER
  // ══════════════════════════════════════════════════════
  function rank(s) { return { low: 1, medium: 2, high: 3, critical: 4 }[s] || 0; }

  function luhn(n) {
    const d = n.replace(/\D/g, '');
    if (d.length < 13 || d.length > 19) return false;
    let sum = 0, e = false;
    for (let i = d.length - 1; i >= 0; i--) {
      let x = +d[i]; if (e) { x *= 2; if (x > 9) x -= 9; }
      sum += x; e = !e;
    }
    return sum % 10 === 0;
  }

  function isFP(match, pattern) {
    const ml = match.toLowerCase();
    // Common placeholder patterns — kept narrow to avoid blocking valid data
    if (['example', 'sample', 'placeholder', 'your_', 'dummy', 'changeme', 'xxx',
      '***', 'redacted', '<your', '{your', '${', '{{',
      'todo', 'fixme', 'insert', 'replace', 'fill_in',
      '000000', '111111', 'test123', 'qwerty', 'password123', 'default'
    ].some(p => ml.includes(p))) return true;

    // Credit card Luhn check
    if (pattern.c === 'Financial' && pattern.n.includes('Card')) return !luhn(match.replace(/\D/g, ''));

    // SSN invalid prefixes/groups
    if (pattern.n === 'SSN') {
      const d = match.replace(/\D/g, '');
      if (d.startsWith('000') || d.startsWith('999') || d.slice(3, 5) === '00' || d.slice(5) === '0000') return true;
      if (d.slice(0, 3) > '772') return true;
    }

    // Aadhaar: first digit 2-9, no repeated digits, must be 12 digits
    if (pattern.n === 'Aadhaar Number') {
      const d = match.replace(/[\s\-]/g, '');
      if (d.length !== 12) return true;
      if (/^(.)\1+$/.test(d)) return true;
      if (d[0] === '0' || d[0] === '1') return true;
    }

    // Indian Mobile: strip prefix, exactly 10 digits starting with 6-9
    if (pattern.n === 'Indian Mobile') {
      let d = match.replace(/[\s\-+]/g, '');
      if (d.startsWith('91') && d.length === 12) d = d.slice(2);
      else if (d.startsWith('0') && d.length === 11) d = d.slice(1);
      if (d.length !== 10) return true;
      if (!/^[6-9]/.test(d)) return true;
      if (/^(.)\1{9}$/.test(d)) return true;
    }

    // International Phone: validate country code and national number length
    if (pattern.n === 'International Phone' || pattern.n === 'Phone Number (Labeled)') {
      const stripped = match.replace(/^.*?\+/, '+'); // get from + onwards for labeled
      if (stripped.includes('+')) {
        const digits = stripped.replace(/[^\d]/g, '');
        const info = identifyCountry(digits);
        if (info && !info.valid) return true; // wrong length for that country = false positive
      }
    }

    // US Phone: reject if preceded by international country code
    if (pattern.n === 'US Phone') {
      if (/\+[2-9]\d{1,2}/.test(match)) return true;
      const d = match.replace(/\D/g, '');
      const area = d.length >= 10 ? d.slice(-10, -7) : d.slice(0, 3);
      if (['000', '411', '555'].includes(area)) return true;
    }

    // PAN Card: validate 4th character is a real entity-type code
    if (pattern.n === 'PAN Card') {
      const d = match.toUpperCase().replace(/[^A-Z0-9]/g, '');
      if (d.length !== 10) return true;
      if (!'ABCFGHLJPTK'.includes(d[3])) return true;
    }

    // Bare Indian Mobile: must be exactly 10 digits, start 6-9, no repetitive patterns
    if (pattern.n === 'Indian Mobile (Bare)') {
      const d = match.replace(/\D/g, '');
      if (d.length !== 10) return true;
      if (!/^[6-9]/.test(d)) return true;
      if (/^(.)\1{9}$/.test(d)) return true;               // all same digit
      if (d.slice(0, 5) === d.slice(5)) return true;          // first half = second half
      if (['0000000000', '1234567890', '9876543210'].includes(d)) return true;
    }

    // Indian Passport: letter must be A-Z, followed by digit 1-9, then 6 more digits
    if (pattern.n === 'Indian Passport') {
      const d = match.trim();
      if (!/^[A-Z][1-9]\d{6}$/.test(d)) return true;
      // Reject common false positives (file sizes like B1024000, color codes, etc.)
      if (/^[BCDEF][0-9A-F]{7}$/i.test(d)) return true; // hex-like
    }

    // Aadhaar: reject if the match looks like a PDF xref entry or page number sequence
    if (pattern.n === 'Aadhaar Number') {
      const d = match.replace(/[^\d]/g, '');
      if (d.length !== 12) return true;
      if (/^(.)\1{11}$/.test(d)) return true;               // all same digit
      if (/^0{4,}/.test(d)) return true;                    // starts with many zeros = xref entry
      if (d === '000000000000') return true;
      // Reject if the first 4 digits are 0000 (PDF xref table format)
      if (d.startsWith('0000')) return true;
    }

    // Date Value FP: reject pure year numbers or obvious non-dates
    if (pattern.n === 'Date Value (Form)') {
      const parts = match.split(/[\-\/]/);
      const day = parseInt(parts[0]);
      const mon = parseInt(parts[1]);
      if (day > 31 || mon > 12) return true; // invalid date
    }

    return false;
  }

  // ══════════════════════════════════════════════════════
  // STAGE 2: TEXT NORMALIZER
  // Cleans extracted text before scanning to maximize pattern accuracy.
  // Runs on ALL extracted text (PDF, Office, plain text).
  // ══════════════════════════════════════════════════════
  function normalizeExtractedText(text) {
    return text
      // 1. Remove non-printable control chars (keep \n \t \r)
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g, ' ')
      // 2. Remove PDF CID font references: (cid:14) are garbage chars in extracted PDFs
      .replace(/\(cid:\d+\)/g, '')
      // 3. Fix hyphenated line-breaks common in PDFs: "authen-\ntication" → "authentication"
      .replace(/([a-z])-\s*\n\s*([a-z])/g, '$1$2')
      // 4. Decode HTML/XML entities
      .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n))
      // 5. Remove PDF object header artifacts: "14 0 obj", "endobj", "stream"
      .replace(/\b\d+\s+\d+\s+obj\b/g, ' ').replace(/\bendobj\b|\bstream\b|\bendstream\b/g, ' ')
      // 6. Collapse multiple spaces and blank lines
      .replace(/[ \t]{2,}/g, ' ')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  }

  // ══════════════════════════════════════════════════════
  // STAGE 3: DEOBFUSCATOR
  // Joins split strings before scanning to catch obfuscated secrets.
  // Example: "sk-" + "abc" + "123xyz" → "sk-abc123xyz"
  // ══════════════════════════════════════════════════════
  function deobfuscateText(text) {
    // Join string concatenations of the form: "part1" + "part2"
    let result = text.replace(/["'`]\s*\+\s*["'`]/g, '');
    // Handle template literal parts: separate adjacent string tokens
    result = result.replace(/["'`]([A-Za-z0-9\-_./+=]{4,})["'`]\s*[+]\s*["'`]([A-Za-z0-9\-_./+=]+)["'`]/g, '$1$2');
    // Unescape escaped characters
    result = result.replace(/\\(['"\\])/g, '$1');
    return result;
  }

  function redact(s) {

    if (s.length <= 6) return '●'.repeat(s.length);
    if (s.length <= 12) return s.slice(0, 2) + '●'.repeat(s.length - 4) + s.slice(-2);
    return s.slice(0, 4) + '●'.repeat(Math.min(s.length - 8, 20)) + s.slice(-4);
  }

  function scan(text) {
    if (!text || text.trim().length < MIN_LEN) return { findings: [], riskScore: 0, riskLevel: 'safe', summary: '' };

    let all = [];

    // Layer 1: known patterns
    for (const p of PATTERNS) {
      if (!enabledCategories.has(p.c)) continue;
      const rx = new RegExp(p.r.source, p.r.flags);
      let m;
      while ((m = rx.exec(text)) !== null) {
        if (!m[0].length) { rx.lastIndex++; continue; }
        if (isFP(m[0], p)) continue;

        let typeName = p.n;
        let desc = p.d;

        // Enrich phone findings with country name + validation
        if (['International Phone', 'Phone Number (Labeled)', 'Indian Mobile', 'US Phone'].includes(p.n)) {
          const phoneStr = m[0].replace(/^.*?\+/, '+'); // isolate from + onwards
          if (phoneStr.includes('+')) {
            const digits = phoneStr.replace(/[^\d]/g, '');
            const info = identifyCountry(digits);
            if (info) {
              const status = info.valid ? 'Valid' : 'Invalid length';
              typeName = `Phone - ${info.country} (${status})`;
              desc = `${info.country} phone number (+${info.code}) — ${status}. Expected ${info.expectedLens.join(' or ')} digits, got ${info.nationalLen}.`;
            }
          } else if (p.n === 'Indian Mobile') {
            typeName = 'Phone - India (Valid)';
            desc = 'Indian mobile number (+91) — Valid.';
          }
        }

        all.push({ type: typeName, category: p.c, severity: p.s, match: m[0], redacted: redact(m[0]), position: m.index, length: m[0].length, description: desc });
      }
    }

    // Layer 2: contextual
    all = all.concat(scanContextual(text));

    // Layer 3: entropy
    all = all.concat(scanEntropy(text));

    // Deduplicate overlapping
    all.sort((a, b) => a.position !== b.position ? a.position - b.position : rank(b.severity) - rank(a.severity));
    const deduped = [];
    for (const f of all) {
      const last = deduped[deduped.length - 1];
      if (last && f.position < last.position + last.length) {
        if (rank(f.severity) > rank(last.severity)) deduped[deduped.length - 1] = f;
      } else deduped.push(f);
    }

    const W = { low: 5, medium: 15, high: 30, critical: 50 };
    const score = Math.min(100, deduped.reduce((s, f) => s + (W[f.severity] || 10), 0));
    const level = score === 0 ? 'safe' : score <= 15 ? 'low' : score <= 40 ? 'medium' : score <= 70 ? 'high' : 'critical';
    const cats = [...new Set(deduped.map(f => f.category))];
    const crit = deduped.filter(f => f.severity === 'critical').length;
    let summary = deduped.length === 0 ? 'No sensitive data found.' : `${deduped.length} sensitive item${deduped.length > 1 ? 's' : ''} found — ${cats.join(', ')}`;
    if (crit > 0) summary += ` (${crit} critical!)`;

    return { findings: deduped, riskScore: score, riskLevel: level, summary };
  }

  // ══════════════════════════════════════════════════════
  // INPUT MONITORING
  // ══════════════════════════════════════════════════════
  const INPUT_SELECTORS = [
    '#prompt-textarea', 'textarea[data-id="root"]', 'div[contenteditable="true"][data-placeholder]',
    '.ql-editor[contenteditable="true"]', 'rich-textarea div[contenteditable="true"]',
    'div[contenteditable="true"].ProseMirror', 'fieldset div[contenteditable="true"]',
    'textarea[name="searchbox"]', '#searchbox', '#chat-input',
    'textarea[placeholder*="message" i]', 'textarea[placeholder*="ask" i]',
    'textarea[placeholder*="prompt" i]', 'textarea[placeholder*="type" i]',
    'div[contenteditable="true"][role="textbox"]',
    'div[contenteditable="true"][aria-label*="message" i]',
    'div[contenteditable="true"]', 'textarea',
  ];
  const SEND_SELECTORS = [
    'button[data-testid="send-button"]', 'button[aria-label*="send" i]',
    'button.send-button', '[data-testid="fruitjuice-send-button"]',
    'form button[type="submit"]', 'button[type="submit"]',
  ];

  const monitored = new WeakSet();

  function getText(el) {
    return el.tagName === 'TEXTAREA' || el.tagName === 'INPUT' ? el.value : (el.innerText || el.textContent || '');
  }

  function onInput(e) {
    if (!isEnabled) return;
    const text = getText(e.target);

    // ── EARLY WARNING: fire immediately on known API key prefixes ──
    // This catches secrets the moment the prefix is typed, before the
    // full pattern length is reached. No debounce — immediate feedback.
    if (text.length >= 3) {
      const earlyFindings = scanEarlyWarnings(text);
      if (earlyFindings.length > 0) {
        // Build a lightweight result object for the overlay
        const earlyResult = {
          findings: earlyFindings,
          riskScore: earlyFindings.some(f => f.severity === 'critical') ? 80 : 50,
          riskLevel: earlyFindings.some(f => f.severity === 'critical') ? 'critical' : 'high',
          summary: `⚡ API key prefix detected! Remove this secret before sending — ${earlyFindings.map(f => f.type).join(', ')}`
        };
        currentFindings = earlyFindings;
        showOverlay(earlyResult, e.target);
        try { chrome.runtime.sendMessage({ type: 'SCAN_RESULT', data: { findings: earlyFindings.map(f => ({ category: f.category, severity: f.severity, type: f.type })), riskLevel: earlyResult.riskLevel, riskScore: earlyResult.riskScore } }); } catch (e) { }
        // Also queue a full deep-scan for when typing stops
        clearTimeout(scanTimer);
        scanTimer = setTimeout(() => {
          const freshText = getText(e.target);
          const fullResult = scan(freshText);
          if (fullResult.findings.length > 0) {
            currentFindings = fullResult.findings;
            showOverlay(fullResult, e.target);
          }
        }, DEBOUNCE_MS);
        return;
      }
    }

    // ── STANDARD debounced deep-scan (no early-warning prefix found) ──
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
      const freshText = getText(e.target);
      if (freshText.length < MIN_LEN) { removeOverlay(); return; }
      const result = scan(freshText);
      if (result.findings.length > 0) {
        currentFindings = result.findings;
        showOverlay(result, e.target);
        try { chrome.runtime.sendMessage({ type: 'SCAN_RESULT', data: { findings: result.findings.map(f => ({ category: f.category, severity: f.severity, type: f.type })), riskLevel: result.riskLevel, riskScore: result.riskScore } }); } catch (e) { }
      } else {
        removeOverlay();
        currentFindings = [];
      }
    }, DEBOUNCE_MS);
  }

  function monitor(el) {
    if (monitored.has(el)) return;
    monitored.add(el);
    el.addEventListener('input', onInput, { passive: true });
    el.addEventListener('keyup', onInput, { passive: true });
    el.addEventListener('paste', () => setTimeout(() => onInput({ target: el }), 100), { passive: true });

    // ── Scan pre-existing content immediately when element is first monitored ──
    // This catches cases where text was programmatically inserted, auto-filled,
    // or the extension was installed/reloaded while a prompt was already typed.
    const existingText = getText(el);
    if (existingText && existingText.length >= MIN_LEN) {
      // Run early-warning scan first (instant)
      const earlyFindings = scanEarlyWarnings(existingText);
      if (earlyFindings.length > 0) {
        const earlyResult = {
          findings: earlyFindings,
          riskScore: earlyFindings.some(f => f.severity === 'critical') ? 80 : 50,
          riskLevel: earlyFindings.some(f => f.severity === 'critical') ? 'critical' : 'high',
          summary: `⚡ Existing text contains an API key prefix — remove before sending!`
        };
        currentFindings = earlyFindings;
        showOverlay(earlyResult, el);
      }
      // Then queue a full deep-scan
      setTimeout(() => {
        const result = scan(existingText);
        if (result.findings.length > 0) {
          currentFindings = result.findings;
          showOverlay(result, el);
          try { chrome.runtime.sendMessage({ type: 'SCAN_RESULT', data: { findings: result.findings.map(f => ({ category: f.category, severity: f.severity, type: f.type })), riskLevel: result.riskLevel, riskScore: result.riskScore } }); } catch (e) { }
        }
      }, 600);
    }
  }

  function interceptSend() {
    for (const sel of SEND_SELECTORS) {
      try {
        document.querySelectorAll(sel).forEach(btn => {
          if (btn.dataset.sp) return;
          btn.dataset.sp = '1';
          btn.addEventListener('click', e => {
            if (currentFindings.length > 0 && currentOverlay) {
              e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation();
              pulseOverlay();
            }
          }, true);
        });
      } catch (e) { }
    }
  }

  function scanAndMonitor() {
    for (const sel of INPUT_SELECTORS) {
      try { document.querySelectorAll(sel).forEach(monitor); } catch (e) { }
    }
    interceptSend();
  }

  // ══════════════════════════════════════════════════════
  // WARNING OVERLAY
  // ══════════════════════════════════════════════════════
  function esc(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }

  function showOverlay(result, target) {
    removeOverlay();
    const colors = { low: '#f59e0b', medium: '#f97316', high: '#ef4444', critical: '#dc2626' };
    const labels = { low: 'LOW RISK', medium: 'MEDIUM RISK', high: 'HIGH RISK', critical: 'CRITICAL' };
    const el = document.createElement('div');
    el.id = 'safeprompt-overlay';
    el.className = `safeprompt-overlay safeprompt-risk-${result.riskLevel}`;
    el.innerHTML = `
      <div class="sp-content">
        <div class="sp-header">
          <div class="sp-title">
            <span class="sp-title-text">SafePrompt — Sensitive Data Detected</span>
            <span class="sp-badge sp-badge-${result.riskLevel}">${labels[result.riskLevel] || 'WARNING'}</span>
          </div>
          <button class="sp-close">X</button>
        </div>
        <div class="sp-summary">${esc(result.summary)}</div>
        <div class="sp-bar"><div class="sp-bar-fill" style="width:${result.riskScore}%;background:${colors[result.riskLevel]}"></div></div>
        <div class="sp-score">Risk Score: ${result.riskScore}/100</div>
        <div class="sp-list">
          ${result.findings.slice(0, 7).map(f => `
            <div class="sp-item sp-item-${f.severity}">
              <div class="sp-item-top">
                <span class="sp-item-name">${esc(f.type)}</span>
                <span class="sp-sev-${f.severity}">${f.severity}</span>
              </div>
              <code class="sp-match">${esc(f.redacted)}</code>
              <div class="sp-desc">${esc(f.description)}</div>
            </div>`).join('')}
          ${result.findings.length > 7 ? `<div class="sp-more">+ ${result.findings.length - 7} more items</div>` : ''}
        </div>
          <div class="sp-actions">
            <button class="sp-btn sp-edit" id="sp-edit-btn">Edit Prompt</button>
            <button class="sp-btn sp-redact" id="sp-redact-btn">Auto-Redact</button>
            <button class="sp-btn sp-proceed" id="sp-proceed-btn">Send Anyway</button>
          </div>
      </div>`;
    document.body.appendChild(el);
    currentOverlay = el;
    requestAnimationFrame(() => el.classList.add('sp-visible'));

    el.querySelector('.sp-close').onclick = () => removeOverlay();
    el.querySelector('#sp-edit-btn').onclick = () => { removeOverlay(); target?.focus(); };
    el.querySelector('#sp-redact-btn').onclick = () => {
      let text = getText(target);
      [...result.findings].sort((a, b) => b.position - a.position).forEach(f => {
        text = text.slice(0, f.position) + f.redacted + text.slice(f.position + f.length);
      });
      if (target.tagName === 'TEXTAREA' || target.tagName === 'INPUT') target.value = text;
      else target.innerText = text;
      target.dispatchEvent(new Event('input', { bubbles: true }));
      currentFindings = [];
      removeOverlay();
      try { chrome.runtime.sendMessage({ type: 'THREAT_BLOCKED', data: { count: result.findings.length, riskLevel: result.riskLevel } }); } catch (e) { }
    };
    el.querySelector('#sp-proceed-btn').onclick = () => { currentFindings = []; removeOverlay(); };
  }

  function removeOverlay() {
    if (!currentOverlay) return;
    currentOverlay.classList.remove('sp-visible');
    setTimeout(() => { currentOverlay?.remove(); currentOverlay = null; }, 300);
  }

  function pulseOverlay() {
    if (!currentOverlay) return;
    currentOverlay.classList.add('sp-pulse');
    setTimeout(() => currentOverlay?.classList.remove('sp-pulse'), 600);
  }

  // ══════════════════════════════════════════════════════
  // ADVANCED FILE ANALYSIS ENGINE
  // ══════════════════════════════════════════════════════

  const FILE_RISKS = {
    pem: 'critical', key: 'critical', p12: 'critical', pfx: 'critical', jks: 'critical',
    env: 'critical', sh: 'critical', bash: 'critical', zshrc: 'critical', bashrc: 'critical',
    sql: 'critical', db: 'critical', sqlite: 'critical', sqlite3: 'critical', mdb: 'critical',
    pdf: 'high', doc: 'high', docx: 'high', xls: 'high', xlsx: 'high', ppt: 'high', pptx: 'high',
    js: 'high', ts: 'high', jsx: 'high', tsx: 'high', py: 'high', rb: 'high', php: 'high',
    java: 'high', go: 'high', rs: 'high', cs: 'high', cpp: 'high', c: 'high', h: 'high',
    json: 'high', yaml: 'high', yml: 'high', toml: 'high', xml: 'high', csv: 'high',
    txt: 'high', log: 'high', conf: 'high', config: 'high', ini: 'high', properties: 'high',
    zip: 'high', tar: 'high', gz: 'high', rar: 'high', '7z': 'high',
    jpg: 'medium', jpeg: 'medium', png: 'medium', gif: 'medium', bmp: 'medium',
    tiff: 'medium', heic: 'medium', heif: 'medium', webp: 'medium', svg: 'medium', raw: 'medium',
    mp4: 'medium', mov: 'medium', avi: 'medium', mkv: 'medium', mp3: 'medium', wav: 'medium',
  };

  // Magic byte signatures for file type verification
  const MAGIC_BYTES = [
    { sig: [0xFF, 0xD8, 0xFF], type: 'JPEG image', risk: 'medium' },
    { sig: [0x89, 0x50, 0x4E, 0x47], type: 'PNG image', risk: 'medium' },
    { sig: [0x47, 0x49, 0x46], type: 'GIF image', risk: 'low' },
    { sig: [0x25, 0x50, 0x44, 0x46], type: 'PDF document', risk: 'high' },
    { sig: [0x50, 0x4B, 0x03, 0x04], type: 'ZIP/Office archive', risk: 'high' },
    { sig: [0xD0, 0xCF, 0x11, 0xE0], type: 'MS Office document', risk: 'high' },
    { sig: [0x52, 0x61, 0x72, 0x21], type: 'RAR archive', risk: 'high' },
    { sig: [0x7F, 0x45, 0x4C, 0x46], type: 'ELF executable', risk: 'critical' },
    { sig: [0x4D, 0x5A], type: 'Windows executable', risk: 'critical' },
    { sig: [0x1F, 0x8B], type: 'GZIP archive', risk: 'high' },
    { sig: [0x42, 0x5A, 0x68], type: 'BZIP2 archive', risk: 'high' },
    { sig: [0x53, 0x51, 0x4C, 0x69, 0x74], type: 'SQLite database', risk: 'critical' },
    { sig: [0x53, 0x53, 0x48], type: 'SSH key/config', risk: 'critical' },
    { sig: [0x2D, 0x2D, 0x2D, 0x2D, 0x2D], type: 'PEM certificate/key', risk: 'critical' },
  ];

  // TEXT-SCANNABLE file extensions
  const TEXT_EXTS = new Set([
    'js', 'ts', 'jsx', 'tsx', 'py', 'rb', 'php', 'java', 'go', 'rs', 'cs', 'cpp', 'c', 'h', 'swift',
    'kt', 'scala', 'r', 'lua', 'sh', 'bash', 'zsh', 'fish', 'ps1', 'bat', 'cmd',
    'json', 'yaml', 'yml', 'toml', 'xml', 'csv', 'txt', 'log', 'md', 'rst', 'env',
    'conf', 'config', 'ini', 'properties', 'sql', 'graphql', 'proto', 'tf', 'hcl',
    'dockerfile', 'makefile', 'gemfile', 'rakefile', 'podfile', 'procfile',
  ]);

  function getFileExt(name) { return (name.split('.').pop() || '').toLowerCase(); }

  // ── Magic byte detection ──────────────────────────────
  function detectMagicType(buffer) {
    const bytes = new Uint8Array(buffer.slice(0, 10));
    for (const { sig, type, risk } of MAGIC_BYTES) {
      if (sig.every((b, i) => bytes[i] === b)) return { type, risk };
    }
    return null;
  }

  // ── JPEG EXIF GPS extraction ──────────────────────────
  function extractJpegGPS(buffer) {
    const view = new DataView(buffer);
    try {
      if (view.getUint16(0) !== 0xFFD8) return null;
      let offset = 2;
      while (offset < view.byteLength - 4) {
        const marker = view.getUint16(offset);
        const segLen = view.getUint16(offset + 2);
        if (marker === 0xFFE1) {
          // Check Exif header
          const hdr = String.fromCharCode(...new Uint8Array(buffer, offset + 4, 4));
          if (hdr === 'Exif') {
            const tiff = offset + 10;
            const le = view.getUint16(tiff) === 0x4949;
            const rd16 = (o) => view.getUint16(tiff + o, le);
            const rd32 = (o) => view.getUint32(tiff + o, le);
            const ifd0 = rd32(4);
            const nent = rd16(ifd0);
            for (let i = 0; i < nent; i++) {
              const eOff = ifd0 + 2 + i * 12;
              if (rd16(eOff) === 0x8825) { // GPS IFD tag
                const gpsIfd = rd32(eOff + 8);
                const gnent = rd16(gpsIfd);
                const gps = {};
                const dmsToDecimal = (ifd, le) => {
                  const dataOff = rd32(ifd + 8);
                  const d = view.getUint32(tiff + dataOff, le) / view.getUint32(tiff + dataOff + 4, le);
                  const m = view.getUint32(tiff + dataOff + 8, le) / view.getUint32(tiff + dataOff + 12, le);
                  const s = view.getUint32(tiff + dataOff + 16, le) / view.getUint32(tiff + dataOff + 20, le);
                  return d + m / 60 + s / 3600;
                };
                for (let g = 0; g < gnent; g++) {
                  const gOff = gpsIfd + 2 + g * 12;
                  const gTag = rd16(gOff);
                  try {
                    if (gTag === 0x0001) gps.latRef = String.fromCharCode(view.getUint8(tiff + rd32(gOff + 8)));
                    if (gTag === 0x0002) gps.lat = dmsToDecimal(gOff, le);
                    if (gTag === 0x0003) gps.lonRef = String.fromCharCode(view.getUint8(tiff + rd32(gOff + 8)));
                    if (gTag === 0x0004) gps.lon = dmsToDecimal(gOff, le);
                    if (gTag === 0x001D) gps.date = String.fromCharCode(...new Uint8Array(buffer, tiff + rd32(gOff + 8), 10));
                  } catch (e) { }
                }
                if (gps.lat !== undefined && gps.lon !== undefined) {
                  const lat = (gps.latRef === 'S' ? -1 : 1) * gps.lat;
                  const lon = (gps.lonRef === 'W' ? -1 : 1) * gps.lon;
                  return {
                    lat: lat.toFixed(6), lon: lon.toFixed(6),
                    mapsUrl: `https://www.google.com/maps?q=${lat.toFixed(6)},${lon.toFixed(6)}`,
                    date: gps.date || null,
                  };
                }
              }
            }
          }
        }
        if ((marker & 0xFF00) !== 0xFF00 || segLen < 2) break;
        offset += 2 + segLen;
      }
    } catch (e) { }
    return null;
  }

  // ── Convert PDF binary to plain ASCII string ─────────
  function pdfBufToAscii(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);
    let s = '';
    for (let i = 0; i < bytes.length; i++) {
      const c = bytes[i];
      s += (c >= 32 && c < 127) || c === 9 || c === 10 || c === 13
        ? String.fromCharCode(c) : ' ';
    }
    return s;
  }

  // PDF keywords to skip when filtering parenthetical strings
  const PDF_KEYWORDS = new Set([
    'obj', 'endobj', 'stream', 'endstream', 'xref', 'trailer', 'startxref',
    'BT', 'ET', 'Td', 'TD', 'Tm', 'T*', 'Tj', 'TJ', 'Tf', 'Ts', 'Tc', 'Tw', 'Tz',
    'Do', 'cm', 'q', 'Q', 're', 'f', 'F', 'b', 'B', 'n', 'S', 's', 'W', 'w',
    'CS', 'cs', 'SCN', 'scn', 'SC', 'sc', 'RG', 'rg', 'G', 'g', 'k', 'K',
    'sh', 'BI', 'ID', 'EI', 'BMC', 'EMC', 'BDC', 'beginarticle', 'endarticle',
  ]);

  // ── Extract PDF text: BT/ET + parenthetical strings ──
  function extractPDFText(arrayBuffer) {
    const ascii = pdfBufToAscii(arrayBuffer);
    const lines = ascii.split(/[\r\n]+/);
    const segments = [];

    // ── Method 1: BT...ET text block parsing ─────────────
    // Groups of lines between 'BT' and 'ET' contain the actual rendered text.
    let inBT = false;
    let blockLines = [];
    for (const raw of lines) {
      const t = raw.trim();
      if (t === 'BT') { inBT = true; blockLines = []; continue; }
      if (t === 'ET') {
        inBT = false;
        const blockText = blockLines.join(' ');
        // Extract (string) Tj sequences
        const tjRe = /\(([^)\\]|\\.)*?\)\s*Tj/g;
        let m;
        while ((m = tjRe.exec(blockText)) !== null) {
          const str = m[0].replace(/\)\s*Tj$/, '').replace(/^\(/, '');
          segments.push(unescapePDF(str));
        }
        // Extract [(arr) ... ] TJ sequences
        const tjArrRe = /\[([^\]]+)\]\s*TJ/g;
        while ((m = tjArrRe.exec(blockText)) !== null) {
          const inner = m[1];
          const strRe = /\(([^)\\]|\\.)*?\)/g;
          let sm;
          let word = '';
          while ((sm = strRe.exec(inner)) !== null) {
            word += unescapePDF(sm[0].slice(1, -1));
          }
          if (word.trim().length > 0) segments.push(word.trim());
        }
        continue;
      }
      if (inBT) blockLines.push(raw);
    }

    // ── Method 2: Parenthetical PDF strings (fallback) ────
    // Catches forms that don't use BT/ET block structure
    const pdfStrRe = /\(([^)\\]{2,}(?:\\.[^)\\]*)*)\)/g;
    let m;
    while ((m = pdfStrRe.exec(ascii)) !== null) {
      const raw = unescapePDF(m[1]).trim();
      if (raw.length < 2) continue;
      if (/^[\d\s.,-]+$/.test(raw)) continue;          // pure numbers/punctuation
      if (/^[0-9a-f]+$/i.test(raw)) continue;           // pure hex
      if (/^[A-Z][a-z]{0,2}$/.test(raw)) continue;     // PDF short operators
      if (PDF_KEYWORDS.has(raw)) continue;               // PDF keyword
      if (/\\[0-7]{3}/.test(raw)) continue;              // unconverted octal escape
      // Must have at least 2 letters to be human text
      if ((raw.match(/[a-zA-Z]/g) || []).length < 2) continue;
      segments.push(raw);
    }

    // ── Method 3: Readable non-structural lines (last resort) ──
    // Catches PDFs that store text in raw XObject or other non-standard ways
    for (const line of lines) {
      const t = line.trim();
      if (t.length < 4) continue;
      if (/^\d+\s+\d+\s+(obj|R)/.test(t)) continue;    // object headers
      if (/^[0-9a-f\s]+$/i.test(t)) continue;            // hex dumps
      if (/^[\d.\s]+$/.test(t)) continue;                // pure numeric
      if (/^(stream|endstream|xref|trailer)$/.test(t)) continue;
      const letterCount = (t.match(/[a-zA-Z]/g) || []).length;
      if (letterCount < 3) continue;                      // too few letters
      if (letterCount / t.length < 0.25) continue;       // mostly non-alpha
      segments.push(t);
    }

    // Deduplicate and join
    const seen = new Set();
    const clean = segments.filter(s => {
      const k = s.trim().toLowerCase();
      if (seen.has(k)) return false;
      seen.add(k);
      return s.trim().length > 0;
    });

    return clean.join('\n');
  }

  function unescapePDF(s) {
    return s
      .replace(/\\n/g, ' ').replace(/\\r/g, ' ').replace(/\\t/g, ' ')
      .replace(/\\\\/g, '\\').replace(/\\'/g, "'")
      .replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
      .replace(/\\./g, '');  // remove unknown escape sequences
  }

  // ── Extract readable ASCII from Office/other binary ──
  function extractReadableStrings(arrayBuffer, minLen = 4) {
    const bytes = new Uint8Array(arrayBuffer);
    const chunks = [];
    let current = '';
    for (let i = 0; i < bytes.length; i++) {
      const c = bytes[i];
      if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) {
        current += String.fromCharCode(c);
      } else {
        if (current.trim().length >= minLen) {
          const t = current.trim();
          // Basic filter: must have at least some letters
          if (/[a-zA-Z]{2,}/.test(t)) chunks.push(t);
        }
        current = '';
      }
    }
    if (current.trim().length >= minLen && /[a-zA-Z]{2,}/.test(current)) chunks.push(current.trim());
    return chunks.join(' ');
  }

  // ══════════════════════════════════════════════════════
  // OFFICE FILE EXTRACTOR — Native ZIP + XML parser
  // DOCX / PPTX / XLSX are ZIP files containing compressed XML.
  // Uses browser's built-in DecompressionStream (Chrome 80+).
  // No external library needed.
  // ══════════════════════════════════════════════════════
  async function extractZipXMLText(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    const bytes = new Uint8Array(arrayBuffer);
    const texts = [];

    async function decompress(data) {
      // DecompressionStream 'deflate-raw' is available in Chrome 80+
      try {
        const ds = new DecompressionStream('deflate-raw');
        const writer = ds.writable.getWriter();
        const reader = ds.readable.getReader();
        writer.write(data);
        writer.close();
        const chunks = [];
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          chunks.push(value);
        }
        let len = 0; chunks.forEach(c => len += c.length);
        const out = new Uint8Array(len); let pos = 0;
        chunks.forEach(c => { out.set(c, pos); pos += c.length; });
        return new TextDecoder().decode(out);
      } catch (e) { return null; }
    }

    // Walk ZIP local file entries (signature: 0x04034B50 = PK\x03\x04)
    let offset = 0;
    while (offset < bytes.length - 30) {
      // Find next local file header
      if (view.getUint32(offset, true) !== 0x04034B50) { offset++; continue; }

      const method = view.getUint16(offset + 8, true); // 0=stored, 8=deflated
      const compSize = view.getUint32(offset + 18, true);
      const nameLen = view.getUint16(offset + 26, true);
      const extraLen = view.getUint16(offset + 28, true);

      if (nameLen > 1024) { offset++; continue; } // sanity guard

      const name = new TextDecoder().decode(bytes.slice(offset + 30, offset + 30 + nameLen));
      const dataStart = offset + 30 + nameLen + extraLen;
      const dataEnd = dataStart + compSize;

      if (dataEnd > bytes.length) break;

      // Only process useful XML files (skip themes, relations, styles, media)
      const isUseful = (name.endsWith('.xml') || name.endsWith('.rels')) &&
        !name.includes('theme') && !name.includes('.rels') &&
        !name.includes('styles') && !name.includes('settings') &&
        !name.includes('fontTable') && !name.includes('webSettings') &&
        (name.includes('word/') || name.includes('ppt/') || name.includes('xl/') ||
          name === '[Content_Types].xml');

      if (isUseful && compSize > 0) {
        const compData = bytes.slice(dataStart, dataEnd);
        let xmlText = null;

        if (method === 0) {
          // Stored: no compression — read as text directly
          xmlText = new TextDecoder().decode(compData);
        } else if (method === 8) {
          // Deflated: decompress using DecompressionStream
          xmlText = await decompress(compData);
        }

        if (xmlText && xmlText.length > 10) {
          // Extract text from XML tags by category:
          let extracted = '';

          // DOCX: <w:t> and <w:t xml:space="preserve"> — Word text runs
          const docxMatches = xmlText.matchAll(/<w:t(?:\s[^>]*)?>([^<]+)<\/w:t>/g);
          for (const m of docxMatches) extracted += m[1] + ' ';

          // PPTX: <a:t> — PowerPoint text runs
          const pptxMatches = xmlText.matchAll(/<a:t>([^<]+)<\/a:t>/g);
          for (const m of pptxMatches) extracted += m[1] + ' ';

          // XLSX: <si><t>string</t></si> shared strings and <v>cell value</v>
          const xlsxSI = xmlText.matchAll(/<t(?:\s[^>]*)?>([^<]+)<\/t>/g);
          for (const m of xlsxSI) extracted += m[1] + ' ';

          // Generic fallback: strip all XML tags and keep text content
          if (extracted.trim().length < 10) {
            extracted = xmlText.replace(/<[^>]+>/g, ' ');
          }

          // Decode HTML entities and clean up
          extracted = extracted
            .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
            .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
            .replace(/\s{2,}/g, ' ').trim();

          if (extracted.length > 3) texts.push(extracted);
        }
      }

      offset = dataEnd;
      if (compSize === 0) offset++; // prevent infinite loops on empty entries
    }

    return texts.join('\n');
  }

  // ══════════════════════════════════════════════════════
  // 5-STAGE SCAN PIPELINE — Text file content deep scan
  // Stage 1: Extract (format-specific)
  // Stage 2: Normalize (remove garbage)
  // Stage 3: Deobfuscate (join split strings)
  // Stage 4: Scan (regex + entropy + contextual)
  // Stage 5: Return structured result with confidence
  // ══════════════════════════════════════════════════════
  // Maximum bytes to read for content scanning (scan first 10 MB of any file)
  const SCAN_CHUNK_BYTES = 10 * 1024 * 1024;

  // Read a slice of a file as ArrayBuffer (for large PDF/Office chunked scanning)
  function readFileSlice(file, start, end) {
    return new Promise((resolve, reject) => {
      const slice = file.slice(start, end);
      const reader = new FileReader();
      reader.onload = e => resolve(e.target.result);
      reader.onerror = () => reject(new Error('slice read error'));
      reader.readAsArrayBuffer(slice);
    });
  }

  function scanFileText(file) {
    return new Promise(resolve => {
      const ext = getFileExt(file.name);
      const isPDF = ext === 'pdf' || file.type === 'application/pdf';
      const isOffice = ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp'].includes(ext) ||
        file.type.includes('officedocument') || file.type.includes('ms-office');
      const isText = TEXT_EXTS.has(ext) || file.type.startsWith('text/') ||
        file.type.includes('json') || file.type.includes('xml');

      // Determine how much of the file to read
      // For PDFs/Office docs: always read, but limit to SCAN_CHUNK_BYTES for very large files
      // Never skip scanning entirely — always try to extract PII
      const isLarge = file.size > SCAN_CHUNK_BYTES;

      const runPipeline = async (rawText, from, wasChunked) => {
        if (!rawText || rawText.trim().length < 5) return resolve({ notText: true });
        // Stage 2: Normalize
        const normalized = normalizeExtractedText(rawText);
        // Stage 3: Deobfuscate — joins split strings like "sk-"+"abc"
        const deobfuscated = deobfuscateText(normalized);
        // Stage 4: Scan
        const result = scan(deobfuscated);
        resolve({ result, extractedFrom: from, wasChunked: wasChunked || false });
      };

      if (isPDF) {
        const reader = new FileReader();
        reader.onload = async e => {
          const text = extractPDFText(e.target.result);
          await runPipeline(text, 'pdf', isLarge);
        };
        reader.onerror = () => resolve({ error: true });
        // For large PDFs: scan first SCAN_CHUNK_BYTES (contains all header/body PII)
        if (isLarge) {
          readFileSlice(file, 0, SCAN_CHUNK_BYTES)
            .then(buf => { reader.onload({ target: { result: buf } }); })
            .catch(() => resolve({ error: true }));
        } else {
          reader.readAsArrayBuffer(file);
        }

      } else if (isOffice) {
        const reader = new FileReader();
        reader.onload = async e => {
          const buf = e.target.result;
          // Try proper ZIP/XML extraction first (DOCX/XLSX/PPTX)
          let text = await extractZipXMLText(buf);
          // Fallback: raw ASCII readable string dump
          if (!text || text.trim().length < 10) {
            text = extractReadableStrings(buf, 4);
          }
          await runPipeline(text, 'office', isLarge);
        };
        reader.onerror = () => resolve({ error: true });
        if (isLarge) {
          readFileSlice(file, 0, SCAN_CHUNK_BYTES)
            .then(buf => { reader.onload({ target: { result: buf } }); })
            .catch(() => resolve({ error: true }));
        } else {
          reader.readAsArrayBuffer(file);
        }

      } else if (isText) {
        if (isLarge) {
          // Large text file: read first SCAN_CHUNK_BYTES as UTF-8
          readFileSlice(file, 0, SCAN_CHUNK_BYTES)
            .then(buf => {
              const text = new TextDecoder('utf-8', { fatal: false }).decode(buf);
              runPipeline(text, 'text', true);
            })
            .catch(() => resolve({ error: true }));
        } else {
          const reader = new FileReader();
          reader.onload = async e => {
            await runPipeline(e.target.result, 'text', false);
          };
          reader.onerror = () => resolve({ error: true });
          reader.readAsText(file);
        }

      } else {
        resolve({ notText: true });
      }
    });
  }


  // ── Binary file analysis (magic bytes + images) ───────
  function analyzeFileBinary(file) {
    return new Promise(resolve => {
      if (file.size > 20 * 1024 * 1024) return resolve({}); // skip >20MB
      const reader = new FileReader();
      reader.onload = e => {
        const buf = e.target.result;
        const magic = detectMagicType(buf);
        const gps = extractJpegGPS(buf);
        resolve({ magic, gps });
      };
      reader.onerror = () => resolve({});
      reader.readAsArrayBuffer(file);
    });
  }

  // ── Build rich data-leak report HTML ─────────────────
  function buildFileResultHTML(file, { textResult, binary, ext, sizeMB, baseRisk, govDocType }) {
    const sevColor = { low: '#f59e0b', medium: '#f97316', high: '#ef4444', critical: '#dc2626' };
    const findings = textResult?.result?.findings || [];
    const contentRisk = findings.length > 0
      ? (findings.some(f => f.severity === 'critical') ? 'critical'
        : findings.some(f => f.severity === 'high') ? 'high' : 'medium')
      : null;
    // If government doc detected from filename, always escalate to at least critical
    const finalRisk = govDocType ? 'critical' : (contentRisk || baseRisk);
    let rows = '';

    // ── GOVERNMENT / CONFIDENTIAL DOCUMENT BANNER ──────
    if (govDocType) {
      rows += `<div class="sp-item sp-item-critical">
        <div class="sp-item-top">
          <span class="sp-item-name">⚠ CONFIDENTIAL GOVERNMENT DOCUMENT DETECTED</span>
          <span class="sp-sev-critical">CRITICAL — IDENTITY DATA</span>
        </div>
        <code class="sp-match">File identified as: ${govDocType.toUpperCase()} document</code>
        <div class="sp-desc" style="color:#ef4444;font-weight:600">
          This file appears to be a government-issued identity document. Sharing with any AI system exposes
          your full name, date of birth, passport/ID number, nationality, and biometric data.
          <strong>DO NOT SHARE.</strong>
        </div>
      </div>`;
    }

    // ── Magic byte verification ──────────────────
    if (binary.magic) {
      const extMatches = binary.magic.type.toLowerCase().includes(ext) ||
        (ext === 'jpg' && binary.magic.type.includes('JPEG')) ||
        (ext === 'docx' && binary.magic.type.includes('ZIP'));
      rows += `<div class="sp-item sp-item-${binary.magic.risk}">
        <div class="sp-item-top">
          <span class="sp-item-name">File Type Verification</span>
          <span class="sp-sev-${binary.magic.risk}">${binary.magic.risk.toUpperCase()}</span>
        </div>
        <code class="sp-match">Detected: ${binary.magic.type}</code>
        <div class="sp-desc" style="color:${extMatches ? '#10b981' : '#ef4444'}">
          ${extMatches
          ? `File type matches declared extension (.${ext}) — confirmed.`
          : `Extension (.${ext}) does NOT match actual file type — possible disguised file!`}
        </div>
      </div>`;
    }

    // ── GPS coordinates ──────────────────────────
    if (binary.gps) {
      rows += `<div class="sp-item sp-item-critical">
        <div class="sp-item-top">
          <span class="sp-item-name">GPS Location Embedded in Image</span>
          <span class="sp-sev-critical">CRITICAL — LOCATION DATA</span>
        </div>
        <code class="sp-match">Lat: ${binary.gps.lat}  |  Lon: ${binary.gps.lon}</code>
        <div class="sp-desc" style="color:#ef4444">
          This image embeds exact GPS coordinates. Sending exposes a real-world location.
          ${binary.gps.date ? `Photo taken: ${binary.gps.date}.` : ''}
        </div>
      </div>`;
    }

    // ── Full data-leak report from content ───────
    if (findings.length > 0) {
      // Group by category
      const byCategory = {};
      for (const f of findings) {
        if (!byCategory[f.category]) byCategory[f.category] = [];
        byCategory[f.category].push(f);
      }

      const catOrder = ['API Keys', 'Passwords', 'Auth Tokens', 'Private Keys', 'Financial',
        'PII', 'Connection Strings', 'Cloud Secrets', 'Encryption',
        'Network', 'Medical', 'Legal', 'Code Secrets', 'Authentication',
        'Contextual', 'Heuristic', 'File Attachment'];
      const catIcon = {
        'API Keys': 'KEY', 'Passwords': 'PWD', 'Auth Tokens': 'TKN',
        'Private Keys': 'PVT', 'Financial': 'FIN', 'PII': 'PII',
        'Connection Strings': 'DB', 'Cloud Secrets': 'CLD',
        'Encryption': 'ENC', 'Network': 'NET', 'Medical': 'MED',
        'Legal': 'LAW', 'Code Secrets': 'COD'
      };
      const sortedCats = [...new Set([...catOrder, ...Object.keys(byCategory)])]
        .filter(c => byCategory[c]);

      // Threat summary table
      const totalCritical = findings.filter(f => f.severity === 'critical').length;
      const totalHigh = findings.filter(f => f.severity === 'high').length;
      const totalMedium = findings.filter(f => f.severity === 'medium').length;
      const totalLow = findings.filter(f => f.severity === 'low').length;

      rows += `<div class="sp-item sp-item-${contentRisk}">
        <div class="sp-item-top">
          <span class="sp-item-name">DATA LEAK REPORT — File Content</span>
          <span class="sp-sev-${contentRisk}">${findings.length} EXPOSED</span>
        </div>
        <code class="sp-match">
          Risk Score: ${textResult.result.riskScore}/100 &nbsp;|&nbsp;
          ${sortedCats.length} categor${sortedCats.length > 1 ? 'ies' : 'y'}
        </code>
        <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:4px;margin:6px 0;">
          ${totalCritical ? `<div style="background:rgba(220,38,38,.15);border:1px solid #dc2626;border-radius:4px;padding:3px;text-align:center;font-size:9px;color:#dc2626;font-weight:700">${totalCritical} CRITICAL</div>` : ''}
          ${totalHigh ? `<div style="background:rgba(239,68,68,.1);border:1px solid #ef4444;border-radius:4px;padding:3px;text-align:center;font-size:9px;color:#ef4444;font-weight:700">${totalHigh} HIGH</div>` : ''}
          ${totalMedium ? `<div style="background:rgba(249,115,22,.1);border:1px solid #f97316;border-radius:4px;padding:3px;text-align:center;font-size:9px;color:#f97316;font-weight:700">${totalMedium} MEDIUM</div>` : ''}
          ${totalLow ? `<div style="background:rgba(245,158,11,.1);border:1px solid #f59e0b;border-radius:4px;padding:3px;text-align:center;font-size:9px;color:#f59e0b;font-weight:700">${totalLow} LOW</div>` : ''}
        </div>
        <div class="sp-desc" style="color:#ef4444;font-weight:600;margin-bottom:4px">
          If this file is sent to AI, the following data will be exposed:
        </div>
        ${sortedCats.map(cat => {
        const items = byCategory[cat];
        const catSev = items.some(f => f.severity === 'critical') ? 'critical'
          : items.some(f => f.severity === 'high') ? 'high'
            : items.some(f => f.severity === 'medium') ? 'medium' : 'low';
        const badge = catIcon[cat] || cat.slice(0, 3).toUpperCase();
        return `<div style="margin-bottom:6px;border-left:2px solid ${sevColor[catSev]};padding-left:7px;">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:3px;">
              <span style="font-size:10px;font-weight:700;color:${sevColor[catSev]}">
                [${badge}] ${cat}
              </span>
              <span style="font-size:9px;color:var(--text-faint)">${items.length} item${items.length > 1 ? 's' : ''}</span>
            </div>
            ${items.map(f => `<div style="margin:2px 0;padding:3px 6px;background:rgba(0,0,0,.25);border-radius:3px;">
              <span style="font-size:9px;color:${sevColor[f.severity]};font-weight:700">${f.severity.toUpperCase()}</span>
              <span style="font-size:9px;color:var(--text-muted);margin:0 4px">${f.type}:</span>
              <code style="font-size:9px;font-family:monospace;color:#10b981">${f.redacted}</code>
            </div>`).join('')}
          </div>`;
      }).join('')}
      </div>`;

    } else if (textResult?.result) {
      // File was scanned but clean
      rows += `<div class="sp-item sp-item-low">
        <div class="sp-item-top">
          <span class="sp-item-name">Data Leak Report — Content Scanned</span>
          <span class="sp-sev-low">CLEAN</span>
        </div>
        <div class="sp-desc" style="color:#10b981">
          No API keys, passwords, PII, tokens, or other sensitive data detected in file content.
        </div>
      </div>`;

    } else if (textResult?.wasChunked) {
      // Large file was partially scanned — show a note if no findings, or merge with findings above
      if (findings.length === 0) {
        rows += `<div class="sp-item sp-item-${baseRisk}">
          <div class="sp-item-top">
            <span class="sp-item-name">Content Scan — Partial (Large File)</span>
            <span class="sp-sev-${baseRisk}">FIRST 10 MB SCANNED</span>
          </div>
          <div class="sp-desc" style="color:#f59e0b">File is large (${sizeMB} MB). First 10 MB was scanned — no secrets found in visible portion. Remainder not scanned; treat with caution.</div>
        </div>`;
      }

    } else {
      // Non-text file (image, binary, archive) — type-based notes
      const notes = getFileNotes(ext);
      rows += `<div class="sp-item sp-item-${baseRisk}">
        <div class="sp-item-top">
          <span class="sp-item-name">Risk Assessment — ${ext.toUpperCase()} File</span>
          <span class="sp-sev-${baseRisk}">${baseRisk.toUpperCase()}</span>
        </div>
        ${notes.map(n => `<div class="sp-desc">${n}</div>`).join('')}
      </div>`;
    }

    const findingsCount = findings.length + (binary.gps ? 1 : 0) + (govDocType ? 1 : 0);
    return { rows, finalRisk, findingsCount };
  }

  function getFileNotes(ext) {
    const r = [];
    if (['jpg', 'jpeg', 'png', 'heic', 'heif', 'raw', 'tiff'].includes(ext)) r.push('Image file — may contain EXIF data: GPS coordinates, device info, timestamps');
    if (['sql', 'db', 'sqlite', 'mdb'].includes(ext)) r.push('Database file — may contain complete customer records, passwords, financial data');
    if (['env', 'sh', 'bash', 'config', 'conf', 'ini', 'toml', 'yaml', 'yml'].includes(ext)) r.push('Config/env file — commonly stores API keys, passwords, connection strings');
    if (['pdf', 'doc', 'docx', 'xls', 'xlsx'].includes(ext)) r.push('Office document — may contain confidential business data, contracts, personal info');
    if (['zip', 'tar', 'gz', 'rar', '7z'].includes(ext)) r.push('Archive — may bundle many sensitive files. Cannot scan contents.');
    if (['pem', 'key', 'p12', 'pfx', 'jks'].includes(ext)) r.push('CRITICAL: Cryptographic key/certificate — never share with any AI system');
    if (r.length === 0) r.push(`File type .${ext} detected — review contents before sharing with AI`);
    return r;
  }

  // ── Scanning animation overlay ────────────────────────
  function showScanningLoader(fileName) {
    removeOverlay();
    const el = document.createElement('div');
    el.id = 'safeprompt-overlay';
    el.className = 'safeprompt-overlay safeprompt-risk-medium sp-visible';
    el.innerHTML = `<div class="sp-content">
      <div class="sp-header">
        <div class="sp-title">
          <span class="sp-title-text">SafePrompt — Scanning File</span>
          <span class="sp-badge sp-badge-medium">ANALYZING</span>
        </div>
      </div>
      <div style="padding:20px;text-align:center;">
        <div style="font-size:11px;color:var(--text-muted);margin-bottom:12px;">
          Deep scanning: <strong style="color:#10b981">${fileName}</strong>
        </div>
        <div style="display:flex;gap:6px;justify-content:center;align-items:center;margin-bottom:10px;">
          <span style="width:8px;height:8px;border-radius:50%;background:#10b981;animation:sp-pulse 1s ease-in-out infinite"></span>
          <span style="width:8px;height:8px;border-radius:50%;background:#10b981;animation:sp-pulse 1s ease-in-out .2s infinite"></span>
          <span style="width:8px;height:8px;border-radius:50%;background:#10b981;animation:sp-pulse 1s ease-in-out .4s infinite"></span>
        </div>
        <div id="sp-scan-status" style="font-size:10px;color:var(--text-faint);">Reading file contents...</div>
      </div>
    </div>`;
    document.body.appendChild(el);
    currentOverlay = el;
    return el;
  }

  function updateScanStatus(msg) {
    const el = document.getElementById('sp-scan-status');
    if (el) el.textContent = msg;
  }

  // ── Government / identity document keywords (for filename detection) ──
  const GOV_DOC_KEYWORDS = [
    'passport', 'aadhaar', 'aadhar', 'pancard', 'pan card', 'pan-card',
    'visa', 'driving licence', 'driving license', 'voter id', 'voterid',
    'national id', 'nationalid', 'identity card', 'id card', 'idcard',
    'birth certificate', 'ration card', 'adhar', 'adhaar',
  ];

  function detectGovDocFilename(filename) {
    const nl = filename.toLowerCase();
    return GOV_DOC_KEYWORDS.find(k => nl.includes(k)) || null;
  }

  // ── Main file analysis orchestrator ──────────────────
  async function analyzeAndShowFile(files) {
    if (!isEnabled || !files.length) return;

    // Show scanning animation immediately
    const loaderEl = showScanningLoader(files.map(f => f.name).join(', '));

    const results = [];

    for (const file of files) {
      const ext = getFileExt(file.name);
      const sizeMB = (file.size / 1024 / 1024).toFixed(2);
      const baseRisk = FILE_RISKS[ext] || 'low';

      updateScanStatus(`Checking ${file.name} — magic bytes...`);
      const binary = await analyzeFileBinary(file);

      updateScanStatus(`Scanning ${file.name} — looking for secrets...`);
      const textResult = await scanFileText(file);

      // Detect government document from filename
      const govDocType = detectGovDocFilename(file.name);

      results.push({ file, ext, sizeMB, baseRisk, binary, textResult, govDocType });
    }

    // Replace loader with full results overlay
    loaderEl?.remove();
    currentOverlay = null;

    const overallFindings = results.flatMap(r => {
      const { rows, finalRisk, findingsCount } = buildFileResultHTML(r.file, r);
      return [{ rows, finalRisk, findingsCount, file: r.file, ext: r.ext, sizeMB: r.sizeMB }];
    });

    const maxRisk = overallFindings.reduce((acc, r) => {
      const order = { low: 1, medium: 2, high: 3, critical: 4 };
      return (order[r.finalRisk] || 0) > (order[acc] || 0) ? r.finalRisk : acc;
    }, 'medium');

    const totalThreats = overallFindings.reduce((s, r) => s + r.findingsCount, 0);
    const labelsMap = { low: 'LOW RISK', medium: 'PRIVACY RISK', high: 'HIGH RISK', critical: 'CRITICAL RISK' };

    const el = document.createElement('div');
    el.id = 'safeprompt-overlay';
    el.className = `safeprompt-overlay safeprompt-risk-${maxRisk} sp-visible`;
    el.innerHTML = `<div class="sp-content">
      <div class="sp-header">
        <div class="sp-title">
          <span class="sp-title-text">SafePrompt — File Scan Complete</span>
          <span class="sp-badge sp-badge-${maxRisk}">${labelsMap[maxRisk]}</span>
        </div>
        <button class="sp-close">X</button>
      </div>
      <div class="sp-summary">
        Scanned ${files.length} file${files.length > 1 ? 's' : ''}. Found <strong style="color:#ef4444">${totalThreats} privacy threat${totalThreats !== 1 ? 's' : ''}</strong>.
        Sharing files with AI may expose sensitive company data and personal information.
      </div>
      ${overallFindings.map(r => `
        <div style="margin:8px 0 4px;padding:5px 8px;background:rgba(255,255,255,.04);border-radius:6px;border-left:2px solid #10b981;">
          <div style="font-size:10px;color:#10b981;font-weight:700;letter-spacing:.05em;">
            FILE: ${r.file.name} &nbsp; (.${r.ext}, ${r.sizeMB} MB)
          </div>
        </div>
        <div class="sp-list">${r.rows}</div>
      `).join('')}
      <div class="sp-actions">
        <button class="sp-btn sp-edit" id="sp-file-cancel-btn">Remove File — Safer Option</button>
        <button class="sp-btn sp-proceed" id="sp-file-ok-btn">I Accept Risk — Continue</button>
      </div>
    </div>`;

    document.body.appendChild(el);
    currentOverlay = el;
    el.querySelector('.sp-close').onclick = () => removeOverlay();
    el.querySelector('#sp-file-ok-btn').onclick = () => {
      removeOverlay();
      try {
        chrome.runtime.sendMessage({
          type: 'SCAN_RESULT', data: {
            findings: files.map(f => ({ category: 'File Attachment', severity: FILE_RISKS[getFileExt(f.name)] || 'medium', type: `File: ${f.name}` })),
            riskLevel: maxRisk, riskScore: Math.min(100, totalThreats * 20 + 40)
          }
        });
      } catch (e) { }
    };
    el.querySelector('#sp-file-cancel-btn').onclick = () => {
      removeOverlay();
      removeAttachedFiles();
    };
  }

  // ── Track the last file input that triggered detection ──
  let _lastFileInput = null;
  let _lastDropTarget = null;

  // ── Actively remove the file from the AI chat UI ──────
  function removeAttachedFiles() {
    // Strategy 1: Reset the file input element
    if (_lastFileInput) {
      try {
        _lastFileInput.value = '';
        _lastFileInput.dispatchEvent(new Event('change', { bubbles: true }));
      } catch (e) { }
      _lastFileInput = null;
    }

    // Strategy 2: Click every platform-specific remove/close button on attachment chips
    const removeSelectors = [
      // Generic close buttons on attachment containers
      '[class*="attach"] button[aria-label], [class*="upload"] button[aria-label]',
      '[class*="file-chip"] button, [class*="attachment-chip"] button',
      // ChatGPT
      'button[data-testid*="remove"], button[data-testid*="delete"]',
      '[class*="PaperclipAttach"] button, [class*="attachment"] button.close',
      // Gemini
      '[class*="file-container"] button, [class*="file-thumbnail"] button',
      '[jsname][class*="close"], [class*="dismiss"][role="button"]',
      'mat-icon-button[aria-label*="Remove"], mat-icon-button[aria-label*="Delete"]',
      // Claude
      '[class*="FilePreview"] button, [class*="file-preview"] button',
      '[class*="Attachment"] [class*="remove"], [class*="attachment"] [class*="delete"]',
      // Perplexity / generic
      'button[aria-label="Remove file"], button[aria-label="Delete file"]',
      'button[aria-label="Remove"], button[aria-label="Delete"]',
      // Broad fallback: any button containing X/× near an attachment wrapper
      '[data-filetype] button, [data-filename] button',
    ];

    // Click buttons that appear to be file removal controls
    for (const sel of removeSelectors) {
      try {
        document.querySelectorAll(sel).forEach(btn => {
          // Only click if its text/aria or nearby content suggests it's a file removal button
          const label = (btn.getAttribute('aria-label') || btn.textContent || '').toLowerCase();
          const inAttach = btn.closest(
            '[class*="attach"], [class*="upload"], [class*="file"], [class*="thumbnail"], [class*="preview"]'
          );
          if (inAttach || /remove|delete|dismiss|close|clear/i.test(label)) {
            btn.click();
          }
        });
      } catch (e) { }
    }

    // Strategy 3: Dispatch Escape key to close any modal/attachment dialog
    try {
      const esc = new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true });
      document.activeElement?.dispatchEvent(esc);
      document.dispatchEvent(esc);
    } catch (e) { }

    // Strategy 4: Find and remove attachment thumbnail DOM nodes directly
    const thumbSelectors = [
      '[class*="file-chip"]', '[class*="attachment-chip"]',
      '[class*="FilePreview"]', '[class*="file-preview"]',
      '[class*="attached-file"]', '[class*="file-attachment"]',
      '[data-filetype]', '[data-filename]',
    ];
    for (const sel of thumbSelectors) {
      try {
        document.querySelectorAll(sel).forEach(el => {
          if (el.closest('form, [role="textbox"], [contenteditable]'))
            el.remove();
        });
      } catch (e) { }
    }
  }

  function handleFileAttachment(files, sourceInput) {
    if (!isEnabled) return;
    if (sourceInput) _lastFileInput = sourceInput;
    analyzeAndShowFile([...files]);
  }

  function setupFileWatcher() {
    // 1. Standard file picker — capture source input
    document.addEventListener('change', e => {
      if (e.target.type === 'file' && e.target.files?.length > 0)
        handleFileAttachment(e.target.files, e.target);
    }, true);

    // 2. Paste with file/image data
    document.addEventListener('paste', e => {
      const fileItems = [...(e.clipboardData?.items || [])].filter(i => i.kind === 'file');
      if (fileItems.length > 0) {
        const fs = fileItems.map(i => i.getAsFile()).filter(Boolean);
        if (fs.length > 0) handleFileAttachment(fs);
      }
    }, true);

    // 3. Drag-and-drop
    document.addEventListener('drop', e => {
      const fs = [...(e.dataTransfer?.files || [])];
      if (fs.length > 0) handleFileAttachment(fs, null);
    }, true);
  }

  // ══════════════════════════════════════════════════════
  // INIT
  // ══════════════════════════════════════════════════════
  function loadSettings() {
    try {
      chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }, res => {
        if (!res) return;
        isEnabled = res.enabled !== false;
        if (res.sensitivityLevel) sensitivityLevel = res.sensitivityLevel;
        if (res.enabledCategories) {
          enabledCategories = new Set(res.enabledCategories);
          enabledCategories.add('Contextual');
          enabledCategories.add('Heuristic');
        }
      });
    } catch (e) { }
  }

  try {
    chrome.runtime.onMessage.addListener(msg => {
      if (msg.type === 'SETTINGS_UPDATED') {
        if (msg.data.enabled !== undefined) isEnabled = msg.data.enabled;
        if (msg.data.enabledCategories) {
          enabledCategories = new Set(msg.data.enabledCategories);
          enabledCategories.add('Contextual'); enabledCategories.add('Heuristic');
        }
      }
    });
  } catch (e) { }

  const obs = new MutationObserver(muts => {
    if (muts.some(m => m.addedNodes.length > 0)) requestAnimationFrame(scanAndMonitor);
  });

  function init() {
    console.log('[SafePrompt] Initialized — 3-layer detection + file watcher active');
    loadSettings();
    scanAndMonitor();
    setupFileWatcher();
    obs.observe(document.body, { childList: true, subtree: true });
    setInterval(scanAndMonitor, 2500);
  }

  document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', init) : init();
})();
