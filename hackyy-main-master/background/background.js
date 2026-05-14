/**
 * SafePrompt — Background Service Worker
 */
const DEFAULTS = {
  enabled: true,
  sensitivityLevel: 'medium',
  enabledCategories: [
    'API Keys','Passwords','Auth Tokens','Private Keys','Financial','PII',
    'Connection Strings','Cloud Secrets','Encryption','Network','Medical',
    'Legal','Code Secrets','Authentication','Contextual','Heuristic'
  ],
  stats: { totalScans:0, threatsDetected:0, threatsBlocked:0, lastDetection:null, sessionsProtected:0, categoryCounts:{} },
  recentActivity: []
};

chrome.runtime.onInstalled.addListener(d => {
  if (d.reason === 'install') chrome.storage.local.set(DEFAULTS);
  chrome.action.setBadgeBackgroundColor({ color: '#10b981' });
  chrome.action.setBadgeText({ text: '✓' });
});

chrome.runtime.onMessage.addListener((msg, sender, respond) => {
  if (msg.type === 'SCAN_RESULT') {
    chrome.storage.local.get(['stats','recentActivity'], r => {
      const stats = r.stats || DEFAULTS.stats;
      stats.totalScans++;
      if (msg.data.findings?.length > 0) {
        stats.threatsDetected += msg.data.findings.length;
        stats.lastDetection = new Date().toISOString();
        msg.data.findings.forEach(f => { stats.categoryCounts[f.category] = (stats.categoryCounts[f.category]||0)+1; });
        chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
        chrome.action.setBadgeText({ text: String(msg.data.findings.length) });
        setTimeout(() => {
          chrome.action.setBadgeBackgroundColor({ color: '#10b981' });
          chrome.action.setBadgeText({ text: '✓' });
        }, 30000);
      }
      const activity = r.recentActivity || [];
      try {
        if (sender.tab) {
          activity.unshift({
            timestamp: new Date().toISOString(),
            site: new URL(sender.tab.url).hostname,
            findingsCount: msg.data.findings?.length || 0,
            riskLevel: msg.data.riskLevel,
            categories: [...new Set((msg.data.findings||[]).map(f=>f.category))],
            specificTypes: [...new Set((msg.data.findings||[]).map(f=>f.type))],
            action: 'detected'  // will be updated to 'redacted' if user triggers auto-redact
          });
          if (activity.length > 30) activity.length = 30;
        }
      } catch(e) {}
      chrome.storage.local.set({ stats, recentActivity: activity });
    });
    respond({ ok: true });

  } else if (msg.type === 'THREAT_BLOCKED') {
    chrome.storage.local.get(['stats', 'recentActivity'], r => {
      const stats = r.stats || DEFAULTS.stats;
      stats.threatsBlocked += msg.data.count || 1;
      // Mark the most recent activity entry as redacted
      const activity = r.recentActivity || [];
      if (activity.length > 0 && activity[0].action === 'detected') {
        activity[0].action = 'redacted';
      }
      chrome.storage.local.set({ stats, recentActivity: activity });
    });
    respond({ ok: true });

  } else if (msg.type === 'GET_SETTINGS') {
    chrome.storage.local.get(null, r => {
      respond({ enabled: r.enabled ?? true, sensitivityLevel: r.sensitivityLevel || 'medium', enabledCategories: r.enabledCategories || DEFAULTS.enabledCategories });
    });
    return true;

  } else if (msg.type === 'UPDATE_SETTINGS') {
    chrome.storage.local.set(msg.data, () => {
      chrome.tabs.query({}, tabs => {
        tabs.forEach(t => chrome.tabs.sendMessage(t.id, { type:'SETTINGS_UPDATED', data:msg.data }).catch(()=>{}));
      });
      respond({ ok: true });
    });
    return true;

  } else if (msg.type === 'CLEAR_STATS') {
    chrome.storage.local.set({ stats: DEFAULTS.stats, recentActivity: [] }, () => {
      chrome.action.setBadgeText({ text: '✓' });
      respond({ ok: true });
    });
    return true;

  } else if (msg.type === 'GET_ALL') {
    chrome.storage.local.get(null, respond);
    return true;
  }
});
