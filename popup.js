// ============================================================
// BugHunter Popup - Enhanced UI with Detail Panel
// ============================================================

let allFindings = [];
let selectedId = null;
let activeFilters = { category: 'all', severities: new Set(), search: '', showOnlyUnreviewed: false };

// Request log state
let logEntries = [];
let logFilters = { search: '', flaggedOnly: false };
const MAX_LOG_RENDER = 300;

const $ = id => document.getElementById(id);
const esc = str => { const d = document.createElement('div'); d.textContent = str; return d.innerHTML; };

// ---- Initialize ----
function init() {
  chrome.runtime.sendMessage({ type: 'GET_STATE' }, s => {
    if (!s) return;
    $('toggleEnabled').checked = s.isEnabled;
    $('cfgIDOR').checked = s.config?.checkIDOR !== false;
    $('cfgRedirect').checked = s.config?.checkOpenRedirect !== false;
    $('cfgInfoDisc').checked = s.config?.checkInfoDisclosure !== false;
    renderIgnoredDomains(s.config?.ignoredDomains || []);
  });
  chrome.runtime.sendMessage({ type: 'GET_FINDINGS' }, data => {
    if (data?.findings) { allFindings = data.findings; updateStats(); renderList(); }
  });
}

// ---- Stats ----
function updateStats() {
  $('statTotal').textContent = allFindings.length;
  $('statIDOR').textContent = allFindings.filter(f => f.category === 'IDOR').length;
  $('statRedirect').textContent = allFindings.filter(f => f.category === 'Open Redirect').length;
  $('statInfo').textContent = allFindings.filter(f => f.category === 'Info Disclosure').length;
  $('statHigh').textContent = allFindings.filter(f => f.severity === 'high').length;
}

// ---- Filtering ----
function getFiltered() {
  return allFindings.filter(f => {
    if (activeFilters.category !== 'all') {
      if (['IDOR','Open Redirect','Info Disclosure'].includes(activeFilters.category) && f.category !== activeFilters.category) return false;
      if (activeFilters.category === 'high' && f.severity !== 'high') return false;
    }
    if (activeFilters.severities.size > 0 && !activeFilters.severities.has(f.severity)) return false;
    if (activeFilters.showOnlyUnreviewed && f.reviewed) return false;
    if (activeFilters.search) {
      const q = activeFilters.search.toLowerCase();
      if (!`${f.domain} ${f.title} ${f.description} ${f.url} ${JSON.stringify(f.detail)}`.toLowerCase().includes(q)) return false;
    }
    return true;
  });
}

// ---- Render List ----
function renderList() {
  const filtered = getFiltered();
  const sevOrder = { high: 0, medium: 1, low: 2, info: 3 };
  filtered.sort((a, b) => {
    if (a.reviewed !== b.reviewed) return a.reviewed ? 1 : -1;
    if (sevOrder[a.severity] !== sevOrder[b.severity]) return sevOrder[a.severity] - sevOrder[b.severity];
    return new Date(b.timestamp) - new Date(a.timestamp);
  });

  const list = $('findingsList');
  if (!filtered.length) {
    list.innerHTML = '<div class="empty-state"><div class="icon">🎯</div><p>No findings yet</p><p class="hint">Start browsing to discover attack surface</p></div>';
    return;
  }

  list.innerHTML = filtered.map(f => {
    const catClass = f.category === 'IDOR' ? 'idor' : f.category === 'Open Redirect' ? 'redirect' : 'info-disc';
    return `<div class="finding-row ${f.reviewed ? 'reviewed' : ''} ${f.id === selectedId ? 'active' : ''}" data-id="${f.id}">
      <span class="severity-dot ${f.severity}"></span>
      <span class="cat-badge ${catClass}">${esc(f.category)}</span>
      <div class="finding-row-text">
        <div class="finding-row-title">${esc(f.title)}</div>
        <div class="finding-row-domain">${esc(f.domain)}</div>
      </div>
    </div>`;
  }).join('');
}

// ---- Select Finding → Open Detail ----
function selectFinding(id) {
  selectedId = id;
  const f = allFindings.find(x => x.id === id);
  if (!f) return;

  // Highlight active row
  document.querySelectorAll('.finding-row').forEach(r => r.classList.toggle('active', r.dataset.id === id));

  // Open panel
  $('findingsList').classList.add('shrunk');
  $('detailPanel').classList.add('open');

  // Generate guide
  const guide = AttackGuides.generate(f);
  renderDetail(f, guide);
}

// ---- Close Detail ----
function closeDetail() {
  selectedId = null;
  $('findingsList').classList.remove('shrunk');
  $('detailPanel').classList.remove('open');
  document.querySelectorAll('.finding-row').forEach(r => r.classList.remove('active'));
}

// ---- Render Detail Panel ----
function renderDetail(f, guide) {
  if (!guide) {
    $('detailScroll').innerHTML = '<div style="padding:40px;text-align:center;color:var(--text-muted)">No guide available for this finding type.</div>';
    $('detailActionBar').innerHTML = '';
    return;
  }

  const catClass = f.category === 'IDOR' ? 'idor' : f.category === 'Open Redirect' ? 'redirect' : 'info-disc';
  const time = new Date(f.timestamp).toLocaleString();

  let html = '';

  // Header
  html += `<div class="detail-header">
    <div class="detail-title">${esc(f.title)}</div>
    <button class="detail-close">✕</button>
  </div>`;

  // Meta
  html += `<div class="detail-meta">
    <span class="sev-badge ${f.severity}">${f.severity}</span>
    <span class="cat-badge ${catClass}">${esc(f.category)}</span>
    <span class="detail-time">${time}</span>
  </div>`;

  // Tabs
  html += `<div class="detail-tabs">
    <div class="dtab active" data-tab="overview">📋 Overview</div>
    <div class="dtab" data-tab="attack">⚔️ Attack Guide</div>
    <div class="dtab" data-tab="payloads">🎯 Payloads</div>
    <div class="dtab" data-tab="commands">💻 Commands</div>
  </div>`;

  // =============== TAB: OVERVIEW ===============
  html += `<div class="dtab-content active" data-tab="overview">`;

  // URL Breakdown
  if (guide.urlBreakdown) {
    const u = guide.urlBreakdown;
    html += `<div class="dsec">
      <div class="dsec-title"><span class="ico">🔗</span> Target URL</div>
      <div class="url-block">
        <button class="url-copy" data-copy="${esc(u.fullUrl)}">Copy</button>
        <span style="color:var(--text-muted)">${esc(u.protocol)}</span>//<span style="color:var(--accent-green);font-weight:600">${esc(u.host)}</span><span class="hl-cyan">${esc(u.pathname)}</span>${u.search ? `<span class="hl-orange">${esc(u.search)}</span>` : ''}${u.hash ? `<span style="color:var(--accent-purple)">${esc(u.hash)}</span>` : ''}
      </div>
    </div>`;
  }

  // Parameters table
  if (guide.paramsTable && guide.paramsTable.length > 0) {
    html += `<div class="dsec">
      <div class="dsec-title"><span class="ico">📊</span> Parameters & IDs</div>
      <table class="params-table">
        <tr><th>Name</th><th>Value</th><th>Source</th><th>Flag</th></tr>
        ${guide.paramsTable.map(p => `<tr>
          <td class="p-key">${esc(p.key)}</td>
          <td class="p-val">${esc(String(p.value).substring(0, 80))}${String(p.value).length > 80 ? '...' : ''}</td>
          <td style="color:var(--text-muted);font-size:9px">${esc(p.source)}</td>
          <td>${p.flag ? `<span class="p-flag ${p.flag.type}">${p.flag.label}</span>` : ''}</td>
        </tr>`).join('')}
      </table>
    </div>`;
  }

  // Description
  html += `<div class="dsec">
    <div class="dsec-title"><span class="ico">📝</span> Description</div>
    <div style="font-size:12px;color:var(--text-secondary);line-height:1.5;padding:6px 0">${esc(f.description)}</div>
  </div>`;

  // Finding detail key-value pairs
  const detailEntries = Object.entries(f.detail || {}).filter(([k]) => k !== 'suggestion');
  if (detailEntries.length > 0) {
    html += `<div class="dsec">
      <div class="dsec-title"><span class="ico">🔍</span> Raw Details</div>
      <div class="code-block">${detailEntries.map(([k, v]) => `<span class="fl">${esc(k)}</span>: <span class="st">${esc(String(v).substring(0, 300))}</span>`).join('\n')}</div>
    </div>`;
  }

  // Impact & Success indicators
  if (guide.impact) {
    html += renderImpactBox(guide.impact);
  }
  if (guide.successIndicators) {
    html += renderImpactBox(guide.successIndicators);
  }

  html += `</div>`; // end overview tab

  // =============== TAB: ATTACK GUIDE ===============
  html += `<div class="dtab-content" data-tab="attack">`;

  if (guide.steps && guide.steps.length > 0) {
    html += `<div class="dsec">
      <div class="dsec-title"><span class="ico">⚔️</span> Step-by-Step Attack Guide</div>
      <ol class="attack-steps">
        ${guide.steps.map(s => `<li class="attack-step">
          <div class="step-t">${s.title}</div>
          <div class="step-d">${s.desc}</div>
        </li>`).join('')}
      </ol>
    </div>`;
  }

  // Impact repeated in attack tab for convenience
  if (guide.impact) html += renderImpactBox(guide.impact);
  if (guide.successIndicators) html += renderImpactBox(guide.successIndicators);

  html += `</div>`; // end attack tab

  // =============== TAB: PAYLOADS ===============
  html += `<div class="dtab-content" data-tab="payloads">`;

  if (guide.payloads && guide.payloads.length > 0) {
    guide.payloads.forEach(pg => {
      html += `<div class="dsec">
        <div class="payload-grp">
          <div class="payload-lbl">${esc(pg.label)}</div>
          ${pg.items.map(item => `<div class="payload-item" data-copy="${esc(item)}">
            <span class="pl-text">${esc(item)}</span>
            <span class="pl-copy">📋 click to copy</span>
          </div>`).join('')}
        </div>
      </div>`;
    });
  } else {
    html += '<div style="padding:30px;text-align:center;color:var(--text-muted);font-size:12px">No specific payloads for this finding type. See the Attack Guide tab for manual testing steps.</div>';
  }

  // Quick payload builder for open redirect
  if (f.category === 'Open Redirect') {
    const d = f.detail || {};
    const paramName = d.param_name || 'redirect';
    let parsedUrl;
    try { parsedUrl = new URL(f.url); } catch {}
    if (parsedUrl) {
      const base = `${parsedUrl.origin}${parsedUrl.pathname}`;
      html += `<div class="dsec">
        <div class="dsec-title"><span class="ico">🔧</span> Quick Payload URLs (click to copy full URL)</div>
        ${['https://evil.com','//evil.com','/\\\\evil.com','https://evil.com%23.trusted.com','https://trusted.com@evil.com'].map(p =>
          `<div class="payload-item" data-copy="${esc(base + '?' + paramName + '=' + p)}">
            <span class="pl-text" style="font-size:10px">${esc(base)}?${esc(paramName)}=<span style="color:var(--accent-red)">${esc(p)}</span></span>
            <span class="pl-copy">📋</span>
          </div>`
        ).join('')}
      </div>`;
    }
  }

  // Quick ID enumeration for IDOR
  if (f.category === 'IDOR' && f.detail?.id_value && /^\d+$/.test(f.detail.id_value)) {
    const id = Number(f.detail.id_value);
    let parsedUrl;
    try { parsedUrl = new URL(f.url); } catch {}
    if (parsedUrl) {
      html += `<div class="dsec">
        <div class="dsec-title"><span class="ico">🔧</span> Quick ID Test URLs (click to copy)</div>
        ${[id-2, id-1, id+1, id+2, 0, 1].filter(v => v >= 0 && v !== id).map(v => {
          const testUrl = f.url.replace(String(id), String(v));
          return `<div class="payload-item" data-copy="${esc(testUrl)}">
            <span class="pl-text" style="font-size:10px">ID=${v} → ${esc(testUrl.substring(0, 90))}${testUrl.length > 90 ? '...' : ''}</span>
            <span class="pl-copy">📋</span>
          </div>`;
        }).join('')}
      </div>`;
    }
  }

  html += `</div>`; // end payloads tab

  // =============== TAB: COMMANDS ===============
  html += `<div class="dtab-content" data-tab="commands">`;

  if (guide.curlCommands && guide.curlCommands.length > 0) {
    guide.curlCommands.forEach(cc => {
      html += `<div class="dsec">
        <div class="code-block">
          <button class="code-copy" data-copy="${esc(cc.cmd)}">Copy</button>
          <div class="code-label">${esc(cc.label)}</div>
${highlightBash(cc.cmd)}</div>
      </div>`;
    });
  } else {
    html += '<div style="padding:30px;text-align:center;color:var(--text-muted);font-size:12px">No specific commands for this finding type.</div>';
  }

  // Burp Suite repeater note
  html += `<div class="dsec">
    <div class="impact-box warn">
      <div class="ib-title">💡 Burp Suite Tip</div>
      <div class="ib-text">For interactive testing, send this request to Burp Repeater: right-click the request in Proxy History → "Send to Repeater". This lets you modify parameters and replay instantly without re-navigating.</div>
    </div>
  </div>`;

  html += `</div>`; // end commands tab

  $('detailScroll').innerHTML = html;

  // Action bar (no inline handlers, uses data attributes)
  $('detailActionBar').innerHTML = `
    <button class="btn-sm" data-action="copy-report" data-id="${f.id}">📋 Copy Report</button>
    <button class="btn-sm" data-action="mark-reviewed" data-id="${f.id}">✓ Reviewed</button>
    <button class="btn-sm danger" data-action="delete" data-id="${f.id}">✕ Delete</button>
    <div style="flex:1"></div>
    <button class="btn-sm" data-action="open-url" data-url="${esc(f.url)}">↗ Open URL</button>
  `;
}

// ---- Render helpers ----
function renderImpactBox(data) {
  return `<div class="dsec">
    <div class="impact-box ${data.type}">
      <div class="ib-title">${esc(data.title)}</div>
      <div class="ib-text"><ul>${data.items.map(i => `<li>${esc(i)}</li>`).join('')}</ul></div>
    </div>
  </div>`;
}

function highlightBash(cmd) {
  return esc(cmd)
    .replace(/^(curl|for|do|done|echo|sleep|aws|grep)/gm, '<span class="cm">$1</span>')
    .replace(/(\s)(-[A-Za-z]+)/g, '$1<span class="fl">$2</span>')
    .replace(/("https?:\/\/[^"]*")/g, '<span class="st">$1</span>')
    .replace(/(#[^\n]*)/g, '<span class="co">$1</span>')
    .replace(/(YOUR_SESSION_COOKIE)/g, '<span style="color:var(--accent-red);font-weight:600">$1</span>');
}

// ---- Tab switching ----
function switchTab(tabEl) {
  const tabName = tabEl.dataset.tab;
  document.querySelectorAll('.dtab').forEach(t => t.classList.toggle('active', t.dataset.tab === tabName));
  document.querySelectorAll('.dtab-content').forEach(c => c.classList.toggle('active', c.dataset.tab === tabName));
}

// ---- Actions ----
function copyText(text, el) {
  navigator.clipboard.writeText(text).then(() => {
    if (el) { el.classList.add('copy-flash'); setTimeout(() => el.classList.remove('copy-flash'), 600); }
  });
}

function copyFullReport(id) {
  const f = allFindings.find(x => x.id === id);
  if (!f) return;
  const guide = AttackGuides.generate(f);
  let report = [
    `## ${f.category}: ${f.title}`,
    `**Severity:** ${f.severity.toUpperCase()}`,
    `**URL:** ${f.url}`,
    `**Domain:** ${f.domain}`,
    `**Timestamp:** ${f.timestamp}`,
    '',
    `### Description`,
    f.description,
    ''
  ];
  if (f.detail) {
    report.push('### Technical Details');
    Object.entries(f.detail).forEach(([k, v]) => report.push(`- **${k}:** ${v}`));
    report.push('');
  }
  if (guide?.steps) {
    report.push('### Reproduction Steps');
    guide.steps.forEach((s, i) => {
      report.push(`${i + 1}. **${s.title}**`);
      report.push(`   ${s.desc.replace(/<code>/g, '`').replace(/<\/code>/g, '`')}`);
    });
    report.push('');
  }
  if (guide?.curlCommands?.length) {
    report.push('### Test Commands');
    guide.curlCommands.forEach(c => {
      report.push(`**${c.label}:**`);
      report.push('```bash');
      report.push(c.cmd);
      report.push('```');
      report.push('');
    });
  }
  if (guide?.impact) {
    report.push(`### ${guide.impact.title}`);
    guide.impact.items.forEach(i => report.push(`- ${i}`));
  }
  navigator.clipboard.writeText(report.join('\n'));
}

function markReviewedFromDetail(id) {
  chrome.runtime.sendMessage({ type: 'MARK_REVIEWED', id }, () => {
    const f = allFindings.find(x => x.id === id);
    if (f) f.reviewed = true;
    renderList(); updateStats();
  });
}

function deleteFromDetail(id) {
  chrome.runtime.sendMessage({ type: 'DELETE_FINDING', id }, () => {
    allFindings = allFindings.filter(x => x.id !== id);
    closeDetail(); renderList(); updateStats();
  });
}

function openInTab(url) {
  chrome.tabs.create({ url, active: true });
}

function formatTime(ts) {
  const d = new Date(ts), now = new Date(), diff = Math.floor((now - d) / 60000);
  if (diff < 1) return 'now'; if (diff < 60) return `${diff}m`;
  const h = Math.floor(diff / 60); if (h < 24) return `${h}h`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

// ============================================================
// Event Delegation (no inline onclick handlers - CSP compliant)
// ============================================================

// Findings list - click on finding rows
$('findingsList').addEventListener('click', (e) => {
  const row = e.target.closest('.finding-row');
  if (row && row.dataset.id) selectFinding(row.dataset.id);
});

// Detail scroll - close, tabs, copy buttons, payload items
$('detailScroll').addEventListener('click', (e) => {
  // Close button
  if (e.target.closest('.detail-close')) {
    closeDetail();
    return;
  }

  // Tab switching
  const tab = e.target.closest('.dtab');
  if (tab && tab.dataset.tab) {
    switchTab(tab);
    return;
  }

  // Copy buttons (url-copy, code-copy) with data-copy
  const copyBtn = e.target.closest('.url-copy[data-copy], .code-copy[data-copy]');
  if (copyBtn) {
    copyText(copyBtn.dataset.copy, copyBtn);
    return;
  }

  // Payload items with data-copy
  const payloadItem = e.target.closest('.payload-item[data-copy]');
  if (payloadItem) {
    copyText(payloadItem.dataset.copy, payloadItem);
    return;
  }
});

// Action bar - copy report, mark reviewed, delete, open URL
$('detailActionBar').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;

  switch (btn.dataset.action) {
    case 'copy-report': copyFullReport(btn.dataset.id); break;
    case 'mark-reviewed': markReviewedFromDetail(btn.dataset.id); break;
    case 'delete': deleteFromDetail(btn.dataset.id); break;
    case 'open-url': openInTab(btn.dataset.url); break;
  }
});

// Ignored domains - remove button
$('ignoredDomains').addEventListener('click', (e) => {
  const removeBtn = e.target.closest('.remove[data-domain]');
  if (removeBtn) removeDomain(removeBtn.dataset.domain);
});

// ---- Static Event Listeners ----
$('toggleEnabled').addEventListener('change', e => chrome.runtime.sendMessage({ type: 'TOGGLE_ENABLED', enabled: e.target.checked }));
$('searchInput').addEventListener('input', e => { activeFilters.search = e.target.value; renderList(); });

document.querySelectorAll('.stat-item').forEach(item => item.addEventListener('click', () => {
  document.querySelectorAll('.stat-item').forEach(i => i.classList.remove('active'));
  item.classList.add('active');
  activeFilters.category = item.dataset.filter;
  renderList();
}));

document.querySelectorAll('.filter-chip[data-severity]').forEach(chip => chip.addEventListener('click', () => {
  chip.classList.toggle('active');
  const s = chip.dataset.severity;
  activeFilters.severities.has(s) ? activeFilters.severities.delete(s) : activeFilters.severities.add(s);
  renderList();
}));

document.querySelector('.filter-chip[data-show="unreviewed"]').addEventListener('click', function() {
  this.classList.toggle('active');
  activeFilters.showOnlyUnreviewed = this.classList.contains('active');
  renderList();
});

$('btnClear').addEventListener('click', () => {
  if (!confirm('Clear all findings?')) return;
  chrome.runtime.sendMessage({ type: 'CLEAR_FINDINGS' }, () => { allFindings = []; closeDetail(); updateStats(); renderList(); });
});

$('btnMarkAll').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'MARK_ALL_REVIEWED' }, () => { allFindings.forEach(f => f.reviewed = true); renderList(); updateStats(); });
});

$('btnExport').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'EXPORT_FINDINGS' }, data => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = `bughunter-${new Date().toISOString().split('T')[0]}.json`;
    a.click(); URL.revokeObjectURL(a.href);
  });
});

$('btnSettings').addEventListener('click', () => {
  // Close log panel if open
  $('logPanel').classList.remove('visible');
  const p = $('settingsPanel'), m = $('mainContent'), s = $('statsBar'), fb = $('filterBar');
  if (p.classList.contains('visible')) {
    p.classList.remove('visible'); m.style.display = ''; s.style.display = ''; fb.style.display = '';
  } else {
    p.classList.add('visible'); m.style.display = 'none'; s.style.display = 'none'; fb.style.display = 'none';
  }
});

$('btnCloseSettings').addEventListener('click', () => {
  $('settingsPanel').classList.remove('visible');
  $('mainContent').style.display = ''; $('statsBar').style.display = ''; $('filterBar').style.display = '';
});

['cfgIDOR','cfgRedirect','cfgInfoDisc'].forEach(id => {
  $(id).addEventListener('change', () => {
    chrome.runtime.sendMessage({ type: 'UPDATE_CONFIG', config: {
      checkIDOR: $('cfgIDOR').checked,
      checkOpenRedirect: $('cfgRedirect').checked,
      checkInfoDisclosure: $('cfgInfoDisc').checked
    }});
  });
});

$('btnAddDomain').addEventListener('click', () => {
  const domain = $('addDomainInput').value.trim();
  if (!domain) return;
  chrome.runtime.sendMessage({ type: 'GET_STATE' }, state => {
    const domains = state.config?.ignoredDomains || [];
    if (!domains.includes(domain)) {
      domains.push(domain);
      chrome.runtime.sendMessage({ type: 'UPDATE_CONFIG', config: { ignoredDomains: domains } }, () => {
        renderIgnoredDomains(domains); $('addDomainInput').value = '';
      });
    }
  });
});

function renderIgnoredDomains(domains) {
  $('ignoredDomains').innerHTML = domains.map(d => `<span class="ignored-domain-item">${esc(d)}<span class="remove" data-domain="${esc(d)}">&times;</span></span>`).join('');
}

function removeDomain(domain) {
  chrome.runtime.sendMessage({ type: 'GET_STATE' }, state => {
    const domains = (state.config?.ignoredDomains || []).filter(d => d !== domain);
    chrome.runtime.sendMessage({ type: 'UPDATE_CONFIG', config: { ignoredDomains: domains } }, () => renderIgnoredDomains(domains));
  });
}

// ============================================================
// Request Log Panel
// ============================================================

function showLogPanel() {
  $('logPanel').classList.add('visible');
  $('mainContent').style.display = 'none';
  $('statsBar').style.display = 'none';
  $('filterBar').style.display = 'none';
  $('settingsPanel').classList.remove('visible');
  // Fetch current log from background
  chrome.runtime.sendMessage({ type: 'GET_REQUEST_LOG' }, data => {
    if (data?.log) {
      logEntries = data.log;
      updateLogStats();
      renderLog();
    }
  });
}

function hideLogPanel() {
  $('logPanel').classList.remove('visible');
  $('mainContent').style.display = '';
  $('statsBar').style.display = '';
  $('filterBar').style.display = '';
}

function updateLogStats() {
  $('logTotal').textContent = logEntries.length;
  $('logFlagged').textContent = logEntries.filter(e => e.flagged).length;
}

function getFilteredLog() {
  let filtered = logEntries;
  if (logFilters.flaggedOnly) {
    filtered = filtered.filter(e => e.flagged);
  }
  if (logFilters.search) {
    const q = logFilters.search.toLowerCase();
    filtered = filtered.filter(e =>
      (e.url && e.url.toLowerCase().includes(q)) ||
      (e.method && e.method.toLowerCase().includes(q)) ||
      (e.domain && e.domain.toLowerCase().includes(q)) ||
      (e.flagReasons && e.flagReasons.some(r => r.toLowerCase().includes(q)))
    );
  }
  return filtered;
}

function renderLog() {
  const filtered = getFilteredLog();
  const list = $('logList');

  if (!filtered.length) {
    list.innerHTML = '<div class="empty-state" style="padding:40px"><div class="icon">📡</div><p>' +
      (logEntries.length === 0 ? 'No requests logged' : 'No matching requests') +
      '</p><p class="hint">' +
      (logEntries.length === 0 ? 'Browse with scanning enabled to capture traffic' : 'Try adjusting your filters') +
      '</p></div>';
    return;
  }

  // Show most recent first, limit to MAX_LOG_RENDER
  const toRender = filtered.slice(-MAX_LOG_RENDER).reverse();

  list.innerHTML = toRender.map(e => {
    const time = new Date(e.timestamp);
    const timeStr = time.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const methodClass = (e.method || 'get').toLowerCase();
    const statusClass = e.statusCode ? ('s' + Math.floor(e.statusCode / 100) + 'xx') : '';
    const statusText = e.statusCode || '...';

    let flagsHtml = '';
    if (e.flagged && e.flagReasons.length > 0) {
      flagsHtml = '<div class="log-flags">' +
        e.flagReasons.map(r => `<span class="log-flag-badge">${esc(r)}</span>`).join('') +
        '</div>';
    }

    return `<div class="log-entry ${e.flagged ? 'flagged' : ''}">
      <span class="log-time">${timeStr}</span>
      <span class="log-method ${methodClass}">${esc(e.method || 'GET')}</span>
      <span class="log-status ${statusClass}">${statusText}</span>
      <div class="log-body">
        <div class="log-url" title="${esc(e.url)}">${esc(e.url)}</div>
        ${flagsHtml}
      </div>
      ${e.flagged ? '<span class="log-flag-icon">🚩</span>' : ''}
    </div>`;
  }).join('');
}

// Log event listeners
$('btnLog').addEventListener('click', showLogPanel);
$('btnCloseLog').addEventListener('click', hideLogPanel);

$('logSearch').addEventListener('input', e => {
  logFilters.search = e.target.value;
  renderLog();
});

$('logFlaggedOnly').addEventListener('click', function() {
  this.classList.toggle('active');
  logFilters.flaggedOnly = this.classList.contains('active');
  renderLog();
});

$('btnClearLog').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'CLEAR_REQUEST_LOG' }, () => {
    logEntries = [];
    updateLogStats();
    renderLog();
  });
});

// ---- Real-time updates ----
chrome.runtime.onMessage.addListener(msg => {
  if (msg.type === 'NEW_FINDING') { allFindings.push(msg.finding); updateStats(); renderList(); }

  // Real-time log updates
  if (msg.type === 'NEW_LOG_ENTRY') {
    logEntries.push(msg.entry);
    if ($('logPanel').classList.contains('visible')) {
      updateLogStats();
      renderLog();
    }
  }
  if (msg.type === 'LOG_ENTRY_UPDATED') {
    const idx = logEntries.findIndex(e => e.id === msg.entry.id);
    if (idx !== -1) {
      logEntries[idx] = msg.entry;
      if ($('logPanel').classList.contains('visible')) {
        updateLogStats();
        renderLog();
      }
    }
  }
});

init();
