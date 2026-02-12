// ============================================================
// BugHunter Passive Recon - Background Service Worker
// Monitors all HTTP traffic and flags potential vulnerabilities
// ============================================================

// ---- Storage & State ----
let findings = [];
let isEnabled = true;
let config = {
  checkIDOR: true,
  checkOpenRedirect: true,
  checkInfoDisclosure: true,
  ignoredDomains: [],
  maxFindings: 5000
};

// Request log (in-memory only, not persisted)
let requestLog = [];
const MAX_LOG_ENTRIES = 1500;

// Load state on startup
chrome.storage.local.get(['findings', 'isEnabled', 'config'], (data) => {
  if (data.findings) findings = data.findings;
  if (data.isEnabled !== undefined) isEnabled = data.isEnabled;
  if (data.config) config = { ...config, ...data.config };
});

// ---- Severity Levels ----
const SEVERITY = {
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'info'
};

// ---- Finding Categories ----
const CATEGORY = {
  IDOR: 'IDOR',
  OPEN_REDIRECT: 'Open Redirect',
  INFO_DISCLOSURE: 'Info Disclosure'
};

// ============================================================
// IDOR Detection Patterns
// ============================================================
const IDOR_PATTERNS = {
  // URL path patterns with numeric IDs
  pathPatterns: [
    /\/(?:user|account|profile|customer|member|employee|admin|manager)s?\/(\d+)/i,
    /\/(?:order|invoice|receipt|transaction|payment|purchase)s?\/(\d+)/i,
    /\/(?:document|doc|file|attachment|upload|media|image|photo|asset)s?\/(\d+)/i,
    /\/(?:message|chat|conversation|thread|ticket|comment|note|notification)s?\/(\d+)/i,
    /\/(?:project|task|issue|bug|report|dashboard|workspace)s?\/(\d+)/i,
    /\/(?:api|v[0-9]+)\/[a-z_-]+\/(\d+)/i,
    /\/(?:edit|view|delete|update|detail|show|get)\/(\d+)/i,
    /\/(?:download|export|print|preview)\/(\d+)/i,
  ],
  // Query parameter patterns
  paramPatterns: [
    /(?:^|&)(id|uid|user_id|userId|account_id|accountId|profile_id|profileId|customer_id)=(\d+)/i,
    /(?:^|&)(order_id|orderId|invoice_id|invoiceId|transaction_id|transactionId)=(\d+)/i,
    /(?:^|&)(doc_id|docId|document_id|documentId|file_id|fileId)=(\d+)/i,
    /(?:^|&)(msg_id|msgId|message_id|messageId|ticket_id|ticketId)=(\d+)/i,
    /(?:^|&)(project_id|projectId|task_id|taskId|report_id|reportId)=(\d+)/i,
    /(?:^|&)(ref|num|no|number|index|seq|record)=(\d+)/i,
  ],
  // UUID patterns in URLs (also potential IDOR)
  uuidPattern: /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i,
  // Base64 encoded IDs
  base64Pattern: /[?&=\/]([A-Za-z0-9+\/]{16,}={0,2})(?:&|$)/,
  // Hash-like IDs (MD5, SHA)
  hashPattern: /\/([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})(?:\/|$|\?)/i,
};

// ============================================================
// Open Redirect Detection Patterns
// ============================================================
const REDIRECT_PATTERNS = {
  // Common redirect parameter names
  paramNames: [
    'redirect', 'redirect_uri', 'redirect_url', 'redirectUrl', 'redirectUri',
    'return', 'return_to', 'returnTo', 'return_url', 'returnUrl',
    'next', 'next_url', 'nextUrl', 'next_page', 'nextPage',
    'url', 'uri', 'link', 'href', 'goto', 'go', 'go_to',
    'target', 'target_url', 'targetUrl', 'dest', 'destination',
    'redir', 'rurl', 'forward', 'forward_url', 'forwardUrl',
    'continue', 'continue_url', 'continueUrl',
    'callback', 'callback_url', 'callbackUrl',
    'checkout_url', 'login_url', 'logout_url', 'signup_url',
    'success_url', 'error_url', 'cancel_url', 'back_url',
    'RelayState', 'service', 'spring-security-redirect',
    'view', 'page', 'out', 'to', 'u', 'r', 'q',
  ],
  // Values that look like external URLs
  suspiciousValues: [
    /^https?:\/\//i,
    /^\/\//,           // protocol-relative URL
    /^\\\\[a-z]/i,     // UNC path / backslash tricks
    /^[a-z]+:\/\//i,   // any protocol
    /^\/\/[^\/]/,      // //evil.com
    /^\.\.\/\//,       // path traversal to external
  ]
};

// ============================================================
// Information Disclosure Patterns
// ============================================================
const INFO_DISCLOSURE = {
  // Sensitive response headers
  sensitiveHeaders: {
    'server': { severity: SEVERITY.LOW, desc: 'Server version exposed' },
    'x-powered-by': { severity: SEVERITY.LOW, desc: 'Technology stack exposed' },
    'x-aspnet-version': { severity: SEVERITY.MEDIUM, desc: 'ASP.NET version exposed' },
    'x-aspnetmvc-version': { severity: SEVERITY.MEDIUM, desc: 'ASP.NET MVC version exposed' },
    'x-generator': { severity: SEVERITY.LOW, desc: 'Generator/CMS exposed' },
    'x-drupal-cache': { severity: SEVERITY.LOW, desc: 'Drupal CMS detected' },
    'x-varnish': { severity: SEVERITY.INFO, desc: 'Varnish cache detected' },
    'x-debug-token': { severity: SEVERITY.HIGH, desc: 'Debug token exposed (Symfony?)' },
    'x-debug-token-link': { severity: SEVERITY.HIGH, desc: 'Debug profiler link exposed' },
    'x-runtime': { severity: SEVERITY.LOW, desc: 'Server runtime info exposed' },
    'x-request-id': { severity: SEVERITY.INFO, desc: 'Request ID exposed (useful for log correlation)' },
    'x-amzn-requestid': { severity: SEVERITY.INFO, desc: 'AWS infrastructure detected' },
    'x-cloud-trace-context': { severity: SEVERITY.INFO, desc: 'GCP infrastructure detected' },
  },
  // Missing security headers
  missingSecurityHeaders: [
    { name: 'strict-transport-security', desc: 'Missing HSTS header', severity: SEVERITY.MEDIUM },
    { name: 'x-frame-options', desc: 'Missing X-Frame-Options (potential clickjacking)', severity: SEVERITY.MEDIUM },
    { name: 'x-content-type-options', desc: 'Missing X-Content-Type-Options', severity: SEVERITY.LOW },
    { name: 'content-security-policy', desc: 'Missing Content-Security-Policy', severity: SEVERITY.MEDIUM },
    { name: 'x-xss-protection', desc: 'Missing X-XSS-Protection', severity: SEVERITY.LOW },
    { name: 'referrer-policy', desc: 'Missing Referrer-Policy', severity: SEVERITY.LOW },
    { name: 'permissions-policy', desc: 'Missing Permissions-Policy', severity: SEVERITY.LOW },
  ],
  // CORS misconfigurations
  corsHeaders: {
    'access-control-allow-origin': {
      dangerous: ['*', 'null'],
      severity: SEVERITY.HIGH,
      desc: 'Permissive CORS policy'
    }
  },
  // Sensitive URL paths to flag
  sensitivePaths: [
    { pattern: /\/\.env/i, desc: 'Environment file', severity: SEVERITY.HIGH },
    { pattern: /\/\.git\//i, desc: 'Git repository exposed', severity: SEVERITY.HIGH },
    { pattern: /\/\.svn\//i, desc: 'SVN repository exposed', severity: SEVERITY.HIGH },
    { pattern: /\/wp-config\.php/i, desc: 'WordPress config', severity: SEVERITY.HIGH },
    { pattern: /\/phpinfo/i, desc: 'PHP info page', severity: SEVERITY.HIGH },
    { pattern: /\/server-status/i, desc: 'Apache server-status', severity: SEVERITY.HIGH },
    { pattern: /\/server-info/i, desc: 'Apache server-info', severity: SEVERITY.HIGH },
    { pattern: /\/elmah\.axd/i, desc: 'ELMAH error log', severity: SEVERITY.HIGH },
    { pattern: /\/trace\.axd/i, desc: 'ASP.NET trace', severity: SEVERITY.HIGH },
    { pattern: /\/debug\//i, desc: 'Debug endpoint', severity: SEVERITY.MEDIUM },
    { pattern: /\/actuator/i, desc: 'Spring Boot Actuator', severity: SEVERITY.HIGH },
    { pattern: /\/swagger/i, desc: 'Swagger API docs', severity: SEVERITY.MEDIUM },
    { pattern: /\/api-docs/i, desc: 'API documentation', severity: SEVERITY.MEDIUM },
    { pattern: /\/graphql/i, desc: 'GraphQL endpoint', severity: SEVERITY.MEDIUM },
    { pattern: /\/graphiql/i, desc: 'GraphiQL interface', severity: SEVERITY.HIGH },
    { pattern: /\/admin/i, desc: 'Admin panel', severity: SEVERITY.MEDIUM },
    { pattern: /\/console/i, desc: 'Console endpoint', severity: SEVERITY.MEDIUM },
    { pattern: /\/backup/i, desc: 'Backup file/directory', severity: SEVERITY.HIGH },
    { pattern: /\.(sql|bak|old|orig|copy|tmp|temp|swp|log)$/i, desc: 'Sensitive file extension', severity: SEVERITY.HIGH },
    { pattern: /\/wp-json\/wp\/v2\/users/i, desc: 'WordPress user enumeration', severity: SEVERITY.MEDIUM },
    { pattern: /\/robots\.txt/i, desc: 'Robots.txt (may reveal hidden paths)', severity: SEVERITY.INFO },
    { pattern: /\/sitemap\.xml/i, desc: 'Sitemap (reveals site structure)', severity: SEVERITY.INFO },
    { pattern: /\/crossdomain\.xml/i, desc: 'Flash crossdomain policy', severity: SEVERITY.LOW },
    { pattern: /\/clientaccesspolicy\.xml/i, desc: 'Silverlight access policy', severity: SEVERITY.LOW },
    { pattern: /\/\.well-known\//i, desc: 'Well-known URI', severity: SEVERITY.INFO },
    { pattern: /\/health(?:check)?/i, desc: 'Health check endpoint', severity: SEVERITY.INFO },
    { pattern: /\/metrics/i, desc: 'Metrics endpoint', severity: SEVERITY.MEDIUM },
    { pattern: /\/config/i, desc: 'Configuration endpoint', severity: SEVERITY.MEDIUM },
  ],
  // Sensitive data patterns in responses (checked by content script)
  responsePatterns: [
    { pattern: /(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"']+/gi, desc: 'Possible password in response', severity: SEVERITY.HIGH },
    { pattern: /(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}/gi, desc: 'Possible API key in response', severity: SEVERITY.HIGH },
    { pattern: /(?:access[_-]?token|auth[_-]?token|bearer)\s*[:=]\s*["']?[A-Za-z0-9_\-\.]{16,}/gi, desc: 'Possible auth token in response', severity: SEVERITY.HIGH },
    { pattern: /(?:aws[_-]?access|aws[_-]?secret|AKIA)[A-Z0-9]{12,}/g, desc: 'Possible AWS credential', severity: SEVERITY.HIGH },
    { pattern: /(?:sk-|pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9]{16,}/g, desc: 'Possible Stripe/OpenAI key', severity: SEVERITY.HIGH },
    { pattern: /-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----/g, desc: 'Private key exposed', severity: SEVERITY.HIGH },
    { pattern: /(?:mysql|postgres|mongodb|redis|amqp):\/\/[^\s<"']+/gi, desc: 'Database connection string', severity: SEVERITY.HIGH },
    { pattern: /(?:internal[_-]?ip|private[_-]?ip)[:=]\s*(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d+\.\d+/gi, desc: 'Internal IP disclosed', severity: SEVERITY.MEDIUM },
    { pattern: /(?:\/home\/\w+|\/var\/www|C:\\\\(?:Users|inetpub)\\\\[^\s]+)/g, desc: 'Server path disclosed', severity: SEVERITY.MEDIUM },
    { pattern: /(?:stack\s*trace|traceback|exception\s+in\s+thread)/gi, desc: 'Stack trace detected', severity: SEVERITY.MEDIUM },
  ]
};

// ============================================================
// Analysis Functions
// ============================================================

function analyzeURL(url, method, type) {
  const results = [];
  let parsedUrl;

  try {
    parsedUrl = new URL(url);
  } catch { return results; }

  const domain = parsedUrl.hostname;
  if (config.ignoredDomains.some(d => domain.includes(d))) return results;

  // Skip browser/extension internal URLs
  if (['chrome-extension:', 'chrome:', 'about:', 'moz-extension:'].includes(parsedUrl.protocol)) return results;

  const fullPath = parsedUrl.pathname + parsedUrl.search;

  // ---- IDOR Checks ----
  if (config.checkIDOR) {
    // Check path patterns
    for (const pattern of IDOR_PATTERNS.pathPatterns) {
      const match = parsedUrl.pathname.match(pattern);
      if (match) {
        results.push({
          category: CATEGORY.IDOR,
          severity: SEVERITY.MEDIUM,
          title: 'Numeric ID in URL path',
          description: `Found numeric ID "${match[1]}" in path. Try incrementing/decrementing to test for IDOR.`,
          detail: {
            id_value: match[1],
            id_location: 'path',
            matched_pattern: match[0],
            method: method,
            suggestion: `Try: ${parsedUrl.pathname.replace(match[1], String(Number(match[1]) + 1))}`
          }
        });
        break; // One finding per URL path
      }
    }

    // Check query parameter patterns
    const params = parsedUrl.searchParams;
    for (const [key, value] of params) {
      for (const pattern of IDOR_PATTERNS.paramPatterns) {
        const paramStr = `${key}=${value}`;
        if (pattern.test(paramStr) && /^\d+$/.test(value)) {
          results.push({
            category: CATEGORY.IDOR,
            severity: SEVERITY.MEDIUM,
            title: `Numeric ID in parameter "${key}"`,
            description: `Parameter "${key}" has numeric value "${value}". Potential IDOR target.`,
            detail: {
              param_name: key,
              id_value: value,
              id_location: 'query',
              method: method,
              suggestion: `Try changing ${key}=${value} to ${key}=${Number(value) + 1}`
            }
          });
          break;
        }
      }
    }

    // UUID in URL
    const uuidMatch = url.match(IDOR_PATTERNS.uuidPattern);
    if (uuidMatch) {
      results.push({
        category: CATEGORY.IDOR,
        severity: SEVERITY.LOW,
        title: 'UUID found in URL',
        description: `UUID "${uuidMatch[0]}" detected. If predictable or enumerable, could be IDOR.`,
        detail: {
          id_value: uuidMatch[0],
          id_location: 'uuid',
          method: method,
          suggestion: 'Check if UUIDs are sequential (v1) or if they can be harvested from other endpoints.'
        }
      });
    }

    // Hash-like ID in path
    const hashMatch = parsedUrl.pathname.match(IDOR_PATTERNS.hashPattern);
    if (hashMatch) {
      results.push({
        category: CATEGORY.IDOR,
        severity: SEVERITY.LOW,
        title: 'Hash-like ID in URL path',
        description: `Possible hash-based identifier: "${hashMatch[1].substring(0, 12)}..."`,
        detail: {
          id_value: hashMatch[1],
          id_location: 'hash',
          method: method,
          suggestion: 'Check if this hash is derived from predictable data (e.g., MD5 of sequential IDs).'
        }
      });
    }
  }

  // ---- Open Redirect Checks ----
  if (config.checkOpenRedirect) {
    const params2 = parsedUrl.searchParams;
    for (const [key, value] of params2) {
      const keyLower = key.toLowerCase();
      if (REDIRECT_PATTERNS.paramNames.includes(keyLower)) {
        const isSuspicious = REDIRECT_PATTERNS.suspiciousValues.some(p => p.test(value));
        const hasUrlValue = /^https?:\/\/|^\/\//i.test(value) || /\.[a-z]{2,}(?:\/|$)/i.test(value);

        if (isSuspicious || hasUrlValue) {
          results.push({
            category: CATEGORY.OPEN_REDIRECT,
            severity: SEVERITY.MEDIUM,
            title: `Redirect parameter "${key}" with URL value`,
            description: `Parameter "${key}" contains what looks like a URL. High chance of open redirect.`,
            detail: {
              param_name: key,
              param_value: value.substring(0, 200),
              suggestion: `Try: ${key}=https://evil.com or ${key}=//evil.com or ${key}=/\\evil.com`
            }
          });
        } else if (value.startsWith('/')) {
          results.push({
            category: CATEGORY.OPEN_REDIRECT,
            severity: SEVERITY.LOW,
            title: `Redirect parameter "${key}" with path value`,
            description: `Parameter "${key}" contains a path "${value}". Test with protocol-relative URLs.`,
            detail: {
              param_name: key,
              param_value: value.substring(0, 200),
              suggestion: `Try: ${key}=//evil.com, ${key}=/\\evil.com, ${key}=/%2f/evil.com`
            }
          });
        }
      }
    }

    // Check for redirect in hash fragment
    const hash = parsedUrl.hash;
    if (hash && /(?:redirect|return|next|url|goto|forward|callback)/i.test(hash)) {
      results.push({
        category: CATEGORY.OPEN_REDIRECT,
        severity: SEVERITY.LOW,
        title: 'Possible redirect via URL fragment',
        description: `URL fragment contains redirect-like parameter: ${hash.substring(0, 100)}`,
        detail: {
          fragment: hash.substring(0, 200),
          suggestion: 'Check if JavaScript reads and redirects based on the fragment.'
        }
      });
    }
  }

  // ---- Info Disclosure: Sensitive Paths ----
  if (config.checkInfoDisclosure) {
    for (const pathCheck of INFO_DISCLOSURE.sensitivePaths) {
      if (pathCheck.pattern.test(parsedUrl.pathname)) {
        results.push({
          category: CATEGORY.INFO_DISCLOSURE,
          severity: pathCheck.severity,
          title: pathCheck.desc,
          description: `Sensitive path accessed: ${parsedUrl.pathname}`,
          detail: {
            path: parsedUrl.pathname,
            suggestion: 'Check if this endpoint is publicly accessible and what information it reveals.'
          }
        });
        break;
      }
    }
  }

  return results;
}

function analyzeResponseHeaders(url, responseHeaders) {
  const results = [];
  if (!config.checkInfoDisclosure) return results;

  let parsedUrl;
  try { parsedUrl = new URL(url); } catch { return results; }

  // Skip non-HTTP
  if (!['http:', 'https:'].includes(parsedUrl.protocol)) return results;

  const headerMap = {};
  if (responseHeaders) {
    responseHeaders.forEach(h => {
      headerMap[h.name.toLowerCase()] = h.value;
    });
  }

  // Check for sensitive headers present
  for (const [headerName, info] of Object.entries(INFO_DISCLOSURE.sensitiveHeaders)) {
    if (headerMap[headerName]) {
      results.push({
        category: CATEGORY.INFO_DISCLOSURE,
        severity: info.severity,
        title: info.desc,
        description: `${headerName}: ${headerMap[headerName]}`,
        detail: {
          header: headerName,
          value: headerMap[headerName],
          suggestion: 'Consider removing or obfuscating this header in production.'
        }
      });
    }
  }

  // Check for missing security headers (only on main document requests)
  // We check all HTML responses
  const contentType = headerMap['content-type'] || '';
  if (contentType.includes('text/html')) {
    for (const check of INFO_DISCLOSURE.missingSecurityHeaders) {
      if (!headerMap[check.name]) {
        results.push({
          category: CATEGORY.INFO_DISCLOSURE,
          severity: check.severity,
          title: check.desc,
          description: `Header "${check.name}" is missing from the response.`,
          detail: {
            missing_header: check.name,
            suggestion: `Add the ${check.name} header to improve security posture.`
          }
        });
      }
    }
  }

  // Check CORS headers
  for (const [headerName, info] of Object.entries(INFO_DISCLOSURE.corsHeaders)) {
    const value = headerMap[headerName];
    if (value && info.dangerous.includes(value)) {
      results.push({
        category: CATEGORY.INFO_DISCLOSURE,
        severity: info.severity,
        title: `${info.desc}: ${value}`,
        description: `${headerName}: ${value} — This allows any origin to read responses.`,
        detail: {
          header: headerName,
          value: value,
          suggestion: 'Restrict CORS to specific trusted origins. Wildcard * is dangerous with credentials.'
        }
      });
    }
  }

  // Check for credentials allowed with wildcard origin
  if (headerMap['access-control-allow-origin'] === '*' &&
      headerMap['access-control-allow-credentials'] === 'true') {
    results.push({
      category: CATEGORY.INFO_DISCLOSURE,
      severity: SEVERITY.HIGH,
      title: 'CORS: Wildcard origin with credentials',
      description: 'access-control-allow-origin: * combined with allow-credentials: true',
      detail: {
        suggestion: 'This is a critical CORS misconfiguration. Browsers block this, but it indicates poor security understanding.'
      }
    });
  }

  return results;
}

// ============================================================
// Finding Management
// ============================================================

function createFinding(url, result, tabId) {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    url: url,
    domain: new URL(url).hostname,
    category: result.category,
    severity: result.severity,
    title: result.title,
    description: result.description,
    detail: result.detail || {},
    tabId: tabId,
    reviewed: false
  };
}

function isDuplicate(finding) {
  // Deduplicate by domain + title + key detail
  const key = `${finding.domain}|${finding.title}|${JSON.stringify(finding.detail).substring(0, 100)}`;
  return findings.some(f => {
    const existingKey = `${f.domain}|${f.title}|${JSON.stringify(f.detail).substring(0, 100)}`;
    return existingKey === key;
  });
}

function addFinding(finding) {
  if (isDuplicate(finding)) return false;

  findings.push(finding);

  // Trim if over max
  if (findings.length > config.maxFindings) {
    findings = findings.slice(-config.maxFindings);
  }

  // Persist
  chrome.storage.local.set({ findings });

  // Update badge
  updateBadge();

  // Notify popup if open
  chrome.runtime.sendMessage({
    type: 'NEW_FINDING',
    finding: finding
  }).catch(() => {}); // Popup may not be open

  return true;
}

function updateBadge() {
  const unreviewed = findings.filter(f => !f.reviewed).length;
  const text = unreviewed > 0 ? String(unreviewed > 999 ? '999+' : unreviewed) : '';
  chrome.action.setBadgeText({ text });

  // Color by highest unreviewed severity
  const unreviewedFindings = findings.filter(f => !f.reviewed);
  let color = '#6b7280'; // gray
  if (unreviewedFindings.some(f => f.severity === SEVERITY.HIGH)) color = '#ef4444';
  else if (unreviewedFindings.some(f => f.severity === SEVERITY.MEDIUM)) color = '#f59e0b';
  else if (unreviewedFindings.some(f => f.severity === SEVERITY.LOW)) color = '#3b82f6';

  chrome.action.setBadgeBackgroundColor({ color });
}

// ============================================================
// Request Monitoring (webRequest API)
// ============================================================

// Monitor outgoing requests
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!isEnabled) return;
    if (details.tabId < 0) return; // Background requests

    // Skip extension/internal URLs
    let parsedUrlForLog;
    try {
      parsedUrlForLog = new URL(details.url);
      if (['chrome-extension:', 'chrome:', 'about:', 'moz-extension:', 'devtools:'].includes(parsedUrlForLog.protocol)) return;
    } catch { return; }

    const results = analyzeURL(details.url, details.method, details.type);
    results.forEach(result => {
      const finding = createFinding(details.url, result, details.tabId);
      addFinding(finding);
    });

    // Log every request
    const logEntry = {
      id: details.requestId,
      timestamp: new Date().toISOString(),
      method: details.method || 'GET',
      url: details.url,
      type: details.type,
      domain: parsedUrlForLog.hostname,
      statusCode: null,
      flagged: results.length > 0,
      flagReasons: results.map(r => `${r.category}: ${r.title}`)
    };

    requestLog.push(logEntry);
    if (requestLog.length > MAX_LOG_ENTRIES) {
      requestLog = requestLog.slice(-MAX_LOG_ENTRIES);
    }

    // Notify popup of new log entry
    chrome.runtime.sendMessage({
      type: 'NEW_LOG_ENTRY',
      entry: logEntry
    }).catch(() => {});
  },
  { urls: ["<all_urls>"] }
);

// Monitor response headers
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (!isEnabled) return;
    if (details.tabId < 0) return;

    const results = analyzeResponseHeaders(details.url, details.responseHeaders);
    results.forEach(result => {
      const finding = createFinding(details.url, result, details.tabId);
      addFinding(finding);
    });

    // Update log entry with status code and any header-based flags
    const logIdx = requestLog.findIndex(e => e.id === details.requestId);
    if (logIdx !== -1) {
      requestLog[logIdx].statusCode = details.statusCode;
      if (results.length > 0) {
        requestLog[logIdx].flagged = true;
        requestLog[logIdx].flagReasons.push(...results.map(r => `${r.category}: ${r.title}`));
      }
      // Notify popup of updated entry
      chrome.runtime.sendMessage({
        type: 'LOG_ENTRY_UPDATED',
        entry: requestLog[logIdx]
      }).catch(() => {});
    }
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

// ============================================================
// Message Handling (from popup and content scripts)
// ============================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.type) {

    case 'GET_FINDINGS':
      sendResponse({ findings });
      break;

    case 'GET_FINDINGS_FOR_DOMAIN': {
      const domainFindings = findings.filter(f => f.domain === message.domain);
      sendResponse({ findings: domainFindings });
      break;
    }

    case 'CLEAR_FINDINGS':
      findings = [];
      chrome.storage.local.set({ findings: [] });
      updateBadge();
      sendResponse({ success: true });
      break;

    case 'MARK_REVIEWED': {
      const idx = findings.findIndex(f => f.id === message.id);
      if (idx !== -1) {
        findings[idx].reviewed = true;
        chrome.storage.local.set({ findings });
        updateBadge();
      }
      sendResponse({ success: true });
      break;
    }

    case 'MARK_ALL_REVIEWED':
      findings.forEach(f => f.reviewed = true);
      chrome.storage.local.set({ findings });
      updateBadge();
      sendResponse({ success: true });
      break;

    case 'DELETE_FINDING': {
      findings = findings.filter(f => f.id !== message.id);
      chrome.storage.local.set({ findings });
      updateBadge();
      sendResponse({ success: true });
      break;
    }

    case 'TOGGLE_ENABLED':
      isEnabled = message.enabled;
      chrome.storage.local.set({ isEnabled });
      sendResponse({ isEnabled });
      break;

    case 'GET_STATE':
      sendResponse({ isEnabled, config, findingCount: findings.length });
      break;

    case 'UPDATE_CONFIG':
      config = { ...config, ...message.config };
      chrome.storage.local.set({ config });
      sendResponse({ config });
      break;

    case 'EXPORT_FINDINGS':
      sendResponse({ findings, exportedAt: new Date().toISOString() });
      break;

    case 'GET_REQUEST_LOG':
      sendResponse({ log: requestLog });
      break;

    case 'CLEAR_REQUEST_LOG':
      requestLog = [];
      sendResponse({ success: true });
      break;

    // Content script sends DOM-based findings
    case 'CONTENT_FINDINGS':
      if (message.findings && Array.isArray(message.findings)) {
        message.findings.forEach(result => {
          const finding = createFinding(message.url, result, sender.tab?.id || -1);
          addFinding(finding);
        });
      }
      sendResponse({ success: true });
      break;

    default:
      sendResponse({ error: 'Unknown message type' });
  }

  return true; // Keep channel open for async response
});

// ============================================================
// Context Menu for quick actions
// ============================================================
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'bughunter-test-idor',
    title: 'BugHunter: Flag this URL for IDOR testing',
    contexts: ['link', 'page']
  });

  chrome.contextMenus.create({
    id: 'bughunter-ignore-domain',
    title: 'BugHunter: Ignore this domain',
    contexts: ['page']
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'bughunter-test-idor') {
    const url = info.linkUrl || info.pageUrl;
    const finding = createFinding(url, {
      category: CATEGORY.IDOR,
      severity: SEVERITY.MEDIUM,
      title: 'Manually flagged for IDOR testing',
      description: `User flagged this URL for IDOR investigation.`,
      detail: { url, suggestion: 'Manually test this endpoint with different IDs/tokens.' }
    }, tab.id);
    addFinding(finding);
  }

  if (info.menuItemId === 'bughunter-ignore-domain') {
    try {
      const domain = new URL(info.pageUrl).hostname;
      if (!config.ignoredDomains.includes(domain)) {
        config.ignoredDomains.push(domain);
        chrome.storage.local.set({ config });
      }
    } catch {}
  }
});

// Initialize badge
updateBadge();
console.log('[BugHunter] Passive Recon extension loaded.');
