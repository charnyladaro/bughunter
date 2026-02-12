// ============================================================
// BugHunter Passive Recon - Content Script
// Scans the DOM for additional attack surface indicators
// ============================================================

(function() {
  'use strict';

  // Prevent double-injection
  if (window.__bughunterLoaded) return;
  window.__bughunterLoaded = true;

  const SEVERITY = { HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info' };
  const CATEGORY = {
    IDOR: 'IDOR',
    OPEN_REDIRECT: 'Open Redirect',
    INFO_DISCLOSURE: 'Info Disclosure'
  };

  const findings = [];

  // ---- Helper: Check if element is hidden ----
  function isHidden(el) {
    return el.type === 'hidden' || el.style.display === 'none' || el.style.visibility === 'hidden';
  }

  // ============================================================
  // 1. Scan Forms for IDOR / Hidden ID Fields
  // ============================================================
  function scanForms() {
    const forms = document.querySelectorAll('form');
    forms.forEach(form => {
      const action = form.getAttribute('action') || '';
      const method = (form.getAttribute('method') || 'GET').toUpperCase();

      // Check for hidden ID fields in forms
      const hiddenInputs = form.querySelectorAll('input[type="hidden"]');
      hiddenInputs.forEach(input => {
        const name = (input.name || '').toLowerCase();
        const value = input.value || '';

        const idNames = ['id', 'uid', 'user_id', 'userid', 'account_id', 'accountid',
          'profile_id', 'profileid', 'order_id', 'orderid', 'doc_id', 'docid',
          'customer_id', 'customerid', 'record_id', 'recordid', 'item_id', 'itemid',
          'entity_id', 'object_id', 'ref', 'reference'];

        if (idNames.some(n => name.includes(n)) && /^\d+$/.test(value)) {
          findings.push({
            category: CATEGORY.IDOR,
            severity: SEVERITY.MEDIUM,
            title: `Hidden form field "${input.name}" with numeric ID`,
            description: `Form has hidden input "${input.name}=${value}". Modify this value to test for IDOR.`,
            detail: {
              form_action: action,
              form_method: method,
              field_name: input.name,
              field_value: value,
              suggestion: `Intercept the form submission and change ${input.name} to ${Number(value) + 1}`
            }
          });
        }
      });

      // Check form action for redirect parameters
      if (action) {
        try {
          const actionUrl = new URL(action, window.location.origin);
          const redirectParams = ['redirect', 'redirect_uri', 'return', 'return_to',
            'next', 'url', 'goto', 'callback', 'forward', 'continue', 'dest'];
          for (const [key, value] of actionUrl.searchParams) {
            if (redirectParams.includes(key.toLowerCase())) {
              findings.push({
                category: CATEGORY.OPEN_REDIRECT,
                severity: SEVERITY.MEDIUM,
                title: `Form action contains redirect param "${key}"`,
                description: `Form posts to URL with redirect parameter: ${key}=${value.substring(0, 100)}`,
                detail: {
                  form_action: action,
                  param_name: key,
                  param_value: value.substring(0, 200),
                  suggestion: `Test by changing ${key} to https://evil.com`
                }
              });
            }
          }
        } catch {}
      }

      // Check for missing CSRF tokens in state-changing forms
      if (method === 'POST') {
        const hasCSRFToken = Array.from(form.elements).some(el => {
          const n = (el.name || '').toLowerCase();
          return n.includes('csrf') || n.includes('token') || n.includes('_token') ||
                 n.includes('authenticity') || n.includes('nonce') || n.includes('xsrf');
        });
        if (!hasCSRFToken) {
          findings.push({
            category: CATEGORY.INFO_DISCLOSURE,
            severity: SEVERITY.MEDIUM,
            title: 'POST form without CSRF token',
            description: `Form (action: ${action || 'self'}) has no visible CSRF token. Potential CSRF vulnerability.`,
            detail: {
              form_action: action || window.location.href,
              form_method: method,
              suggestion: 'Check if CSRF protection exists via headers or other mechanisms.'
            }
          });
        }
      }
    });
  }

  // ============================================================
  // 2. Scan Links for Open Redirect & IDOR
  // ============================================================
  function scanLinks() {
    const links = document.querySelectorAll('a[href]');
    const redirectParams = ['redirect', 'redirect_uri', 'redirect_url', 'return',
      'return_to', 'return_url', 'next', 'next_url', 'url', 'goto', 'go',
      'target', 'dest', 'destination', 'forward', 'continue', 'callback',
      'redir', 'out', 'link'];

    const seen = new Set();

    links.forEach(link => {
      const href = link.getAttribute('href');
      if (!href || href.startsWith('#') || href.startsWith('javascript:')) return;

      try {
        const url = new URL(href, window.location.origin);

        // Skip same page anchors
        if (url.origin === window.location.origin && url.pathname === window.location.pathname && url.hash) return;

        const key = url.pathname + url.search;
        if (seen.has(key)) return;
        seen.add(key);

        // Check for redirect params in links
        for (const [param, value] of url.searchParams) {
          if (redirectParams.includes(param.toLowerCase()) && value) {
            const isExternal = /^https?:\/\/|^\/\//.test(value);
            findings.push({
              category: CATEGORY.OPEN_REDIRECT,
              severity: isExternal ? SEVERITY.MEDIUM : SEVERITY.LOW,
              title: `Link with redirect param "${param}"`,
              description: `Found <a> tag with redirect parameter: ${param}=${value.substring(0, 80)}`,
              detail: {
                href: href.substring(0, 300),
                param_name: param,
                param_value: value.substring(0, 200),
                link_text: link.textContent.trim().substring(0, 100),
                suggestion: `Navigate and test: ${param}=https://evil.com`
              }
            });
          }
        }
      } catch {}
    });
  }

  // ============================================================
  // 3. Scan Page Source for Info Disclosure
  // ============================================================
  function scanPageSource() {
    const html = document.documentElement.outerHTML;

    // Check for HTML comments with sensitive info
    const comments = html.match(/<!--[\s\S]*?-->/g) || [];
    const sensitiveCommentPatterns = [
      { pattern: /TODO|FIXME|HACK|BUG|XXX/i, desc: 'Developer note in HTML comment' },
      { pattern: /password|passwd|secret|api.?key|token/i, desc: 'Sensitive keyword in HTML comment' },
      { pattern: /(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d+\.\d+/i, desc: 'Internal IP in HTML comment' },
      { pattern: /(?:\/home\/|\/var\/|C:\\\\)/i, desc: 'Server path in HTML comment' },
      { pattern: /(?:mysql|postgres|mongodb|redis):\/\//i, desc: 'Database URL in HTML comment' },
      { pattern: /version\s*[:=]\s*[\d.]+/i, desc: 'Version info in HTML comment' },
    ];

    comments.forEach(comment => {
      // Skip very short comments or common benign ones
      if (comment.length < 10) return;
      if (/^\s*<!--\s*\[if |<!--\s*google|<!--\s*Global site tag/i.test(comment)) return;

      for (const check of sensitiveCommentPatterns) {
        if (check.pattern.test(comment)) {
          findings.push({
            category: CATEGORY.INFO_DISCLOSURE,
            severity: SEVERITY.LOW,
            title: check.desc,
            description: `HTML comment: ${comment.substring(0, 150)}...`,
            detail: {
              comment: comment.substring(0, 500),
              suggestion: 'Review if this comment leaks sensitive information.'
            }
          });
          break;
        }
      }
    });

    // Check for inline JavaScript with sensitive patterns
    const scripts = document.querySelectorAll('script:not([src])');
    scripts.forEach(script => {
      const content = script.textContent;
      if (!content || content.length < 20) return;

      const jsPatterns = [
        { pattern: /(?:api[_-]?key|apiKey|API_KEY)\s*[:=]\s*["'][^"']{8,}["']/i, desc: 'API key in inline script' },
        { pattern: /(?:secret|SECRET)\s*[:=]\s*["'][^"']{8,}["']/i, desc: 'Secret in inline script' },
        { pattern: /(?:password|PASSWORD)\s*[:=]\s*["'][^"']+["']/i, desc: 'Password in inline script' },
        { pattern: /(?:token|TOKEN|access_token)\s*[:=]\s*["'][A-Za-z0-9_\-\.]{16,}["']/i, desc: 'Token in inline script' },
        { pattern: /(?:admin|isAdmin|is_admin|role)\s*[:=]\s*(?:true|["']admin["']|1)/i, desc: 'Admin/role flag in client-side code' },
        { pattern: /(?:debug|DEBUG)\s*[:=]\s*true/i, desc: 'Debug mode enabled in client-side code' },
      ];

      for (const check of jsPatterns) {
        const match = content.match(check.pattern);
        if (match) {
          findings.push({
            category: CATEGORY.INFO_DISCLOSURE,
            severity: SEVERITY.HIGH,
            title: check.desc,
            description: `Found in inline <script>: ${match[0].substring(0, 100)}`,
            detail: {
              matched: match[0].substring(0, 200),
              suggestion: 'Extract and test this credential/key. Move sensitive data server-side.'
            }
          });
        }
      }
    });

    // Check meta tags for info disclosure
    const metas = document.querySelectorAll('meta');
    metas.forEach(meta => {
      const name = (meta.getAttribute('name') || '').toLowerCase();
      const content = meta.getAttribute('content') || '';

      if (name === 'generator' && content) {
        findings.push({
          category: CATEGORY.INFO_DISCLOSURE,
          severity: SEVERITY.LOW,
          title: 'Generator meta tag exposes technology',
          description: `<meta name="generator" content="${content}">`,
          detail: { value: content, suggestion: 'Remove generator meta tag from production.' }
        });
      }

      if (name === 'author' && content) {
        findings.push({
          category: CATEGORY.INFO_DISCLOSURE,
          severity: SEVERITY.INFO,
          title: 'Author meta tag present',
          description: `<meta name="author" content="${content}">`,
          detail: { value: content, suggestion: 'May reveal employee names for social engineering.' }
        });
      }
    });
  }

  // ============================================================
  // 4. Scan for API Endpoints in JavaScript
  // ============================================================
  function scanForAPIEndpoints() {
    const scripts = document.querySelectorAll('script:not([src])');
    const apiPatterns = [
      /["'](\/api\/v?\d*\/[a-zA-Z_\-\/]+)["']/g,
      /["'](\/rest\/[a-zA-Z_\-\/]+)["']/g,
      /["'](\/graphql[a-zA-Z_\-\/]*)["']/g,
      /fetch\s*\(\s*["'`]([^"'`]+)["'`]/g,
      /axios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+)["'`]/g,
      /\.ajax\s*\(\s*\{[^}]*url\s*:\s*["'`]([^"'`]+)["'`]/g,
      /XMLHttpRequest[\s\S]{0,200}\.open\s*\(\s*["'][A-Z]+["']\s*,\s*["'`]([^"'`]+)["'`]/g,
    ];

    const foundEndpoints = new Set();

    scripts.forEach(script => {
      const content = script.textContent;
      if (!content || content.length < 30) return;

      apiPatterns.forEach(pattern => {
        let match;
        const regex = new RegExp(pattern.source, pattern.flags);
        while ((match = regex.exec(content)) !== null) {
          const endpoint = match[1];
          if (endpoint && !foundEndpoints.has(endpoint) && endpoint.length > 3) {
            foundEndpoints.add(endpoint);

            // Check if it has ID patterns
            const hasNumericId = /\/\d+(?:\/|$|\?)/.test(endpoint);
            if (hasNumericId) {
              findings.push({
                category: CATEGORY.IDOR,
                severity: SEVERITY.MEDIUM,
                title: 'API endpoint with numeric ID in JS',
                description: `Found API endpoint "${endpoint}" with numeric ID in JavaScript source.`,
                detail: {
                  endpoint: endpoint,
                  suggestion: 'Test this endpoint directly with modified IDs via Burp/curl.'
                }
              });
            } else {
              findings.push({
                category: CATEGORY.INFO_DISCLOSURE,
                severity: SEVERITY.INFO,
                title: 'API endpoint discovered in JS',
                description: `Found API endpoint: ${endpoint}`,
                detail: {
                  endpoint: endpoint,
                  suggestion: 'Map this endpoint. Check for authentication and authorization.'
                }
              });
            }
          }
        }
      });
    });
  }

  // ============================================================
  // 5. Scan for data-* attributes with IDs
  // ============================================================
  function scanDataAttributes() {
    const elements = document.querySelectorAll('[data-id], [data-user-id], [data-item-id], [data-record-id], [data-account-id]');
    const seen = new Set();

    elements.forEach(el => {
      for (const attr of el.attributes) {
        if (attr.name.startsWith('data-') && attr.name.includes('id') && /^\d+$/.test(attr.value)) {
          const key = `${attr.name}=${attr.value}`;
          if (seen.has(key)) continue;
          seen.add(key);

          findings.push({
            category: CATEGORY.IDOR,
            severity: SEVERITY.LOW,
            title: `Data attribute "${attr.name}" with numeric ID`,
            description: `Element <${el.tagName.toLowerCase()}> has ${attr.name}="${attr.value}"`,
            detail: {
              attribute: attr.name,
              value: attr.value,
              element: el.tagName.toLowerCase(),
              suggestion: 'This ID may be used in API calls. Monitor network requests from this element.'
            }
          });
        }
      }
    });
  }

  // ============================================================
  // Run all scans and report to background
  // ============================================================
  function runScans() {
    try { scanForms(); } catch (e) { console.debug('[BugHunter] Form scan error:', e); }
    try { scanLinks(); } catch (e) { console.debug('[BugHunter] Link scan error:', e); }
    try { scanPageSource(); } catch (e) { console.debug('[BugHunter] Source scan error:', e); }
    try { scanForAPIEndpoints(); } catch (e) { console.debug('[BugHunter] API scan error:', e); }
    try { scanDataAttributes(); } catch (e) { console.debug('[BugHunter] Data attr scan error:', e); }

    if (findings.length > 0) {
      chrome.runtime.sendMessage({
        type: 'CONTENT_FINDINGS',
        url: window.location.href,
        findings: findings
      }).catch(() => {});
    }
  }

  // Run after page is fully loaded
  if (document.readyState === 'complete') {
    setTimeout(runScans, 500);
  } else {
    window.addEventListener('load', () => setTimeout(runScans, 500));
  }

  // Also re-scan on significant DOM changes (SPA navigation)
  let rescanTimeout;
  const observer = new MutationObserver(() => {
    clearTimeout(rescanTimeout);
    rescanTimeout = setTimeout(() => {
      findings.length = 0; // Clear previous findings for this page
      runScans();
    }, 2000);
  });

  observer.observe(document.body || document.documentElement, {
    childList: true,
    subtree: true,
    attributes: false
  });

})();
