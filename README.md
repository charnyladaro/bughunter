# ⚡ BugHunter Passive Recon

A Chrome extension that **passively logs potential attack surfaces** while you browse web applications. No active scanning — just smart passive analysis of every request, response, and page you visit.

## 🎯 What It Detects

### IDOR (Insecure Direct Object Reference)
- Numeric IDs in URL paths (`/user/12345`, `/api/v1/orders/789`)
- Numeric IDs in query parameters (`?user_id=123`, `?order_id=456`)
- UUIDs in URLs (flags sequential v1 UUIDs)
- Hash-like identifiers (MD5/SHA in paths)
- Hidden form fields with numeric IDs (`<input type="hidden" name="user_id" value="123">`)
- API endpoints with IDs discovered in inline JavaScript
- `data-*` attributes with numeric IDs in HTML elements

### Open Redirect
- Redirect parameters in URLs (`?redirect=`, `?next=`, `?return_to=`, `?callback=`, etc.)
- 40+ known redirect parameter names monitored
- External URL values flagged as higher severity
- Redirect parameters in form actions
- Fragment-based redirects (JavaScript `location.hash` patterns)
- Links on the page containing redirect parameters

### Information Disclosure
- **Sensitive response headers**: `Server`, `X-Powered-By`, `X-ASPNet-Version`, `X-Debug-Token`, etc.
- **Missing security headers**: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, etc.
- **CORS misconfiguration**: `Access-Control-Allow-Origin: *`, wildcard + credentials
- **Sensitive paths**: `.env`, `.git/`, `phpinfo`, `/actuator`, `/graphiql`, `/swagger`, `/admin`, backup files, etc.
- **HTML comments**: Developer notes (TODO/FIXME), internal IPs, server paths, credentials
- **Inline JavaScript secrets**: API keys, tokens, passwords, debug flags, admin role checks
- **Meta tags**: Generator tags, author information
- **CSRF missing**: POST forms without anti-CSRF tokens
- **API endpoint discovery**: Finds `fetch()`, `axios`, `XMLHttpRequest` endpoints in page JS

## 📦 Installation

1. Clone or download this extension folder
2. Open Chrome → `chrome://extensions/`
3. Enable **Developer mode** (top right toggle)
4. Click **Load unpacked**
5. Select the `bughunter-extension` folder
6. The ⚡ icon appears in your toolbar

## 🔧 How to Use

### Basic Workflow
1. **Enable the extension** (toggle in popup)
2. **Browse the target application normally** — login, navigate, click around
3. **Open the popup** to see findings accumulate in real-time
4. **Click any finding** to expand details and see exploitation suggestions
5. **Copy findings** to clipboard for your notes/reports
6. **Export as JSON** for documentation

### Popup Dashboard
- **Stats bar**: Quick overview by category and severity, click to filter
- **Search**: Filter findings by domain, title, or description
- **Severity chips**: Filter by High / Medium / Low
- **New filter**: Show only unreviewed findings
- **Per-finding actions**:
  - ✓ Mark as reviewed
  - 📋 Copy to clipboard (formatted for reports)
  - ✕ Delete

### Settings
- Toggle individual detection modules on/off
- Add domains to ignore list (e.g., `google.com`, `cdn.jsdelivr.net`)
- Right-click any page → "BugHunter: Ignore this domain"

### Context Menu
- Right-click any link → **"Flag this URL for IDOR testing"** to manually bookmark it
- Right-click any page → **"Ignore this domain"** to stop logging for that domain

## 🧠 Tips for Bug Bounty

1. **Login with two accounts** → Browse as User A, note all the numeric IDs the extension finds, then try accessing them as User B
2. **Follow the login/logout flow** → Open Redirects often appear in OAuth callbacks and login redirects  
3. **Trigger errors** → Type garbage in URL parameters to trigger verbose error pages (Info Disclosure)
4. **Check the API endpoints** discovered in JavaScript — they often have less auth than the UI
5. **Export findings** after each session and diff against previous exports to track new attack surface

## 📁 File Structure

```
bughunter-extension/
├── manifest.json       # Extension manifest (Manifest V3)
├── background.js       # Service worker: monitors all HTTP traffic
├── content.js          # Content script: scans DOM of every page
├── popup.html          # Dashboard UI
├── popup.js            # Dashboard logic
├── icons/
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
└── README.md
```

## ⚠️ Important Notes

- This is a **passive** tool — it does NOT modify or replay any requests
- Use only on applications you have **explicit authorization** to test
- Some findings may be false positives — always verify manually
- The extension stores findings in `chrome.storage.local` — clear via the popup
- For **active testing**, pair this with Burp Suite or your preferred proxy

## 🔄 Future Enhancements

- [ ] Auto-generate Burp Suite request templates from findings  
- [ ] Detect JWT tokens in URLs/headers and decode them
- [ ] Track parameter values across requests for session fixation patterns
- [ ] Export to Markdown report format
- [ ] Per-domain finding dashboard with timeline view
- [ ] Integration with Nuclei templates for auto-validation
