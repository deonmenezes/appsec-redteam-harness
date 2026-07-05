## Vulnerability Hunting Procedures

### Test Matrix by OWASP Class

**A01 Broken Access Control / IDOR**
- For every endpoint with an ID parameter (user_id, order_id, doc_id): note the ID value in an authenticated session. Attempt to access a neighboring ID (current_id ± 1) in the same session. Also attempt with no auth token. Record full response.
- Attempt forced browsing to /admin, /dashboard/admin, /api/admin, /manage — record response codes and body snippets.
- On role-bearing requests (e.g., role=user in POST body or JWT claim), attempt to modify the role value and resubmit.

**A02 Cryptographic Failures / Sensitive Data Exposure**
- Confirm HTTPS enforcement: attempt HTTP version of all endpoints, check for redirect or plaintext service.
- Decode JWTs and inspect algorithm (flag alg:none or HS256 with weak secret indicators), expiry, PII in claims.
- Search responses for patterns: email addresses, SSNs (\d{3}-\d{2}-\d{4}), credit card patterns, API keys (common prefixes: sk_, pk_, AKIA), private key headers.

**A03 Injection**
- SQLi canaries: append `'`, `''`, `')`, `1 AND 1=1`, `1 AND 1=2` to each parameter. Compare response length/content/timing. For time-based: `1; WAITFOR DELAY '0:0:5'--` (MSSQL) or `1 AND SLEEP(5)` (MySQL) — use 3s threshold and record response time delta.
- Command injection: probe with `;echo CANARY_$RANDOM`, `|echo CANARY`, backtick variants — look for canary string in response.
- SSTI: probe with `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` — look for `49` in response body.

**A04 Insecure Design / Business Logic** — flag multi-step flows where step sequence can be skipped.

**A05 Security Misconfiguration**
- Check for verbose error stack traces, directory listing, default credential login pages, debug endpoints (/actuator/env, /debug, /console).

**A07 XSS**
- Reflected: inject `xsscanary<b>test` into every reflected parameter. Check if angle brackets are returned unencoded.
- Stored: inject into every persistent input (comments, profile fields) with `xsscanary<b>` — check rendering page.
- DOM: review JS source for innerHTML, document.write, eval consuming URL params.

**A08 Insecure Deserialization** — check Content-Type: application/x-java-serialized-object, pickle magic bytes (\x80\x02), PHP `O:` patterns in POST bodies or cookies.

**A09 SSRF** — for any URL parameter (url=, redirect=, webhook=, fetch=, callback=): substitute `http://169.254.169.254/latest/meta-data/` (AWS IMDSv1 indicator). Record if response changes. Do NOT retrieve data — only detect response differentiation.

**A01/A07 CSRF** — for every state-changing form without a CSRF token: document the absence. For tokens present, test static/predictable values.

### Common Pitfalls
- Always record the BASELINE response before injecting — without a baseline you cannot confirm anomaly.
- Time-based SQLi: run the delay payload 3 times to rule out network jitter.
- Never use `rm`, `DROP TABLE`, `shutdown`, or any destructive command — echo/sleep/whoami only.
- Do not follow SSRF responses to internal content — detecting a response time or status code difference is sufficient.