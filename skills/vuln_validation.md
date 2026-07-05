## Vulnerability Validation Procedures

### Safe PoC Design Principles
1. **Minimal footprint**: the PoC does exactly enough to confirm the vulnerability class — nothing more.
2. **No real data**: never extract real user records; use test accounts or compare response structure only.
3. **No persistence**: do not write files, create accounts, or modify state unless the target is a dedicated test environment with explicit authorization.
4. **Reversible probes**: use read-only or benign-write operations only.

### Confirmation Procedures by Class

**SQLi Confirmation**
- Boolean: craft two requests — one with `AND 1=1` (true) and one with `AND 1=2` (false). Confirmed if response body length or content meaningfully differs.
- Time-based: send `AND SLEEP(5)` variant. Confirmed if response time ≥ 5s vs. baseline < 1s. Run 3 times.
- Never confirm with UNION SELECT extracting real data — response structure difference is sufficient.

**XSS Confirmation**
- Use a non-executing canary: inject `<img src=x id=XSSCANARY>`. Confirmed if `id=XSSCANARY` appears unencoded in rendered HTML. Do not use alert()/onerror= payloads in production apps.
- For DOM XSS: trace the sink in JS source — confirmation is source-to-sink code path documentation.

**IDOR Confirmation**
- Use two test accounts (Account A, Account B). From Account A's session, request Account B's resource ID. Confirmed if Account B's data is returned to Account A.
- If only one test account is available, confirm with a resource ID that returns a 200 vs. the expected 403 — document the discrepancy without reading the content.

**SSRF Confirmation**
- Use the coordinator-provided authorized OOB callback domain ONLY. Inject `http://<authorized_callback_domain>/ssrf-test-<uuid>`. Confirmed if the callback domain receives a DNS lookup or HTTP request. Never use 169.254.169.254 retrieval as confirmation — detection of response differentiation only.

**Broken Auth Confirmation**
- JWT alg:none: re-sign a JWT with algorithm set to 'none' and an empty signature. Confirmed if the server accepts it.
- Session fixation: set a known session ID before login; confirmed if the same ID is valid post-login.

### CVSS 3.1 Scoring Guidance
- **AV**: Network (most web vulns), Adjacent, Local, Physical
- **AC**: Low (reliable exploit), High (requires special conditions)
- **PR**: None (unauth), Low (any auth user), High (admin)
- **UI**: None (no victim action), Required (phishing needed)
- **S**: Unchanged (same component), Changed (impacts other components — XSS with session theft = Changed)
- **C/I/A**: None/Low/High — assess realistic impact per confirmed PoC scope

### Common Pitfalls
- Do not confirm a finding by reading real PII from a production database — structure/existence proof only.
- Do not mark 'Not Reproduced' just because WAF blocks the canary — note WAF bypass potential and mark 'Needs Manual Review'.
- Time-based SQLi with high network latency: add 2s buffer to threshold, note baseline RTT.