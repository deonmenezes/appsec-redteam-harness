## Penetration Test Report Writing Procedures

### Pre-Writing Checklist
1. Confirm all findings come from vuln_validator with status Confirmed or Needs Manual Review — drop all Unvalidated or Not Reproduced entries from main findings (move to appendix if relevant).
2. Assign final sequential Finding IDs (F-001, F-002…) ordered by CVSS score descending.
3. Verify every finding has: endpoint, parameter, CVSS vector+score, CWE, OWASP category, HTTP evidence block, reproduction steps.

### Executive Summary Writing Rules
- Length: 3-5 paragraphs. No technical jargon.
- Must state: total findings by severity (Critical/High/Medium/Low/Info), single most critical risk in business terms (data breach risk, compliance exposure, reputational damage), recommended immediate action.
- Do NOT name specific parameters or payloads in the executive summary.

### Finding Write-Up Standards
- Description: what the vulnerability is, why it exists, what an attacker could do — 2-4 sentences.
- Reproduction steps: numbered, exact. Include: (1) prerequisite state (logged in as X, unauthenticated, etc.), (2) exact URL and method, (3) exact parameter name and value, (4) expected vs. actual response behavior.
- Evidence block: verbatim HTTP request (method, URL, headers, body) and the relevant portion of the HTTP response. Truncate response bodies to the relevant 20-30 lines — do not paste full HTML pages.
- Impact: split into Technical Impact (what an attacker gains) and Business Impact (data exposure, regulatory, financial, reputational).
- Remediation: specific code/config guidance. E.g., 'Use parameterized queries via PreparedStatement' not 'fix the SQL injection'. Include framework-specific guidance where identifiable from fingerprinting.

### Remediation Roadmap Priorities
- Immediate (≤72h): CVSS ≥ 9.0 or any finding with direct data breach path.
- Short-term (≤2 weeks): CVSS 7.0–8.9.
- Medium-term (≤60 days): CVSS 4.0–6.9.
- Long-term / hardening: CVSS < 4.0 and informational.

### Common Pitfalls
- Never include a finding without an evidence block — findings without evidence are inadmissible in client review.
- Do not speculate about impact beyond what the PoC demonstrated — phrase as 'could allow' with justification.
- Ensure CWE numbers are accurate: SQLi = CWE-89, XSS = CWE-79, IDOR = CWE-639, SSRF = CWE-918, CSRF = CWE-352, Command Injection = CWE-78, SSTI = CWE-94.
- OWASP 2021 category mapping must use the 2021 list (A01-A10:2021) not the 2017 list.