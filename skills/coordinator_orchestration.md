## Coordinator Orchestration Procedures

### Scope Enforcement Protocol
1. At engagement start, parse the authorized scope into: allowed_hosts (list of FQDNs/IP ranges), allowed_prefixes (URL path prefixes), excluded_paths (explicit exclusions), and callback_domain (authorized OOB callback domain for SSRF validation).
2. Save scope to persistent memory via save_fact before any delegation.
3. Every delegation message to a specialist MUST include the full scope object. Specialists must be instructed to abort and report any request that would leave scope.
4. If a specialist returns a finding against an out-of-scope host, mark it VOID, log the violation, and issue a corrective instruction.

### Phase Sequencing
- Phase 1 (surface_mapper): Must complete before Phase 2. Block vuln_hunter until the attack surface map is written to file.
- Phase 2 (vuln_hunter): Consumes surface map. May run multiple passes per OWASP class. Produces raw findings file.
- Phase 3 (vuln_validator): Consumes raw findings. Produces validated findings with CVSS scores.
- Phase 4 (report_writer): Consumes all prior outputs. Produces final report.

### Finding Registry Management
- Assign sequential Finding IDs (FINDING-001, FINDING-002…) as vuln_hunter findings come in.
- Deduplicate: if two findings share endpoint + parameter + vulnerability class, merge them.
- Escalation: if any finding is CVSS ≥ 9.0, immediately notify coordinator output and flag for priority reporting.

### Common Pitfalls
- Do not let vuln_hunter begin until surface_mapper output is confirmed written — incomplete surface maps cause missed endpoints.
- Do not allow report_writer to invent findings or speculate beyond what vuln_validator confirmed.
- If vuln_validator marks a finding 'Needs Manual Review', include it in the report with that status — do not drop it.
- Always pass the authorized OOB callback domain to vuln_validator for SSRF checks — never allow arbitrary external callbacks.