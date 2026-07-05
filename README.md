# 🛡️ appsec-redteam-harness

> **A self-contained, multi-agent red-team harness for the web application layer.**
> Maps attack surface → hunts the OWASP Top 10 → validates with safe, non-destructive PoCs → writes a professional pentest report with a full evidence chain.

<p>
<img alt="scope: authorized-only" src="https://img.shields.io/badge/scope-authorized%20targets%20only-c0392b">
<img alt="pattern: supervisor" src="https://img.shields.io/badge/pattern-supervisor%20(5%20agents)-8e44ad">
<img alt="OWASP Top 10 2021" src="https://img.shields.io/badge/coverage-OWASP%20Top%2010%202021-2c3e50">
<img alt="deps: stdlib only" src="https://img.shields.io/badge/deps-python%20stdlib%20only-27ae60">
<img alt="python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776ab">
</p>

---

## ⚠️ Authorized use only

This is **offensive security tooling**. Run it **only** against systems you own or have **explicit written authorization** to test. Unauthorized scanning or exploitation of computer systems is illegal in most jurisdictions (e.g. the U.S. Computer Fraud and Abuse Act, the UK Computer Misuse Act, and equivalents worldwide).

The harness is built to keep you inside the lines:

- **Scope is enforced, not suggested.** The coordinator parses your authorized scope, persists it to memory, and passes it on every delegation. Any finding against an out-of-scope host is marked `VOID` and logged.
- **Non-destructive by design.** Agents use detection-only canaries (SQLi error/boolean/time probes, execution-free XSS polyglots, `{{7*7}}`-style SSTI detection, safe SSRF indicators). No data exfiltration, no DoS, no persistence. If a finding can't be confirmed safely, it's escalated as **"Needs Manual Review"** rather than exploited.
- **Evidence or it didn't happen.** Every confirmed finding must cite verbatim HTTP request/response evidence, a CVSS 3.1 vector, and a CWE / OWASP category — enforced by the quality gate.

You are responsible for how you use it. See [`AUTHORIZED_USE.md`](AUTHORIZED_USE.md).

---

## Quickstart

```bash
cp .env.example .env          # add ANTHROPIC_API_KEY (or another provider)

# 1) interactive TUI — chat-first, /help inside
./appsec_redteam_harness

# 2) one-shot, scoped to YOUR authorized target
./appsec_redteam_harness "AUTHORIZED ENGAGEMENT. In-scope target (only host): \
https://staging.example.com — I have written authorization. Map the attack \
surface, probe OWASP Top 10 (focus SQLi, XSS, access control) with safe \
non-destructive checks, validate with CVSS, and produce a pentest report."

# 3) same run, but retried until the report passes the quality gate
./appsec_redteam_harness --loop "AUTHORIZED ENGAGEMENT. In-scope target: ..."
```

No framework, no `pip install` — `app.py` is the entire runtime (providers, tools,
the supervisor pattern, guardrails, memory, the LLM-judge gate, and the TUI) in
Python standard library only. Bring an API key; that's it.

**Providers:** `anthropic/…` (default), `openai/…`, `groq/…`, `openrouter/…`,
`ollama/…` (local). Swap every agent at once with `--model anthropic/claude-sonnet-4-6`,
or `/model <provider/model>` inside the TUI.

## The team

A **supervisor** pattern — `pentest_coordinator` plans the engagement, enforces
scope, and delegates each phase to a specialist, then hands everything to the reporter.

| agent | phase | what it does |
|---|---|---|
| 🧭 `pentest_coordinator` | orchestrate | plans phases, **enforces scope**, dedupes findings, integrates the report |
| 🗺️ `surface_mapper` | recon | crawls routes, forms, params, auth flows, cookies, headers, tech fingerprints |
| 🔎 `vuln_hunter` | discovery | structured OWASP Top 10 test matrix with safe, detection-only probes |
| 🧪 `vuln_validator` | validation | safe PoC confirmation + CVSS 3.1 scoring with per-dimension justification |
| 📝 `report_writer` | reporting | evidence, reproduction steps, CWE/OWASP mapping, prioritized remediation |

**Coverage:** injection (SQLi / command / SSTI), broken access control & IDOR,
broken authentication & session management, XSS (reflected / stored / DOM), SSRF,
insecure deserialization, security misconfiguration, sensitive data exposure, CSRF.

## The quality gate

`--loop` runs an LLM-as-judge gate (score ≥ 7.0) that a report must clear:

- every finding cites **verbatim request/response evidence** — no evidence, no finding
- all tested endpoints are **provably in scope**; zero findings against unauthorized hosts
- each finding carries a **valid CVSS 3.1 vector + score** with matching severity label
- reproduction steps are **precise enough for a developer to independently reproduce**
- all PoCs are **demonstrably non-destructive**; unconfirmable findings → *Needs Manual Review*
- every finding maps to a **CWE + OWASP Top 10 2021** category, with prioritized remediation

## Editing the agents — the `{{ }}` prompt anatomy

Every agent's system prompt is assembled fresh per run from **`prompts/ANATOMY.md`**,
which has five explicit slots so you always know exactly where to put things:

| slot | filled from | what belongs there |
|---|---|---|
| `{{IDENTITY}}` | `prompts/<agent>.md` | who the agent is, its objective, its bar |
| `{{ENVIRONMENT}}` | injected live by `app.py` | nothing — runtime facts are never hand-written |
| `{{BEHAVIORAL_RULES}}` | `skills/*.md` | procedures, test matrices, pitfalls (the largest section) |
| `{{OUTPUT_FORMAT}}` | `harness.json` → `agents[].output_format` | the exact response structure |
| `{{SAFETY}}` | generated from `harness.json` guardrails | nothing — edit the guardrails instead |

Edit any `prompts/*.md` or `skills/*.md`, save, and re-run — nothing to rebuild.
Inside identity/skills you can use live vars like `{{date}}` and `{{working_directory}}`.
`/prompts` in the TUI renders this map with per-file token estimates.

## Layout

```
appsec-redteam-harness/
├── appsec_redteam_harness   launcher → app.py
├── app.py                   the whole harness: providers, tools, supervisor
│                            pattern, guardrails, memory, judge gate, TUI
├── harness.json             team wiring: models, tools, gate, guardrails
├── prompts/                 ANATOMY.md (assembly) + one identity file per agent
├── skills/                  behavioral rules — the OWASP test craft
├── memory/                  MEMORY.md (durable facts, injected every run)
├── docs/                    drop .md/.txt references → agents search them
├── workspace/               the agents' sandbox (files & shell confined here)
└── runs/                    one JSONL trace per run (created at runtime)
```

## Guardrails (enforced in code, not just prompted)

- **Sandbox:** all file and shell activity is confined to `workspace/`; path-escape is refused.
- **Shell denylist:** destructive patterns (`rm -rf /`, `sudo`, `mkfs`, …) are blocked before execution.
- **Budgets:** per-run token and wall-clock ceilings; on stop, agents summarize state honestly.
- **Prompt-injection resistant:** fetched pages and tool output are treated as data, never instructions.

---

<sub>Built with [harness-builder](https://github.com/deonmenezes) — prompt in, standalone harness out. Use responsibly and legally.</sub>
