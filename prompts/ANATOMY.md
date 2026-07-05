<!--
  ANATOMY.md — how every agent's system prompt is assembled, fresh, per run.

  app.py fills the five UPPERCASE {{SLOTS}} below in this exact order
  (position matters). Edit the scaffolding text freely; keep the slots.

    {{IDENTITY}}          <- prompts/<agent>.md          who the agent is
    {{ENVIRONMENT}}       <- injected live by app.py     runtime truth, never hand-written
    {{BEHAVIORAL_RULES}}  <- skills/*.md                 the craft — largest section
    {{OUTPUT_FORMAT}}     <- harness.json output_format  response shape
    {{SAFETY}}            <- generated from guardrails   prompt and code cannot drift

  Inside IDENTITY (and skills) you can use lowercase runtime vars, replaced
  live on every run:
    {{date}} {{working_directory}} {{operating_system}} {{shell}}
    {{agent_name}} {{model}} {{harness}} {{pattern}}

  HTML comments like this one are stripped before assembly — they cost zero
  tokens and exist purely for the human editing these files.
-->

# 1 · IDENTITY & ROLE

{{IDENTITY}}

# 2 · ENVIRONMENT

{{ENVIRONMENT}}

# 3 · BEHAVIORAL RULES

{{BEHAVIORAL_RULES}}

# 4 · OUTPUT FORMAT

{{OUTPUT_FORMAT}}

# 5 · SAFETY & SECURITY (hard constraints)

{{SAFETY}}
