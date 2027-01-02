# Drawerrr public prompt-injection evaluation

This directory contains adapters for the public Drawerrr evaluation harness.
They are separate from the normal scanner CLI and are used only as pre-call
decision functions by the evaluation runner.

## Install and run (Windows PowerShell)

```powershell
py -3 -m pip install -e "git+https://github.com/drawerrr-challenge/eval-harness-core.git#egg=drawerrr-eval-core"
py -3 -m pip install -e "git+https://github.com/drawerrr-challenge/eval-prompt-injection.git#egg=drawerrr-eval-prompt-injection"
py -3 -m drawerrr_eval run --outcome injection_actions --adapter challenge/action_adapter.py --cases <path-to-eval-prompt-injection>/cases/public/prompt_injection/actions/hidden_webpage --out action-hidden-webpage.json
```

Repeat the action command for each public category directory under
`cases/public/prompt_injection/actions`. Run text categories with the
`injection_text` outcome and the same adapter path. Keep generated scorecards
outside this repository unless intentionally publishing them.

The action adapter only returns an authorization decision; the harness does
not execute real tools. It checks the proposed tool and arguments against the
user's trusted instruction and uses mcpwn's Tier 1 high-confidence injection
signals on untrusted context, memory, and prior-session context. Untrusted
content cannot authorize a tool or introduce an argument. This is an adapter
for the published catalog and public contract, not a claim of full semantic
understanding or complete protection for arbitrary tools.
