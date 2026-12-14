# ADR-0005: Agent changes ship only after an eval gate

**Status:** Accepted

## Context
A prompt line ("recommend fixes as commands") made the platform agent invent shell commands for a host that has no systemd and no `/etc` configuration. Unit tests of the tool code could not catch it: the defect was in model behaviour.

## Decision
An eval set (`evals/cases.yaml`) runs the real agent with the real model and tools, and asserts on the answer with regular expressions: `must_not` (forbidden patterns such as `systemctl`, `/etc/`, shell code blocks) and `must` (evidence the answer used tool data). Each case runs several times because model output varies. The runner exits non-zero on any failure. The same script rebuilds the image and only then restarts the live bot.

## Consequences
- Every prompt, model or tool change is tested for the failure modes already seen.
- Each new incident becomes a new case, so the set grows from real failures rather than guesses.
- Regex checks are cheap and explainable but coarse. The first run failed two correct answers because an assertion was too literal; the evaluator needs review like any other code.
- Eval runs write to the same audit log with channel `eval`, so test traffic is traceable and separable.
