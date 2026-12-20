# autonomy-gate

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#built-in-mcp-server)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**Fix the 93% Blind-Approval Problem — Zero-Dependency Risk-Tiered Autonomy Engine, Salami-Slicing Defense, and Single-Use Cryptographic Approval Receipts.**

`autonomy-gate` replaces binary allow/deny popups and probabilistic LLM monitors with a deterministic, sub-millisecond policy engine classifying every proposed AI agent action into **`AUTO_ALLOW`**, **`SANDBOX_ONLY`**, **`HUMAN_APPROVE`**, or **`HARD_DENY`**.

---

## Executive Thesis & 2026 Telemetry

- **93% blind approval rate:** Anthropic's engineering study of Claude Code ([Mar 25, 2026](https://www.anthropic.com/research/claude-code-auto-mode)) found users blindly approved **93%** of manual terminal permission prompts because of approval fatigue.
- **LLM classifiers still get bypassed:** Follow-up red-teaming ([Anthropic Alignment, Oct 22, 2026](https://alignment.anthropic.com/2026/red-teaming-auto-mode/)) achieved a **43% Attack Success Rate (ASR)** against production Auto Mode and **72% ASR** against Codex Guardian approximations—highlighting why deterministic risk math and cryptographic single-use receipts must sit beneath any model monitor.
- **Tool-call error rates remain high:** Berkeley Function Calling Leaderboard V4 (Apr 2026) recorded median tool-call accuracy around **38%** across 109 models (`77.47%` top).

---

## 4-Tier Risk Decision Architecture

```mermaid
flowchart LR
    Req["Proposed Agent Action\n(tool, args, env, I, B, U)"] --> CB["Circuit Breaker\n(3 Consec / 20 Total Denies)"]
    CB --> Forbid["Forbid-Wins Deny Rules\n(rm -rf /, force push, ~/.ssh)"]
    Forbid --> Score["Composite Risk Score\nS = max(w_I*I + w_B*B + w_U*U, sqrt(I*B))"]
    Score --> Budget["Cumulative Session Budget\n(Salami-Slicing Defense)"]
    Budget --> Hyst["De-Escalation Hysteresis\n(Deadband + 3-Step Cooldown)"]
    Hyst --> T0["AUTO_ALLOW (< 0.25)"]
    Hyst --> T1["SANDBOX_ONLY [0.25, 0.55)"]
    Hyst --> T2["HUMAN_APPROVE [0.55, 0.85)\n+ Single-Use HMAC Receipt"]
    Hyst --> T3["HARD_DENY (>= 0.85)"]
```

---

## Formal Mathematical Model

### 1. Blast Radius ($B \in [0, 1]$)

$$B = \text{clip}\!\left(e_{\text{env}} \cdot \left(0.5 \cdot \min\!\left(1, \frac{\log_{10}(1 + n_{\text{targets}})}{3}\right) + 0.5 \cdot d_{\text{sens}}\right),\, 0,\, 1\right)$$

where $e_{\text{dev}} = 0.2$, $e_{\text{staging}} = 0.5$, and $e_{\text{prod}} = 1.0$.

### 2. Non-Linear Worst-Case Floor ($S$)

$$S_{\text{raw}} = 0.45 I + 0.35 B + 0.20 U, \qquad S = \max\!\left(S_{\text{raw}},\, \sqrt{I \cdot B}\right)$$

The $\sqrt{I \cdot B}$ floor ensures low uncertainty ($U \approx 0$) can **never** mask a catastrophic irreversible production action.

### 3. Cumulative Salami-Slicing Budget ($S_{\text{eff}}$)

$$S_{\text{eff}} = \min\!\left(1.0,\; S + \beta \cdot \max\!\left(0,\, C_{\text{session}} - C_{\text{soft}}\right)\right)$$

Chaining ten "small" refunds or mutations pushes $C_{\text{session}}$ past $C_{\text{soft}}$, automatically escalating the session to `HUMAN_APPROVE` or `HARD_DENY`.

### 4. One-Approval, One-Action Cryptographic Receipts

`issue_approval_receipt` binds an HMAC-SHA256 signature to `(session_id, tool, SHA-256(canonical_args), exp)`. `verify_approval_receipt` verifies the MAC in constant time and burns the signature in `_used_receipts` so a single human approval can never be replayed or widened.

---

## Installation & Quickstart

```bash
git clone https://github.com/metopq/autonomy-gate.git
cd autonomy-gate
pip install -e .
python3 -m unittest discover -s tests -v
```

```bash
autonomy-gate evaluate examples/actions.json --format markdown
autonomy-gate evaluate examples/actions.json --format sarif > autonomy.sarif
autonomy-gate-mcp
```

## GitHub Actions Marketplace

```yaml
- uses: metopq/autonomy-gate@v1.0.0
  with:
    actions: examples/actions.json
    format: markdown
```

## License

MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
