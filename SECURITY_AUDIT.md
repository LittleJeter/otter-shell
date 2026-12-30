# Auditing My Own Vibe-Coded App: Security Holes Found & How We Fixed Them (`Otter Shell`)

> *"You can build an app in one weekend with AI. Someone can break it in 5 minutes, just by changing a number in the URL."*

## The 30-Second Plain-English Summary

1. **What was audited:** **Otter Shell** ships a zero-backend static React threat-hunting console (`src/OtterShell.jsx`, audited in [`docs/security-audit.md`](./docs/security-audit.md)) plus a reference FastAPI backend proxy (`migration/proxy_starter.py`) for optional live AI hunt generation.
2. **What our post-build AppSec audit caught & fixed:**
   - **Open LLM Relay & Client-Controlled `system` Prompt (`migration/proxy_starter.py` — HIGH):** The v1 proxy starter accepted unauthenticated `POST /api/claude` requests *and* forwarded `req.system` (`up to 8,000 chars`) + `enableWebSearch` straight from the browser JSON body, allowing anyone to repurpose an operator's API key as a free general-purpose chatbot. Even worse, its `{system, user}` request model mismatched the `{messages, max_tokens, tools}` body posted by `OtterShell.jsx` (`422`).
   - **Privacy & Schema Hardening:** Removed the external `@import url('https://fonts.googleapis.com/...')` request from `OtterShell.jsx` and `csp.config.js` so visitors never leak their IP to Google Fonts on launch; disabled `/docs` and `/openapi.json` in `OTTER_SHELL_ENV=production`; added dotfile (`/.env`, `/.git`) `404` blocking, `32 KB` body caps (`413`), and strict response headers; and added native **`GEMINI_API_KEY` (`gemini-2.5-flash`)** support alongside optional `ANTHROPIC_API_KEY`.
3. **How we proved it works:** Vitest frontend sanitizer & 126-query library suite + `migration/test_proxy_appsec.py` negative `pytest` abuse suite + `0` smells from `scan_appsec_smells.py`.

---

## Executive Audit Scorecard

| Attack Vector Tested | Initial Status | Where It Showed Up | Hardened Posture |
|---|---|---|---|
| **1. Abuses `/api/claude` as a free unauthenticated chatbot** | **VULNERABLE (High)** | `migration/proxy_starter.py` lacked auth and trusted client `req.system`. | **Hardened** — Constant-time `X-Proxy-Token` (`secrets.compare_digest`) + server-pinned `PINNED_SYSTEM_PROMPT`; client `system` field rejected (`400`). |
| **2. Prototype pollution / blank-page crash via crafted `.json` or `.yml` import** | **FIXED (Pass 1–2)** | Hand-rolled Sigma YAML parser & `loadWorkspaceFile` (`src/OtterShell.jsx`). | **Hardened** — `__proto__`/`constructor`/`prototype` stripped; allowlist `sanitizeHunt` & `sanitizeEnterprise` clamp lengths and guarantee array types. |
| **3. Leaks visitor IP to third-party CDNs on load** | **PARTIAL GAP** | `@import url('https://fonts.googleapis.com/...')` in `OtterShell.jsx` & `csp.config.js`. | **Hardened** — Third-party font requests removed; CSP locked to `style-src 'self' 'unsafe-inline'; font-src 'self'`. |
| **4. Probes `/.env`, `/.git/HEAD`, or `/docs` on the proxy** | **PARTIAL GAP** | `FastAPI(...)` in `proxy_starter.py` exposed `/docs` unconditionally and had no dotfile guard. | **Hardened** — `docs_url=None` in `production`, `404` dotfile/traversal middleware, `413` `32 KB` body cap, and `default-src 'none'` CSP. |
| **5. Prompt injection inside pasted threat reports** | **BOUNDED BY DESIGN** | Optional AI hunt generator (`OtterShell.jsx`). | **Bounded** — Core 18-hunt library, 7-SIEM queries, Sigma round-trip, and CISA KEV scan use zero LLM; generated hunts pass `sanitizeHunt` length/enum clamps, render as escaped JSX, and carry a standing *"validated-syntax starting point"* disclaimer. |

---

## Before & After Code Fixes

### Pinning the System Prompt & Requiring Constant-Time Proxy Auth
```python
# BEFORE (migration/proxy_starter.py — open relay + client-controlled system prompt):
class ClaudeRequest(BaseModel):
    system: str = Field(..., min_length=1, max_length=8000)
    user: str = Field(..., min_length=1, max_length=8000)

@app.post("/api/claude")
async def claude(req: ClaudeRequest, request: Request, response: Response) -> dict:
    body = {"model": MODEL, "system": req.system, "messages": [{"role": "user", "content": req.user}]}

# AFTER (Hardened multi-provider Gemini + Anthropic proxy):
_verify_caller(x_proxy_token)  # secrets.compare_digest(x_proxy_token, expected) -> 401
if req.system is not None:
    raise HTTPException(status_code=400, detail="Client-supplied 'system' prompt overrides are forbidden; system role is pinned server-side.")
```

---

## What Has Not Been Exercised (Honest Boundaries)

- **Static single-user client by default:** Workspace state lives in browser memory / `localStorage` and user-downloaded JSON files rather than a multi-tenant cloud database.
- **In-memory per-IP proxy rate limiter:** Multi-replica proxy deployments require Redis-backed per-user spend quotas.
