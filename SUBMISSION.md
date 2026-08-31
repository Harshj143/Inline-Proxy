# MCP Security Gateway ("Inline-Proxy") — build decision log

A firewall + DLP for AI agents: a transparent proxy that sits between an agent
and the MCP servers it calls and enforces a policy on every `tools/call` —
allow, block, rewrite, redact, quarantine, or require human approval — with taint
tracking, risk scoring, an anomaly monitor, signed policy bundles, OIDC identity,
and a SIEM-grade audit trail.

**Built across 4 coding-agent sessions over 11 days** (2026-07-20 → 07-31):
**16 pull requests · 49 commits · 12 planned phases, all delivered · ~650 tests,
green in CI on Python 3.12 & 3.13.** Everything below is traceable to the git
history and the PRs referenced by number.

---

## How to read this (and why it isn't "vibe coding")

I ran this as a **human-directed engineering project**, not a "write me an app"
prompt. My role was the architect and reviewer: I set the vision, sequenced the
12 phases, made every scope and design *judgment call*, challenged the result
when it looked done, and reviewed and merged all 16 PRs. The agent implemented
under that direction and proposed technical options, which I accepted, redirected,
or rejected.

Three things in the repo are the evidence that decisions were made deliberately:

1. **Every module docstring explains the *rationale*, not just the behavior.**
   It was a standing rule for the project (see `CLAUDE.md` → "Module docstrings
   explain the design RATIONALE"). Open any file — `policy/signing.py`,
   `audit/forwarder.py`, `identity/oidc.py` — and the top of the file argues
   *why* it's built that way. Vibe-coded code doesn't justify itself.
2. **A phase plan with dated exit criteria** (`docs/PLAN.md`) that I drove
   top-to-bottom, each phase checked off only when its criteria were met.
3. **The prototype→product episode** at the end (below), where I challenged
   "what still makes this a prototype?", picked the bug that mattered, and CI
   caught a subtle follow-on error that we then fixed. That loop is the clearest
   proof this was engineered, not generated.

---

## Architecture in one paragraph

One `CallContext` flows an interceptor pipeline: `session_gate → policy match →
constraints → sequence/taint → action`, response path `correlate → redact/
quarantine → risk → anomaly → deliver`. **Two invariants explain most of the
code, and both were non-negotiable calls I made up front:** *fail closed* (any
unexpected error denies; a call is never let through un-inspected) and *the
engine decides, it never executes* (`policy/engine.py` computes a `Decision`;
handlers in `policy/actions/` carry it out). Ships as one binary in two modes: a
zero-infra stdio **sidecar** and a central **HTTP service** (MCP Streamable HTTP,
multi-upstream, Redis/Postgres-backed).

---

## Decision log

Each entry: the decision, the options weighed, and why it went the way it did.
"Directed" = I set it as a constraint or goal; "Chose" = I picked between options
the work surfaced; "Caught / challenged" = I flagged a problem in the result.

### Foundations

- **Directed a greenfield rebuild over evolving the prototype.** The original
  `gateway/`/`dashboard/` code became a *reference* whose demo scenarios were the
  acceptance bar; the real build went into `src/mcp_gateway/`. This kept a working
  baseline to test against while the new architecture took shape. (I deleted the
  prototype myself in the final phase — PR #15 — once nothing depended on it.)
- **Directed "fail closed" as a hard invariant, with one escape hatch.** Every
  enforcement-path error denies. The *only* exception is an explicitly configured
  `on_failure` posture — a customer's risk choice, never a silent default. This is
  the single most important security decision in the project and it shaped every
  error path.
- **Directed "no heavy dependencies in the core install."** FastAPI, cryptography,
  redis, psycopg, presidio, the anomaly SDK all live behind extras and are
  import-guarded, degrading gracefully when absent. Consequence: several
  components are hand-rolled (the audit index, the bundle format, the JWKS cache,
  the Prometheus registry) rather than pulling a library — a deliberate trade for
  a security proxy.
- **Directed "audit records decisions and counts, never raw payloads."** An event
  says "redacted 3 PII items", never the values — so the audit log can't itself
  become the PII/secret sink.

### Connector packs (Phases 6–8)

- **Chose: a connector pack is DATA, not code.** A pack is a directory of policy
  YAML + threat model, built purely from framework primitives. The exit criterion
  I held the work to: *authoring a pack requires zero engine changes.* If a pack
  seemed to need an engine change, that was a design smell to stop and reconsider.
- **Directed "the entire tool surface — all of it," extracted from source.** The
  GitHub pack covers all **109** tools of github-mcp-server; Jira all **63**
  `jira_*` tools; Slack all **22** — each *extracted from the upstream source* by a
  committed `extract_inventory.py`, not hand-listed, with a test that guards the
  count so an upstream bump fails CI until re-reviewed. A curated subset would have
  been faster and wrong.
- **Chose: retarget Slack from the first-party server to korotovsky/slack-mcp-server.**
  I owned the Slack/Jira packs deliberately. When I asked for "all tool calls,"
  the constraint surfaced that Slack's first-party `mcp.slack.com` publishes *no*
  `tools/call` identifiers — so a verifiable, complete default-deny policy is
  impossible against it. I retargeted to the source-extractable open-source
  server, which is what "entire, verified" actually requires. (PRs #6, #7, #11.)

### Policy CI/CD (Phase 10)

- **Chose: discovery over a hand-maintained pack list.** `policy ci` *discovers*
  every pack in the repo, so adding one is covered with no workflow edit — and I
  had it made deliberately *intolerant* (a pack that fails to load fails the
  build, unlike the operator-facing `list` which tolerates a broken pack).
- **Chose: a policy *diff*, not a traffic backtest, for the PR bot.** The phase
  was scoped as "post the backtest blast radius," but a CI runner has no audit log
  — that would have meant fabricated traffic numbers. I redirected it to a policy
  diff that ranks each change on the least-privilege ladder (`block →
  require_approval` is a *loosening* — wire an approver and the tool opens up —
  which a naive allowed/blocked view gets wrong). (PR #9.)
- **Chose: Ed25519 signing, not a shared-secret MAC, for policy bundles.** The
  point of a *signature* over a checksum is to split capabilities: CI holds the
  private key and signs; the gateway holds only the public key and can do nothing
  but verify. A compromised gateway can't mint policy. Two-link integrity chain
  (content hash + signature over the hash-bearing manifest), verified before an
  atomic swap, with a last-known-good fallback. (PR #10.)

### Identity, SIEM, observability (Phases 9, 11, 12)

- **Directed per-request, fail-closed OIDC.** A revoked or expired token is
  refused on its *very next call*, not a snapshot taken at session start; the
  `alg` allowlist is asymmetric-only so `alg=none` and the RS→HS confusion are
  refused before a key is even selected. (PR #13.)
- **Chose: the SIEM forwarder reads the spool, never the hot path.** This realized
  a separation the audit spool was designed for from day one — so a slow or down
  SIEM can never stall a `tools/call`. At-least-once via a durable watermark;
  zero loss across an outage. (PR #14.)
- **Chose: hand-roll the Prometheus metrics registry.** Rather than add a
  dependency to a security proxy just to print integers, I had `/metrics` render
  the text format from ~120 lines of stdlib — consistent with the no-heavy-deps
  rule. Also split `/healthz` (liveness, never touches a downstream so a SIEM
  outage can't get the process killed) from `/readyz` (readiness, may). (PR #15.)

### The prototype → product moment (the part I'm proudest of)

At the end I stopped and asked: **"what more is remaining to not let it be a
prototype?"** Rather than accept "it's done," we produced an honest gap analysis
— the biggest tell being that almost everything was verified against fakes and
self-signed issuers, not real infrastructure. From that list **I picked the one
that was a genuine correctness bug, not just missing polish:** the audit spool
grew unbounded *and* the byte-offset watermarks assumed a file that never rotates
— so a routine `logrotate` would silently make the SIEM forwarder skip events,
quietly breaking the "audit never loses events" guarantee the whole design rests
on.

The fix (PR #16): writer-owned rotation, and readers that resume across a
rotation by tracking file identity instead of a raw byte offset, reporting a
pruned-out segment as a *loud* gap rather than a silent hole.

**Then CI earned its keep.** The first fix passed locally on macOS but *failed on
Linux in CI* — it surfaced **inode reuse**: when a pruned segment's inode number
is recycled by a new file, an inode-keyed cursor silently resumes on the wrong
file and the loss goes unreported. The fix was to key rotated segments by a
monotonic **sequence number** the writer never reuses (inode only for the live
file). That whole loop — challenge the "done" claim, pick the bug that matters,
implement, have CI catch a subtle follow-on, and correct it — is engineering, not
generation.

---

## Evidence index

| Area | Where |
|---|---|
| Phase-by-phase plan with dated exit criteria | `docs/PLAN.md` |
| Design rationale for the whole system | `docs/ARCHITECTURE.md`, `AGENTS.md` |
| The invariants, in the contributor guide | `CLAUDE.md` |
| Every decision as a merged PR (#1–#16) | `git log`, GitHub PRs |
| ~650 tests, green on 3.12 & 3.13 | `tests/`, CI |
| "Is it a prototype?" gap analysis + the fix | PR #16, `docs/PLAN.md` § Production hardening |

**Stack:** Python 3.12 · asyncio · FastAPI/uvicorn · MCP (JSON-RPC 2.0, stdio +
Streamable HTTP) · Redis · Postgres · SQLite · cryptography (Ed25519, AES-GCM) ·
Presidio · Claude Haiku (anomaly) · pytest · ruff · GitHub Actions.
