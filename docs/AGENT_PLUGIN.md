# Agent plugin and free trial

An AI agent that supports the Model Context Protocol (MCP) can connect to
`https://api.cyraduct.com/mcp` and ask a person before it acts.

## Start

Open `https://api.cyraduct.com/start`. It gives you an **agent key** for the
agent and an **approver key** for yourself. Both are shown once.

Claude Code:

```bash
claude mcp add --transport http cyraduct https://api.cyraduct.com/mcp --header "Authorization: Bearer YOUR_AGENT_KEY"
```

Other agents: a remote HTTP server at that address, with the same header.

## Tools

| Tool | What it does |
| --- | --- |
| `request_approval` | Asks a person. Returns an `approval_id`. Waits up to 24 hours |
| `check_approval` | Pending, approved, refused or expired |
| `use_approval` | Answers `go_ahead: true` once, within 30 minutes of the approval, and only for exactly the approved action and details |

## Limits to know

- **The plugin advises the agent. It cannot stop an agent that ignores the
  answer.** To enforce a decision, the system that carries out the action must
  check the receipt itself, or act only through the broker.
- The trial is for made-up data, with 200 receipts a month. An approved action
  uses two, so that is about 100 approvals. It cannot use the broker.
- The email address given at sign-up is not verified.
- A lost key is replaced by the owner: see `docs/TENANT_ISOLATION.md`.
- Agents that can only sign in with OAuth, such as custom connectors on
  claude.ai, cannot connect yet.

## For the owner

- `GET /v1/admin/tenants` lists every customer with plan, contact, number of receipts and last use.
- `CYRADUCT_SIGNUP_OPEN=false` closes new trials at once.
- `CYRADUCT_TRIALS_PER_DAY` (50) and `CYRADUCT_TRIAL_RECEIPTS_PER_MONTH` (200) set the limits.

Protocol revisions: 2026-07-28 (stateless), 2025-11-25, 2025-06-18 and 2025-03-26.
