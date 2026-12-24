# MCP server

`altanix mcp` runs a Model Context Protocol server over stdio (JSON-RPC 2.0),
so coding agents such as Claude Code, Cursor and Windsurf can call the
deterministic analyzers directly while they edit code. The tools finish in
milliseconds and need no model key.

## Configuration

Claude Code (`.mcp.json` in the project or `~/.claude.json`):

```json
{
  "mcpServers": {
    "altanix": { "command": "altanix", "args": ["mcp"] }
  }
}
```

Cursor and Windsurf use the same shape in their MCP settings files.

## Tools

| Tool | Input | What it returns |
| --- | --- | --- |
| `altanix_taint_check` | unified diff (or uses the working tree) | unsanitized flows from untrusted sources to SQL, shell, filesystem or eval sinks, with the propagation trace |
| `altanix_deadlock_check` | unified diff | guards held across `.await`, re-locking, lock order inversions |
| `altanix_ai_slop_guard` | unified diff, optional registry check | typosquatted or non-existent packages, vacuous tests, swallowed errors, stubs, hard-coded secrets |
| `altanix_semver_check` | old and new Rust source | breaking public API changes and the recommended version bump |
| `altanix_cve_reachability` | repository directory | OSV.dev advisories for lock files and whether the vulnerable packages are imported |
| `altanix_compliance_report` | repository directory | EU CRA / NIS2 / DORA oriented summary of the deterministic findings |

Ask your agent, for example: "run altanix_taint_check on my current diff before
I commit".
