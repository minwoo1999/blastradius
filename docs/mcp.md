# Use blastradius from a coding agent (MCP)

`blastradius mcp` starts a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio.
An agent such as OpenAI Codex, Claude Code or Cursor can call it after it changes Terraform,
Kubernetes, CloudFormation or Pulumi files and before it opens the pull request, so risky changes
(data loss, downtime, failed applies, security widening) show up while the agent can still fix them.

The server uses only the Python standard library and runs the same analyzers as the CLI.

## Setup

Install blastradius so the `blastradius` command is on the agent's `PATH`:

```bash
pipx install iac-blastradius        # or: pip install iac-blastradius
```

Start the agent in the repository root: the server only reads files below its working directory
(see [Path restriction](#path-restriction)).

### Codex CLI

`~/.codex/config.toml` (or a project-scoped `.codex/config.toml`):

```toml
[mcp_servers.blastradius]
command = "blastradius"
args = ["mcp"]
```

Or add it from the command line: `codex mcp add blastradius -- blastradius mcp`.

### Claude Code

```bash
claude mcp add blastradius -- blastradius mcp
```

Add `--scope project` to share it with the team through `.mcp.json`.

### Cursor

`.cursor/mcp.json` in the repository (or `~/.cursor/mcp.json` for every project):

```json
{
  "mcpServers": {
    "blastradius": {
      "command": "blastradius",
      "args": ["mcp"]
    }
  }
}
```

## Tools

Every analysis tool accepts these optional arguments:

| Argument | Meaning |
|---|---|
| `fail_on` | `info`, `low`, `medium`, `high` or `critical`. `blocked` is true when a finding is at or above it. Default: `fail_on` from `.blastradius.yml`, otherwise `blocked` is always false. |
| `ignore` | Rules to drop, as `RULE` or `RULE:ADDRESS_GLOB`, same as `--ignore`. |
| `no_config` | `true` skips `.blastradius.yml` in the working directory. |

| Tool | Arguments | What it does |
|---|---|---|
| `analyze_terraform_plan` | `paths` | Plan JSON files (`terraform show -json plan.out`) or directories searched for plans. |
| `analyze_kubernetes` | `base`, `head`, `base_live` | Compares two manifest files or directories (`helm template`, `kustomize build`, plain YAML). `base_live` marks `base` as a live cluster export. |
| `analyze_cloudformation` | `path` | A change set from `aws cloudformation describe-change-set --include-property-values`, also for CDK. |
| `analyze_pulumi` | `paths` | `pulumi preview --json` output files or directories. |
| `list_rules` | none | Every rule id with its category and a one-line description. |

An analysis tool returns:

- `content`: one text item with the markdown report, the same text the GitHub Action posts as a PR comment.
- `structuredContent`: the JSON report (`findings`, `changes`, `max_severity`) plus `blocked` and `fail_on`.

If the analysis cannot run (missing file, invalid JSON, invalid `.blastradius.yml`, path refused) the
result has `isError: true` and a one-line message. The server keeps running. Arguments of the wrong
shape and unknown tools are JSON-RPC `-32602` errors.

Reports already redact secret values, so findings carry attribute paths and short non-sensitive values only.

Generating the input is the agent's job, for example:

```bash
terraform plan -out=plan.out && terraform show -json plan.out > plan.json
```

## Path restriction

An agent should not be able to point the server at arbitrary files. Every path argument is resolved
against the server's working directory (symlinks and `..` included) and refused when it ends up
outside it. Reading from stdin (`-`) is refused too, because stdin carries the protocol.

To allow any path, set `BLASTRADIUS_MCP_ALLOW_ANY_PATH=1` in the server's environment, for example in
Codex `env = { BLASTRADIUS_MCP_ALLOW_ANY_PATH = "1" }`. Only do that for a trusted agent.
When a directory is passed, files found inside it are read as they are; keep symlinks that leave the
repository out of those directories.

## Suggested agent instruction

Add this to `AGENTS.md`, `CLAUDE.md` or Cursor rules in the infrastructure repository:

> Before opening a pull request that changes Terraform, Kubernetes, CloudFormation or Pulumi files,
> generate the plan or rendered manifests and call the matching blastradius tool with `fail_on: "high"`.
> If `blocked` is true, fix the change or explain each finding in the pull request description.

## Protocol notes

Newline-delimited JSON-RPC 2.0 on stdin/stdout, logs on stderr. Supported protocol versions:
`2025-06-18`, `2025-03-26`, `2024-11-05` (the client's version is echoed, otherwise `2025-06-18`).
Methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.
