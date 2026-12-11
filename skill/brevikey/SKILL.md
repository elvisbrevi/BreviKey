---
name: brevikey
description: Store, search, read, edit, copy or delete encrypted secrets (API keys, passwords, tokens, usernames, IDs) in BreviKey through its CLI or its MCP server. Use it when the user mentions BreviKey or you need a secret or credential that might be stored there.
---

# BreviKey

BreviKey stores encrypted secrets (up to 4000 characters), each with a unique **name** (e.g. `OPENAI_API_KEY`)
and a **description** of what it is. There are two ways to use it:

1. **MCP** (preferred if the `brevikey` server is connected): the tools
   `list_secrets`, `get_secret`, `add_secret`, `update_secret`, `delete_secret`. It's the only
   option on remote machines, which don't have BreviKey installed.
2. **CLI** `brevikey`, only on the server machine (where the vault lives).

## Rules

- First find out what's there with `list_secrets` / `brevikey --json list [filter]`: it returns
  name and description **without** values. Read only the value you need.
- Don't show secret values in your replies or write them to files, logs or commits
  unless the user explicitly asks. Use them directly (e.g. as an environment variable).
- When storing something new, always write a clear description: what it is, which service, and what for.
- Ask for confirmation before deleting or overwriting an existing value.
- If a tool replies "read-only", the agent's token can't write: tell the user.

## MCP

| Tool            | Arguments                                          | Notes                         |
|-----------------|----------------------------------------------------|-------------------------------|
| `list_secrets`  | `query?`                                           | No values                     |
| `get_secret`    | `name` (name or id)                                | Returns `value`               |
| `add_secret`    | `name`, `value` (≤ 4000 characters), `description?` | Requires a write token        |
| `update_secret` | `name`, `new_name?`, `description?`, `value?` (≤ 4000) | Requires a write token     |
| `delete_secret` | `name`                                             | Requires a write token        |

There's no copy-to-clipboard over MCP (it would be the server's clipboard); use the value directly.

## CLI

The master password is read from `BREVIKEY_PASSWORD` (or prompted for in the terminal).
Always use `--json` for structured output; errors come out as
`{"ok": false, "error": "..."}` with exit code 1.

```bash
brevikey --json list                      # all (no values)
brevikey --json list stripe               # filter by name/description
brevikey get OPENAI_API_KEY               # prints only the value (ideal for $(...))
brevikey --json show OPENAI_API_KEY       # value + description + dates
printf '%s' "$VALUE" | brevikey add NAME -d "Description" --stdin
brevikey edit NAME -d "New description"
printf '%s' "$NEW" | brevikey edit NAME --stdin
brevikey edit NAME --new-name OTHER_NAME
brevikey rm NAME --yes
brevikey copy NAME --clear-after 30       # local clipboard
```

Using a secret without exposing it:

```bash
OPENAI_API_KEY="$(brevikey get OPENAI_API_KEY)" python script.py
```

Pass values through `--stdin` instead of `--value` so they don't end up in the shell history
or the process list.
