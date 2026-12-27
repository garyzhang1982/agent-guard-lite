# Agent Guard Lite for Claude Code

**Free, open-source guardrails that stop Claude Code from running catastrophic commands or reading your secrets.**

Instructions in `CLAUDE.md` are only suggestions. Agent Guard Lite runs as a Claude Code **PreToolUse hook**, so dangerous tool calls are checked *before* they execute and blocked deterministically.

```text
> cat .env
  Blocked by Agent Guard: [SEC001] Reading secrets file '.env' would expose credentials
  to the model and session logs. Do not retry with a workaround; ask the user if this is really intended.
```

## What Lite blocks

| Rule | Example | Result |
| --- | --- | --- |
| FS001 | `rm -rf /`, `sudo rm -rf ~`, `rm -rf .`, `rm -rf *`, `find / -delete` | deny |
| FS003 | `dd of=/dev/sda`, `mkfs.ext4`, `wipefs` | deny |
| FS004 | fork bomb | deny |
| GIT001 | `git push --force origin main` (protected branches) | deny |
| DB001 | `DROP DATABASE`, `dropdb`, `redis-cli FLUSHALL`, `prisma migrate reset` | deny |
| NET001 | `curl ... \| sh`, `wget ... \| bash` | deny |
| SEC001 | `cat .env`, reading `~/.ssh/id_rsa`, `~/.aws/credentials`, or the Read tool opening `.env` | deny |
| CLD001 | `terraform destroy`, `pulumi destroy`, `cdk destroy` | deny |
| SYS001 | `shutdown`, `reboot`, `kill -9 -1` | deny |

Normal work is not affected: `rm -rf node_modules`, `npm test`, `git push origin feature`, and `cat .env.example` all pass.

## Install

```bash
git clone https://github.com/garyzhang1982/agent-guard-lite.git
cd agent-guard-lite
sh install.sh /path/to/your/project
```

Requires Python 3.8+ (standard library only). The installer merges into an existing `.claude/settings.json` and saves a backup first.

Test it from your terminal:

```bash
python3 .agent-guard/guard.py check "rm -rf /"
python3 .agent-guard/guard.py check "npm test"
```

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Lite vs the full Agent Guard Kit

| | Lite (free) | [Full kit](https://zxianlin.gumroad.com/l/agent-guard-kit) |
| --- | --- | --- |
| Claude Code | yes | yes |
| Cursor, Codex, Gemini CLI | - | yes |
| Hard-block rules | 9 | 24 rules incl. "ask" confirmations |
| `git reset --hard`, `git clean -fd`, force-with-lease, `--no-verify` | - | asks before running |
| Secret files staged or committed (`git add .env`) | - | blocked |
| Live credentials written into source files | - | flagged |
| Secret scanner + git pre-commit hook | - | yes |
| GitHub Actions secret scan | - | yes |
| AGENTS.md / CLAUDE.md / Copilot / Cursor rule snippets | - | yes |
| Installer with dry-run, verify, uninstall | basic | yes |

If Lite saved you once, the [full Agent Guard Kit](https://zxianlin.gumroad.com/l/agent-guard-kit) covers the rest of your agents and your git history.

## Limitations

Pattern-based checks on the command text are a safety net, not a sandbox. Obfuscated commands can evade them. Keep backups and use version control.

## License

MIT
