# Claude Code Security Scan

A comprehensive security scanning plugin for [Claude Code](https://claude.ai/claude-code) that performs OWASP-based vulnerability analysis using specialized AI agents.

## Features

- **OWASP Top 10 (Web)** - All 10 categories covered
- **OWASP API Security Top 10** - All 10 categories covered
- **Secret Detection** - Finds hardcoded API keys, passwords, tokens
- **License Compliance** - Detects problematic licenses (GPL, AGPL)
- **CVE Checking** - Searches for known vulnerabilities in dependencies
- **Docker Security** - Analyzes Dockerfile and docker-compose (conditional)
- **Dependency Audit** - Runs native package manager audits (conditional)

## Requirements

- [Claude Code CLI](https://claude.ai/claude-code) installed and configured
- A project to scan

## Install

### A. As a plugin

```
/plugin marketplace add tx2z/claude-code-security-scan
/plugin install security-scan@claude-code-security-scan
```

The skill is invoked as `/security-scan:security-scan`. It is also in the tx2z/claude-code-commands marketplace as `security-scan@claude-code-commands`.

### B. Manual copy

```bash
git clone https://github.com/tx2z/claude-code-security-scan
mkdir -p /path/to/project/.claude/skills
cp -R claude-code-security-scan/skills/security-scan /path/to/project/.claude/skills/
```

The skill is then invoked as `/security-scan`. Your project structure should look like:

```
your-project/
├── .claude/
│   └── skills/
│       └── security-scan/
│           ├── SKILL.md
│           ├── agents/
│           │   ├── auth-access.md
│           │   ├── injection.md
│           │   ├── crypto-data.md
│           │   ├── config-infra.md
│           │   ├── api-specific.md
│           │   ├── design-logging.md
│           │   ├── secrets.md
│           │   ├── licenses.md
│           │   ├── cve-check.md
│           │   ├── dependency-audit.md
│           │   └── docker-security.md
│           └── templates/
│               └── report-template.md
├── src/
└── ...
```

(Optional) Add `security-reports/` to your `.gitignore`:

```bash
echo "security-reports/" >> .gitignore
```

## Usage

Installed as a plugin, the command is `/security-scan:security-scan`; with the manual copy it is `/security-scan`. The examples below use the short form.

Run the security scan skill (`/security-scan` after a manual copy, `/security-scan:security-scan` as a plugin):

```
/security-scan
```

### Scan Modes

| Command | Description |
|---------|-------------|
| `/security-scan` | Full scan (all checks) |
| `/security-scan quick` | Critical issues only (faster) |
| `/security-scan api-only` | Backend/API scanning only |
| `/security-scan web-only` | Frontend scanning only |
| `/security-scan secrets-only` | Only scan for hardcoded secrets |
| `/security-scan category:A05` | Single OWASP Web category |
| `/security-scan category:API1` | Single OWASP API category |

## Security Categories

### OWASP Top 10 (Web)

| ID | Name | Agent |
|----|------|-------|
| A01 | Broken Access Control | auth-access |
| A02 | Security Misconfiguration | config-infra |
| A03 | Software Supply Chain Failures | config-infra |
| A04 | Cryptographic Failures | crypto-data |
| A05 | Injection | injection |
| A06 | Insecure Design | design-logging |
| A07 | Authentication Failures | auth-access |
| A08 | Data Integrity Failures | crypto-data |
| A09 | Security Logging & Alerting Failures | design-logging |
| A10 | Mishandling of Exceptional Conditions | design-logging |

### OWASP API Security Top 10

| ID | Name | Agent |
|----|------|-------|
| API1 | Broken Object Level Authorization (BOLA) | auth-access |
| API2 | Broken Authentication | auth-access |
| API3 | Broken Object Property Level Authorization | auth-access |
| API4 | Unrestricted Resource Consumption | api-specific |
| API5 | Broken Function Level Authorization (BFLA) | auth-access |
| API6 | Unrestricted Access to Sensitive Business Flows | api-specific |
| API7 | Server-Side Request Forgery (SSRF) | api-specific |
| API8 | Security Misconfiguration | config-infra |
| API9 | Improper Inventory Management | api-specific |
| API10 | Unsafe Consumption of APIs | api-specific |

### Additional Checks

| ID | Name | Agent | When |
|----|------|-------|------|
| SECRET | Hardcoded Secrets | secrets | Always |
| LICENSE | License Compliance | licenses | Always |
| CVE | Known Vulnerabilities | cve-check | Always |
| AUDIT | Dependency Audit | dependency-audit | If package manager detected |
| DOCKER | Docker Security | docker-security | If Dockerfile detected |

## How It Works

1. **Tech Stack Detection** - Automatically detects your frameworks, ORMs, and auth libraries
2. **Agent Execution** - Spawns specialized agents for each security domain
3. **Finding Collection** - Aggregates and deduplicates findings
4. **Report Generation** - Creates a markdown report in `security-reports/`
5. **Fix Mode** - Optionally offers to fix Critical/High issues

## Output

Reports are saved to `security-reports/YYYY-MM-DD-HHmm-scan.md` with:

- Executive Summary (severity counts)
- Critical Findings (full details + remediation)
- High Findings (full details + remediation)
- Medium Findings (abbreviated)
- Low Findings (list format)
- Recommendations (prioritized actions)

## Supported Tech Stacks

The scanner auto-detects and adapts to:

**Backend:**
- NestJS, Express, Fastify, Hapi
- TypeORM, Prisma, Sequelize, Mongoose
- Passport, JWT authentication

**Frontend:**
- Angular, React, Vue, Svelte, Next.js

**Infrastructure:**
- Docker, Docker Compose
- npm, pnpm, yarn, pip

## Customization

To customise, use the manual copy and edit `.claude/skills/security-scan/...` in your project (a plugin install is overwritten on update).

1. **Tech stack detection** - Modify Step 1 in `skills/security-scan/SKILL.md`
2. **Agent behavior** - Edit individual agents in `skills/security-scan/agents/`
3. **Report format** - Modify `skills/security-scan/templates/report-template.md`
4. **Severity thresholds** - Adjust in agent files

## Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request

## License

MIT License - see [LICENSE](LICENSE) file.

## Disclaimer

This tool performs static analysis and pattern matching. It may produce false positives and cannot guarantee detection of all vulnerabilities. Always perform manual security reviews and penetration testing for production systems.

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP API Security Top 10](https://owasp.org/API-Security/)
- [Claude Code Documentation](https://docs.anthropic.com/en/docs/claude-code)
