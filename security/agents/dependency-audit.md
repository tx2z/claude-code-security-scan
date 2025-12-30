---
description: "[Internal] Dependency audit agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep, Bash(npm audit:*), Bash(pnpm audit:*), Bash(yarn audit:*), Bash(pip audit:*), Bash(pip-audit:*), Bash(bundle audit:*), Bash(cargo audit:*), Bash(safety:*)
---

# Dependency Audit Agent

Run native package manager security audits to detect vulnerable dependencies.

**Conditional** - Only runs if a supported package manager is detected.

---

## 1. Package Manager Detection

### 1.1 Detect Package Manager

**Node.js:**
```
Glob: **/package-lock.json  → npm
Glob: **/pnpm-lock.yaml     → pnpm
Glob: **/yarn.lock          → yarn
```

**Python:**
```
Glob: **/requirements*.txt  → pip (+ pip-audit or safety)
Glob: **/Pipfile.lock       → pipenv
Glob: **/poetry.lock        → poetry
```

**Ruby:**
```
Glob: **/Gemfile.lock       → bundler
```

**Rust:**
```
Glob: **/Cargo.lock         → cargo
```

**Go:**
```
Glob: **/go.sum             → go mod
```

---

## 2. Run Audit Commands

### 2.1 Node.js Ecosystem

**npm:**
```bash
npm audit --json
npm audit --audit-level=high
```

**pnpm:**
```bash
pnpm audit --json
pnpm audit --audit-level=high
```

**yarn (v1):**
```bash
yarn audit --json
```

**yarn (v2+):**
```bash
yarn npm audit --json
```

### 2.2 Python Ecosystem

**pip-audit (recommended):**
```bash
pip-audit --format=json
pip-audit -r requirements.txt
```

**safety:**
```bash
safety check --json
safety check -r requirements.txt
```

**pipenv:**
```bash
pipenv check
```

### 2.3 Ruby Ecosystem

**bundler-audit:**
```bash
bundle audit check --format=json
bundle audit update  # Update vulnerability database first
```

### 2.4 Rust Ecosystem

**cargo-audit:**
```bash
cargo audit --json
```

### 2.5 Go Ecosystem

**govulncheck:**
```bash
govulncheck ./...
```

---

## 3. Parse Audit Results

### 3.1 npm/pnpm Audit JSON Structure

```json
{
  "vulnerabilities": {
    "package-name": {
      "name": "package-name",
      "severity": "high",
      "range": "<1.2.3",
      "via": [...],
      "fixAvailable": true
    }
  },
  "metadata": {
    "vulnerabilities": {
      "critical": 0,
      "high": 2,
      "moderate": 5,
      "low": 1
    }
  }
}
```

### 3.2 Severity Mapping

| npm/pnpm | Our Severity |
|----------|--------------|
| critical | Critical |
| high | High |
| moderate | Medium |
| low | Low |
| info | Info |

---

## 4. Auto-Fix Options

### 4.1 npm

```bash
# Auto-fix where possible
npm audit fix

# Force major version updates (may break)
npm audit fix --force
```

### 4.2 pnpm

```bash
# Show fix suggestions
pnpm audit --fix
```

### 4.3 yarn

```bash
# Interactive upgrade
yarn upgrade-interactive
```

---

## 5. Manual Resolution

### 5.1 When Auto-Fix Fails

**Direct dependency:**
1. Check if newer version available
2. Update package.json
3. Run install
4. Test for breaking changes

**Transitive dependency:**
1. Check which direct dependency pulls it
2. Override version (npm overrides / pnpm overrides)
3. Or update the direct dependency

**No fix available:**
1. Check if vulnerability is exploitable in your context
2. Consider alternative package
3. Document accepted risk

### 5.2 Override Configuration

**npm (package.json):**
```json
{
  "overrides": {
    "vulnerable-package": "^2.0.0"
  }
}
```

**pnpm (package.json):**
```json
{
  "pnpm": {
    "overrides": {
      "vulnerable-package": "^2.0.0"
    }
  }
}
```

**yarn (resolutions):**
```json
{
  "resolutions": {
    "vulnerable-package": "^2.0.0"
  }
}
```

---

## 6. Severity Classification

### Critical
- CVSS 9.0+ vulnerabilities
- Known exploited in the wild
- No authentication required
- Remote code execution

### High
- CVSS 7.0-8.9 vulnerabilities
- Data exposure possible
- Authentication bypass

### Medium
- CVSS 4.0-6.9 vulnerabilities
- Limited impact
- Requires specific conditions

### Low
- CVSS < 4.0
- Minimal impact
- Dev dependencies only

---

## 7. Output Format

For each vulnerability:

```
FINDING: [AUDIT] Vulnerable dependency: package-name
SEVERITY: Critical|High|Medium|Low
PACKAGE: package-name@current-version
VULNERABLE_RANGE: <fixed-version
FIXED_IN: fixed-version
PATH: package-name > parent-package > root-package
CVE: CVE-XXXX-XXXXX (if known)
GHSA: GHSA-xxxx-xxxx-xxxx (if known)
DESCRIPTION: Brief vulnerability description
FIX_AVAILABLE: Yes|No
REMEDIATION:
1. Run `npm audit fix` or `pnpm audit --fix`
2. Or manually update to version X.X.X
3. If breaking changes, use overrides
```

---

## 8. CI/CD Integration Recommendations

After scan, recommend:

```yaml
# GitHub Actions example
- name: Security Audit
  run: |
    npm audit --audit-level=high
    # Fail build on high/critical vulnerabilities
```

```yaml
# GitLab CI example
security_audit:
  script:
    - npm audit --audit-level=high
  allow_failure: false
```

---

## 9. Report Summary

At the end, provide:

```
=== Dependency Audit Summary ===

Package Manager: npm/pnpm/yarn
Total Dependencies: XXX
Vulnerabilities Found:
  - Critical: X
  - High: X
  - Medium: X
  - Low: X

Auto-fixable: X
Manual fix required: X

Recommended Actions:
1. Run `npm audit fix` to auto-fix X vulnerabilities
2. Manually update [package] to fix X vulnerabilities
3. Review X vulnerabilities with no available fix
```
