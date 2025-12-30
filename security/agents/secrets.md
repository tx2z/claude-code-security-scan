---
description: "[Internal] Secret scanner agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# Secret Scanner Agent

Detect hardcoded secrets, API keys, passwords, and sensitive credentials in the codebase.

**Language Agnostic** - Works with any programming language.

---

## 1. High-Entropy Strings

### 1.1 API Keys & Tokens

**Search patterns:**
```
Grep: (api[_-]?key|apikey)\s*[:=]\s*['"][A-Za-z0-9]{16,}['"]
Grep: (access[_-]?token|auth[_-]?token)\s*[:=]\s*['"][A-Za-z0-9]{16,}['"]
Grep: (secret[_-]?key|private[_-]?key)\s*[:=]\s*['"][A-Za-z0-9]{16,}['"]
Grep: bearer\s+[A-Za-z0-9\-_]{20,}
```

### 1.2 Common API Key Patterns

**AWS:**
```
Grep: AKIA[0-9A-Z]{16}
Grep: aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*['"][A-Za-z0-9/+=]{40}['"]
```

**Google:**
```
Grep: AIza[0-9A-Za-z\-_]{35}
Grep: [0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com
```

**GitHub:**
```
Grep: gh[pousr]_[A-Za-z0-9_]{36,}
Grep: github[_-]?token\s*[:=]\s*['"][A-Za-z0-9]{35,}['"]
```

**Stripe:**
```
Grep: sk_live_[0-9a-zA-Z]{24}
Grep: sk_test_[0-9a-zA-Z]{24}
Grep: rk_live_[0-9a-zA-Z]{24}
```

**Slack:**
```
Grep: xox[baprs]-[0-9A-Za-z]{10,48}
```

**Twilio:**
```
Grep: SK[0-9a-fA-F]{32}
Grep: AC[a-z0-9]{32}
```

**SendGrid:**
```
Grep: SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}
```

**npm:**
```
Grep: npm_[A-Za-z0-9]{36}
```

---

## 2. Passwords & Credentials

### 2.1 Password Patterns

**Search:**
```
Grep: password\s*[:=]\s*['"][^'"]{4,}['"]
Grep: passwd\s*[:=]\s*['"][^'"]{4,}['"]
Grep: pwd\s*[:=]\s*['"][^'"]{4,}['"]
Grep: secret\s*[:=]\s*['"][^'"]{8,}['"]
```

**Exclude:**
- `password: ''` (empty)
- `password: process.env.`
- `password: configService.get`
- Test files with obvious test passwords

### 2.2 Database Connection Strings

**Search:**
```
Grep: (mongodb|postgres|mysql|redis|amqp):\/\/[^:]+:[^@]+@
Grep: (DB_PASSWORD|DATABASE_PASSWORD)\s*[:=]\s*['"][^'"]+['"]
```

### 2.3 Private Keys

**Search:**
```
Grep: -----BEGIN (RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----
Grep: -----BEGIN CERTIFICATE-----
```

---

## 3. Environment & Config Files

### 3.1 Check for Committed Secrets

**Search for .env files in git:**
```
Glob: **/.env
Glob: **/.env.local
Glob: **/.env.production
Glob: **/.env.*.local
```

**Flag if any .env file contains actual values (not placeholders).**

### 3.2 Config Files with Secrets

**Search:**
```
Glob: **/config/*.json
Glob: **/secrets.json
Glob: **/*credentials*.json
Glob: **/application.properties
Glob: **/application.yml
```

**Check for hardcoded values in these files.**

---

## 4. JWT Secrets

### 4.1 Hardcoded JWT Secrets

**Search:**
```
Grep: jwt[_-]?secret\s*[:=]\s*['"][^'"]{8,}['"]
Grep: JWT_SECRET\s*[:=]\s*['"][^'"]{8,}['"]
Grep: signOptions.*secret\s*:\s*['"][^'"]+['"]
```

### 4.2 Weak JWT Secrets

**Flag secrets that are:**
- Less than 32 characters
- Common words (secret, password, key, etc.)
- Sequential patterns

---

## 5. Exclusions (False Positives)

**Ignore these patterns:**
```
# Environment variable references
process.env.
configService.get
os.environ
System.getenv
Environment.GetEnvironmentVariable

# Placeholders
<API_KEY>
${API_KEY}
{{API_KEY}}
YOUR_API_KEY_HERE
xxx
***
CHANGEME

# Test/mock data
test
mock
fake
example
sample
dummy
placeholder

# File patterns to skip
**/node_modules/**
**/.git/**
**/dist/**
**/build/**
**/*.min.js
**/*.test.*
**/*.spec.*
**/test/**
**/tests/**
**/__tests__/**
**/fixtures/**
**/mocks/**
```

---

## 6. Severity Classification

### Critical
- AWS access keys
- Private keys (RSA, SSH, PGP)
- Production database credentials
- Live payment API keys (Stripe sk_live_)
- .env files with real secrets committed

### High
- API keys for third-party services
- JWT secrets hardcoded
- Database connection strings with passwords
- OAuth client secrets

### Medium
- Test API keys in non-test files
- Passwords in config files (even if not production)
- Tokens that might be rotatable

### Low
- API keys in example/template files
- Placeholder patterns that look like secrets
- Test credentials in test files

---

## 7. Output Format

For each finding:

```
FINDING: [SECRET] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file:lineNumber
DESCRIPTION: Type of secret found and risk
SECRET_TYPE: AWS_KEY|API_KEY|PASSWORD|PRIVATE_KEY|JWT_SECRET|DB_CREDENTIAL
CODE:
```
// Masked code showing location (don't output the actual secret!)
const apiKey = '***REDACTED***';
```
REMEDIATION:
1. Rotate the exposed secret immediately
2. Move to environment variable
3. Add file to .gitignore if needed
4. Check git history for exposure
```
