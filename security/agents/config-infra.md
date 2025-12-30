---
description: "[Internal] Config & infrastructure agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep, Bash(pnpm audit:*), Bash(npm audit:*)
---

# Configuration & Infrastructure Agent

Scan for vulnerabilities related to:
- **A02** - Security Misconfiguration
- **A03** - Software Supply Chain Failures
- **API8** - Security Misconfiguration

---

## 1. Security Headers (A02, API8)

### 1.1 Helmet Configuration

**Search:**
```
Grep: helmet|Helmet
Glob: **/main.ts, **/app.ts, **/*.module.ts
```

**Check for:**
- [ ] Helmet middleware enabled
- [ ] Custom configuration if needed

**Required setup:**
```typescript
// GOOD: Helmet enabled
import helmet from 'helmet';
app.use(helmet());
```

### 1.2 Header Verification

**Check these headers are set:**

| Header | Expected Value | Purpose |
|--------|---------------|---------|
| X-Content-Type-Options | nosniff | Prevent MIME sniffing |
| X-Frame-Options | DENY or SAMEORIGIN | Prevent clickjacking |
| X-XSS-Protection | 0 | Deprecated (rely on CSP) |
| Content-Security-Policy | Configured | XSS prevention |
| Strict-Transport-Security | max-age=31536000 | Force HTTPS |
| Referrer-Policy | strict-origin-when-cross-origin | Control referrer |

### 1.3 Content Security Policy

**Search:**
```
Grep: Content-Security-Policy|contentSecurityPolicy|CSP
```

**Check for:**
- [ ] CSP header configured
- [ ] No 'unsafe-inline' for scripts (if possible)
- [ ] No 'unsafe-eval'
- [ ] Whitelist specific sources

---

## 2. CORS Configuration (A02, API8)

### 2.1 CORS Settings

**Search:**
```
Grep: enableCors|cors\(|Access-Control-Allow-Origin|@nestjs/cors
Glob: **/main.ts, **/app.module.ts
```

**Check for:**
- [ ] Origin not set to '*' (wildcard)
- [ ] Origin is specific domain(s)
- [ ] credentials: true not used with origin: '*'

**Vulnerable patterns:**
```typescript
// BAD: Allow all origins
app.enableCors({ origin: '*' });
app.enableCors({ origin: true });

// BAD: Credentials with wildcard (browser will reject anyway)
app.enableCors({ origin: '*', credentials: true });
```

**Secure pattern:**
```typescript
// GOOD: Specific origin(s)
app.enableCors({
  origin: ['https://myapp.com', 'https://admin.myapp.com'],
  credentials: true,
});

// GOOD: Environment-based
app.enableCors({
  origin: configService.get('FRONTEND_URL'),
  credentials: true,
});
```

---

## 3. Error Handling (A02)

### 3.1 Stack Traces

**Search:**
```
Grep: stack|stackTrace|err\.stack|error\.stack
Glob: **/*exception*.ts, **/*error*.ts, **/*filter*.ts
```

**Check for:**
- [ ] Stack traces not exposed in production responses
- [ ] Generic error messages to clients
- [ ] Detailed errors logged internally

**Vulnerable pattern:**
```typescript
// BAD: Exposing stack trace
catch (error) {
  return { error: error.message, stack: error.stack };
}
```

**Secure pattern:**
```typescript
// GOOD: Generic message, log details
catch (error) {
  this.logger.error('Operation failed', error.stack);
  return { error: 'An error occurred. Please try again.' };
}
```

### 3.2 Debug Mode

**Search:**
```
Grep: DEBUG=|debug.*=.*true|NODE_ENV.*development
Glob: **/.env*, **/config/*.ts
```

**Check for:**
- [ ] Debug mode disabled in production
- [ ] NODE_ENV=production in production
- [ ] No development configs deployed

---

## 4. Environment & Secrets (A02)

### 4.1 Hardcoded Secrets

**Search:**
```
Grep: password.*=.*['"]|secret.*=.*['"]|apiKey.*=.*['"]|API_KEY.*=.*['"]|token.*=.*['"]
Glob: **/*.ts, !**/node_modules/**
```

**Check for:**
- [ ] No passwords in code
- [ ] No API keys in code
- [ ] No secrets in code
- [ ] All secrets from environment

**Flag as Critical:** Any hardcoded secret found

### 4.2 Git Ignore

**Read:** `.gitignore`

**Check for:**
- [ ] .env included
- [ ] .env.local included
- [ ] .env.*.local included
- [ ] *.pem included
- [ ] credentials.json included

### 4.3 Environment Validation

**Search:**
```
Grep: getOrThrow|configService\.get|process\.env\.|required.*true
Glob: **/config/*.ts, **/main.ts
```

**Check for:**
- [ ] Required secrets validated at startup
- [ ] No sensitive defaults
- [ ] Missing secrets cause startup failure

---

## 5. Supply Chain Security (A03)

### 5.1 Dependency Audit

**Run:**
```bash
pnpm audit --audit-level=high
# or
npm audit --audit-level=high
```

**Check for:**
- [ ] No critical vulnerabilities
- [ ] High vulnerabilities assessed/mitigated
- [ ] Audit runs in CI/CD

### 5.2 Package Lock

**Check:**
- [ ] package-lock.json or pnpm-lock.yaml exists
- [ ] Lock file is committed to git
- [ ] Lock file matches package.json

### 5.3 Typosquatting Check

**Read:** package.json

**Verify package names are correct:**
- [ ] Official scoped packages (@nestjs/*, @angular/*, etc.)
- [ ] No suspicious package names
- [ ] Known packages spelled correctly

**Common typosquats to check:**
| Correct | Typosquats |
|---------|------------|
| lodash | loash, lodahs |
| express | expres, expresss |
| moment | momnet, monment |

### 5.4 Outdated Dependencies

**Search for significantly outdated packages:**
```
Glob: package.json
```

**Check for:**
- [ ] Major versions not too old (security updates)
- [ ] No deprecated packages

---

## 6. Docker Security (A02)

### 6.1 Dockerfile Review

**Search:**
```
Glob: **/Dockerfile, **/docker-compose*.yml
```

**Check for:**
- [ ] Not running as root (USER directive)
- [ ] Specific image tags (not :latest)
- [ ] No secrets in Dockerfile

**Vulnerable patterns:**
```dockerfile
# BAD: Running as root
FROM node:22

# BAD: Latest tag
FROM node:latest

# BAD: Secrets in environment
ENV JWT_SECRET=mysecretkey
```

**Secure patterns:**
```dockerfile
# GOOD: Non-root user
FROM node:22-alpine
USER node

# GOOD: Specific version
FROM node:22.12.0-alpine
```

### 6.2 Docker Compose Security

**Check for:**
- [ ] Secrets not in docker-compose.yml
- [ ] Sensitive envs from external files/secrets
- [ ] No exposed debug ports in production

---

## 7. API Documentation Security (API8)

### 7.1 Swagger Exposure

**Search:**
```
Grep: SwaggerModule|@nestjs/swagger|/docs|/swagger|/api-docs
Glob: **/main.ts, **/*.module.ts
```

**Check for:**
- [ ] Swagger disabled in production, OR
- [ ] Swagger protected with authentication
- [ ] No internal/admin endpoints in public docs

**Vulnerable pattern:**
```typescript
// BAD: Swagger always exposed
SwaggerModule.setup('docs', app, document);
```

**Secure pattern:**
```typescript
// GOOD: Conditional exposure
if (process.env.NODE_ENV !== 'production') {
  SwaggerModule.setup('docs', app, document);
}

// OR: Protected Swagger
app.use('/docs', authMiddleware);
SwaggerModule.setup('docs', app, document);
```

---

## 8. Rate Limiting Configuration (API8)

### 8.1 Global Rate Limiting

**Search:**
```
Grep: ThrottlerModule|@Throttle|rateLimit|express-rate-limit
```

**Check for:**
- [ ] Global rate limiting configured
- [ ] Stricter limits on auth endpoints
- [ ] Custom limits for sensitive operations

---

## 9. Severity Classification

### Critical
- Hardcoded secrets in code
- Critical npm audit vulnerabilities
- Debug mode in production
- Credentials with CORS wildcard

### High
- Missing security headers
- Stack traces exposed
- .env in git
- Running as root in Docker
- High npm audit vulnerabilities

### Medium
- Swagger exposed in production
- Overly permissive CORS
- Missing package-lock
- Outdated dependencies
- No rate limiting

### Low
- Missing minor security headers
- Moderate npm audit vulnerabilities
- Default error messages
- Latest Docker tag

---

## 10. Output Format

For each finding:

```
FINDING: [OWASP-ID] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file (or package.json for dependencies)
DESCRIPTION: Detailed explanation of the misconfiguration
CODE:
```typescript
// Vulnerable configuration
```
REMEDIATION: Step-by-step fix with secure configuration
```
