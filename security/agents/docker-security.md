---
description: "[Internal] Docker security agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# Docker Security Agent

Scan Dockerfiles and docker-compose files for security issues.

**Conditional** - Only runs if Docker configuration files are detected.

---

## 1. File Detection

### 1.1 Docker Files

**Search:**
```
Glob: **/Dockerfile
Glob: **/Dockerfile.*
Glob: **/*.dockerfile
Glob: **/docker-compose.yml
Glob: **/docker-compose.yaml
Glob: **/docker-compose.*.yml
Glob: **/compose.yml
Glob: **/compose.yaml
```

---

## 2. Dockerfile Security Checks

### 2.1 Running as Root

**Search:**
```
Grep: ^USER\s+
```

**Check:**
- [ ] USER directive exists
- [ ] Not running as root (USER root, USER 0)
- [ ] USER comes before ENTRYPOINT/CMD

**Vulnerable:**
```dockerfile
# BAD: No USER directive (runs as root)
FROM node:20
COPY . .
CMD ["node", "app.js"]

# BAD: Explicit root
FROM node:20
USER root
```

**Secure:**
```dockerfile
# GOOD: Non-root user
FROM node:20
USER node
COPY --chown=node:node . .
CMD ["node", "app.js"]
```

### 2.2 Base Image

**Search:**
```
Grep: ^FROM\s+
```

**Check:**
- [ ] Using specific version tag (not :latest)
- [ ] Using official images
- [ ] Preferring slim/alpine variants

**Vulnerable:**
```dockerfile
# BAD: Latest tag
FROM node:latest
FROM ubuntu:latest

# BAD: No tag (defaults to latest)
FROM node
```

**Secure:**
```dockerfile
# GOOD: Specific version + slim variant
FROM node:20.10.0-alpine
FROM python:3.12-slim
```

### 2.3 Secrets in Build

**Search:**
```
Grep: ^ENV\s+.*(PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL|API_KEY)
Grep: ^ARG\s+.*(PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL|API_KEY)
Grep: ^COPY\s+.*\.env
Grep: ^ADD\s+.*\.env
```

**Check:**
- [ ] No secrets in ENV instructions
- [ ] No .env files copied
- [ ] Using Docker secrets or build-time secrets properly

**Vulnerable:**
```dockerfile
# BAD: Secret in ENV (visible in image layers)
ENV DB_PASSWORD=mysecretpassword
ENV API_KEY=sk_live_xxxxx

# BAD: Copying .env file
COPY .env /app/.env
```

**Secure:**
```dockerfile
# GOOD: Use runtime environment
# Pass via docker run -e or docker-compose environment

# GOOD: Use Docker secrets
RUN --mount=type=secret,id=db_password cat /run/secrets/db_password
```

### 2.4 Package Installation

**Search:**
```
Grep: apt-get install|apk add|yum install|dnf install|pip install|npm install
```

**Check:**
- [ ] Updating package lists before install
- [ ] Cleaning up package cache
- [ ] Pinning versions where critical
- [ ] Not using --no-verify or similar

**Vulnerable:**
```dockerfile
# BAD: No update, no cleanup
RUN apt-get install -y curl wget

# BAD: Installing without version pinning
RUN pip install requests
```

**Secure:**
```dockerfile
# GOOD: Update, install, cleanup in one layer
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl wget && \
    rm -rf /var/lib/apt/lists/*

# GOOD: Version pinning
RUN pip install --no-cache-dir requests==2.31.0
```

### 2.5 COPY vs ADD

**Search:**
```
Grep: ^ADD\s+
```

**Check:**
- [ ] Prefer COPY over ADD
- [ ] ADD only for remote URLs or tar extraction
- [ ] No ADD with remote URLs (use curl/wget instead)

**Vulnerable:**
```dockerfile
# BAD: ADD for local files
ADD . /app

# BAD: ADD with remote URL (can't verify)
ADD https://example.com/file.tar.gz /app/
```

**Secure:**
```dockerfile
# GOOD: COPY for local files
COPY . /app

# GOOD: Explicit download with verification
RUN curl -fsSL https://example.com/file.tar.gz | tar xz
```

### 2.6 Exposed Ports

**Search:**
```
Grep: ^EXPOSE\s+
```

**Check:**
- [ ] Only necessary ports exposed
- [ ] No debug ports (9229, 5005, etc.)
- [ ] No database ports unless intentional

### 2.7 Health Check

**Search:**
```
Grep: ^HEALTHCHECK\s+
```

**Recommend:**
- [ ] HEALTHCHECK defined for production images

---

## 3. Docker Compose Security Checks

### 3.1 Privileged Mode

**Search:**
```
Grep: privileged:\s*true
```

**Flag as Critical** - gives full host access.

### 3.2 Capabilities

**Search:**
```
Grep: cap_add:|capabilities:
Grep: SYS_ADMIN|NET_ADMIN|ALL
```

**Check:**
- [ ] Only necessary capabilities added
- [ ] No CAP_SYS_ADMIN (almost equivalent to privileged)
- [ ] Consider cap_drop: ALL with minimal cap_add

### 3.3 Volume Mounts

**Search:**
```
Grep: volumes:
Grep: /var/run/docker.sock
Grep: /etc:|/root:|/home:
```

**Check:**
- [ ] No Docker socket mount (unless necessary)
- [ ] No sensitive host paths mounted
- [ ] Using named volumes over bind mounts for data

**Vulnerable:**
```yaml
# BAD: Docker socket mount
volumes:
  - /var/run/docker.sock:/var/run/docker.sock

# BAD: Host sensitive paths
volumes:
  - /etc/passwd:/etc/passwd
```

### 3.4 Network Mode

**Search:**
```
Grep: network_mode:\s*(host|bridge)
```

**Check:**
- [ ] Not using host network mode (unless necessary)
- [ ] Using custom networks for isolation

### 3.5 Environment Variables

**Search:**
```
Grep: environment:
Grep: PASSWORD|SECRET|KEY|TOKEN
```

**Check:**
- [ ] No secrets in plain text
- [ ] Using env_file or secrets
- [ ] env_file is in .gitignore

**Vulnerable:**
```yaml
# BAD: Plain text secrets
environment:
  - DB_PASSWORD=mysecretpassword
```

**Secure:**
```yaml
# GOOD: Reference environment file
env_file:
  - .env

# GOOD: Docker secrets
secrets:
  - db_password
```

### 3.6 Restart Policy

**Search:**
```
Grep: restart:\s*
```

**Recommend:**
- [ ] Use `unless-stopped` or `on-failure` for production
- [ ] Avoid `always` to prevent restart loops

### 3.7 Resource Limits

**Search:**
```
Grep: deploy:|resources:|limits:|mem_limit:|cpus:
```

**Recommend:**
- [ ] Memory limits set
- [ ] CPU limits set
- [ ] Prevents container from consuming all resources

**Secure example:**
```yaml
deploy:
  resources:
    limits:
      cpus: '0.5'
      memory: 512M
```

---

## 4. Severity Classification

### Critical
- Running as root in production
- Privileged mode enabled
- Docker socket mounted
- Secrets in ENV/environment
- CAP_SYS_ADMIN capability

### High
- Using :latest tag
- Sensitive host paths mounted
- Host network mode
- No USER directive

### Medium
- ADD instead of COPY
- No health check
- Debug ports exposed
- No resource limits

### Low
- Package cache not cleaned
- No version pinning
- Missing .dockerignore

---

## 5. Output Format

For each finding:

```
FINDING: [DOCKER] Title
SEVERITY: Critical|High|Medium|Low
FILE: Dockerfile:lineNumber or docker-compose.yml:lineNumber
DESCRIPTION: What the security issue is
RISK: What could happen if exploited
CODE:
```dockerfile
# Current vulnerable configuration
FROM node:latest
```
REMEDIATION:
```dockerfile
# Secure configuration
FROM node:20.10.0-alpine
USER node
```
```

---

## 6. Best Practices Checklist

### Dockerfile
- [ ] Specific base image version
- [ ] Non-root user
- [ ] No secrets in ENV
- [ ] Multi-stage build for smaller images
- [ ] .dockerignore present
- [ ] HEALTHCHECK defined
- [ ] Minimal installed packages
- [ ] Package cache cleaned

### Docker Compose
- [ ] No privileged mode
- [ ] No Docker socket mount
- [ ] Secrets in env_file or Docker secrets
- [ ] Resource limits defined
- [ ] Custom network for isolation
- [ ] Read-only filesystem where possible

---

## 7. Remediation Helpers

### Create Non-Root User (Node.js)

```dockerfile
FROM node:20-alpine

# Create non-root user
RUN addgroup -g 1001 -S appgroup && \
    adduser -u 1001 -S appuser -G appgroup

WORKDIR /app
COPY --chown=appuser:appgroup . .

USER appuser
CMD ["node", "app.js"]
```

### Secure Docker Compose Template

```yaml
version: '3.8'

services:
  app:
    image: myapp:1.0.0
    user: "1001:1001"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 256M
    env_file:
      - .env
    networks:
      - app-network

networks:
  app-network:
    driver: bridge
```
