---
description: "[Internal] Design & logging agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# Design & Logging Security Agent

Scan for vulnerabilities related to:
- **A06** - Insecure Design
- **A09** - Security Logging and Alerting Failures
- **A10** - Mishandling of Exceptional Conditions

---

## 1. Secure Design Patterns (A06)

### 1.1 Defense in Depth

**Search:**
```
Glob: **/dto/*.ts, **/*.service.ts, **/entities/*.ts
```

**Verify multiple validation layers:**
- [ ] **Layer 1 (DTO):** Input validation with class-validator
- [ ] **Layer 2 (Service):** Business logic validation
- [ ] **Layer 3 (Database):** Constraints in entities/migrations

**Example of defense in depth:**
```typescript
// Layer 1: DTO validation
class CreateUserDto {
  @IsEmail()
  @MaxLength(255)
  email: string;
}

// Layer 2: Service validation
async createUser(dto: CreateUserDto) {
  const exists = await this.userRepo.findOne({ where: { email: dto.email } });
  if (exists) throw new ConflictException('Email in use');
}

// Layer 3: Database constraint
@Entity()
class User {
  @Column({ unique: true })
  email: string;
}
```

### 1.2 Fail-Safe Defaults

**Search:**
```
Grep: default.*=|??|role.*=|permission.*=|isAdmin.*=
Glob: **/*.ts
```

**Check for:**
- [ ] Permissions default to deny
- [ ] Roles default to least privilege
- [ ] Features default to disabled
- [ ] Access default to restricted

**Vulnerable pattern:**
```typescript
// BAD: Default allows access
const hasAccess = user.permissions?.includes('admin') ?? true;
```

**Secure pattern:**
```typescript
// GOOD: Default denies access
const hasAccess = user.permissions?.includes('admin') ?? false;
```

### 1.3 Separation of Duties

**Search:**
```
Glob: **/*.controller.ts
Grep: @Roles|admin|AdminController
```

**Check for:**
- [ ] Admin functions in separate controller/module
- [ ] Different roles for different operations
- [ ] No single role with all permissions

### 1.4 Threat Modeling Coverage

**Check protection against:**

**Account Enumeration:**
```
Grep: user.*not.*found|invalid.*email|email.*not.*exist
```
- [ ] Same error message for "user not found" and "wrong password"
- [ ] Forgot-password doesn't reveal if email exists

**Brute Force:**
```
Grep: @Throttle|lockout|attempts|failed.*login
```
- [ ] Rate limiting on auth endpoints
- [ ] Account lockout after N failed attempts

**Privilege Escalation:**
```
Grep: role.*req\.body|isAdmin.*req\.body|permission.*dto
```
- [ ] Role not settable by user in registration
- [ ] Permission changes require admin

---

## 2. Security Logging (A09)

### 2.1 Authentication Events

**Search:**
```
Grep: logger.*login|log.*auth|log.*login|\.info.*login|\.warn.*login
Glob: **/auth/*.ts
```

**Required logs:**
- [ ] Successful login (user ID, timestamp, IP)
- [ ] Failed login (username attempted, IP, reason)
- [ ] Logout events
- [ ] Password change/reset
- [ ] Account lockout

**Example:**
```typescript
// GOOD: Logging auth events
this.logger.log(`Login success: userId=${user.id} ip=${req.ip}`);
this.logger.warn(`Login failed: email=${email} ip=${req.ip} reason=invalid_password`);
```

### 2.2 Authorization Events

**Search:**
```
Grep: logger.*forbidden|log.*access.*denied|log.*unauthorized|403
Glob: **/*guard*.ts, **/*.service.ts
```

**Required logs:**
- [ ] Access denied events
- [ ] Permission check failures
- [ ] Role-based denials

### 2.3 Suspicious Activity

**Search:**
```
Grep: logger.*suspicious|log.*invalid|log.*injection|log.*attack
```

**Consider logging:**
- [ ] Invalid input patterns (potential injection)
- [ ] Unusual request patterns
- [ ] Mass failed operations

### 2.4 Log Content Quality

**Verify logs include:**
- [ ] Timestamp (automatic with most loggers)
- [ ] User ID (when authenticated)
- [ ] IP address
- [ ] Action/operation
- [ ] Success/failure status
- [ ] Request ID for correlation

**Search:**
```
Grep: requestId|correlationId|traceId|X-Request-Id
```

### 2.5 Sensitive Data in Logs

**Search:**
```
Grep: logger\.(log|info|debug|warn|error).*password|logger.*token|logger.*secret|logger.*credit
Glob: **/*.ts
```

**Flag any logging of:**
- [ ] Passwords
- [ ] Tokens
- [ ] API keys
- [ ] Credit card numbers
- [ ] SSN/personal identifiers

**Vulnerable pattern:**
```typescript
// BAD: Logging sensitive data
this.logger.debug('User login', { email, password });
this.logger.info(`Token generated: ${accessToken}`);
```

**Secure pattern:**
```typescript
// GOOD: Redact sensitive data
this.logger.debug('User login', { email, password: '[REDACTED]' });
this.logger.info('Token generated for user', { userId: user.id });
```

---

## 3. Log Protection (A09)

### 3.1 Log Injection Prevention

**Search:**
```
Grep: logger\.(log|info|debug|warn|error)\s*\(.*\$\{|logger.*\+.*req
```

**Check for:**
- [ ] User input not directly in log messages
- [ ] Log messages properly escaped
- [ ] Structured logging used

**Vulnerable pattern:**
```typescript
// BAD: Log injection possible
this.logger.info(`User ${req.body.username} logged in`);
// Attacker: username = "admin\n[INFO] Fake log entry"
```

**Secure pattern:**
```typescript
// GOOD: Structured logging
this.logger.info('User logged in', { username: req.body.username });
```

### 3.2 Log Access Control

**Check for:**
- [ ] Logs not publicly accessible
- [ ] Log files with restricted permissions
- [ ] Centralized log management

---

## 4. Exception Handling (A10)

### 4.1 Global Exception Filter

**Search:**
```
Glob: **/*exception*.filter.ts, **/*error*.filter.ts
Grep: @Catch|ExceptionFilter|handleRequest
```

**Check for:**
- [ ] Global exception filter exists
- [ ] All exceptions caught
- [ ] Generic messages to clients
- [ ] Detailed logging internally

**Required pattern:**
```typescript
@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost) {
    // Log full error internally
    this.logger.error('Unhandled exception', exception);

    // Return generic message to client
    return {
      statusCode: 500,
      message: 'An error occurred. Please try again.',
    };
  }
}
```

### 4.2 Empty Catch Blocks

**Search:**
```
Grep: catch\s*\([^)]*\)\s*\{\s*\}|catch.*\{\s*//|catch.*\{\s*\n\s*\}
Glob: **/*.ts
```

**Flag empty or comment-only catch blocks:**
```typescript
// BAD: Swallowing exception
try { ... }
catch (e) { }

// BAD: Just a comment
try { ... }
catch (e) { /* ignore */ }
```

**Secure pattern:**
```typescript
// GOOD: Handle appropriately
try { ... }
catch (e) {
  this.logger.error('Operation failed', e);
  throw new InternalServerErrorException();
}
```

### 4.3 Null/Undefined Handling

**Search:**
```
Grep: \?\.|\?\?|if.*null|if.*undefined|!==.*null|!==.*undefined
Glob: **/*.ts
```

**Check for:**
- [ ] Optional chaining (?.) used appropriately
- [ ] Nullish coalescing (??) for defaults
- [ ] Guard clauses for required data
- [ ] TypeScript strict null checks enabled

### 4.4 Resource Cleanup

**Search:**
```
Grep: finally|\.close\(|\.destroy\(|\.release\(|\.end\(
Glob: **/*.ts
```

**Check for:**
- [ ] Database connections closed on error
- [ ] File handles released
- [ ] Transactions rolled back on failure
- [ ] External connections closed

**Example:**
```typescript
// GOOD: Proper cleanup
const connection = await this.pool.connect();
try {
  await connection.query(...);
} finally {
  connection.release();
}
```

### 4.5 Error Response Security

**Search:**
```
Glob: **/*filter*.ts
Grep: error\.message|err\.message|exception\.message
```

**Check that error responses don't expose:**
- [ ] Stack traces
- [ ] Internal paths
- [ ] Database structure
- [ ] System information

---

## 5. Alerting (A09)

### 5.1 Alert Mechanisms

**Search:**
```
Grep: alert|notify|email.*error|slack|pagerduty|webhook.*error
```

**Check for alerts on:**
- [ ] Multiple failed login attempts
- [ ] Critical system errors
- [ ] Security-related events
- [ ] Service health issues

### 5.2 Threshold-Based Alerts

**Check for:**
- [ ] Rate limit breaches trigger alerts
- [ ] Error rate thresholds
- [ ] Unusual traffic patterns

---

## 6. Request Correlation (A09)

### 6.1 Request IDs

**Search:**
```
Grep: requestId|correlationId|traceId|X-Request-Id|uuid.*req
Glob: **/*.ts, **/middleware/*.ts
```

**Check for:**
- [ ] Unique request ID generated per request
- [ ] ID included in all log entries
- [ ] ID returned in error responses (for support)

**Example setup:**
```typescript
// Middleware to add request ID
@Injectable()
export class RequestIdMiddleware implements NestMiddleware {
  use(req: Request, res: Response, next: NextFunction) {
    req['requestId'] = req.headers['x-request-id'] || uuid();
    res.setHeader('X-Request-Id', req['requestId']);
    next();
  }
}
```

### 6.2 Distributed Tracing

**For microservices, check:**
- [ ] Trace context propagation
- [ ] Span creation for operations
- [ ] Tracing tool integration (Jaeger, Zipkin, etc.)

---

## 7. Severity Classification

### Critical
- Swallowed authentication exceptions
- No logging of security events
- Sensitive data in logs (passwords, tokens)
- Stack traces exposed to users

### High
- Missing login failure logging
- No authorization event logging
- Empty catch blocks on critical paths
- No global exception filter

### Medium
- Missing request correlation IDs
- Insufficient log detail
- No alerting mechanism
- Generic exception handling everywhere

### Low
- Missing non-critical event logging
- Incomplete log format
- No log rotation configured
- Missing graceful degradation

---

## 8. Output Format

For each finding:

```
FINDING: [OWASP-ID] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file.ts:lineNumber
DESCRIPTION: Detailed explanation of the design/logging vulnerability
CODE:
```typescript
// Vulnerable code snippet
```
REMEDIATION: Step-by-step fix with secure code example
```
