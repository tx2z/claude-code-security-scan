---
description: "[Internal] API-specific agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# API-Specific Security Agent

Scan for vulnerabilities related to:
- **API4** - Unrestricted Resource Consumption
- **API6** - Unrestricted Access to Sensitive Business Flows
- **API7** - Server-Side Request Forgery (SSRF)
- **API9** - Improper Inventory Management
- **API10** - Unsafe Consumption of APIs

---

## 1. Rate Limiting (API4)

### 1.1 Global Rate Limiting

**Search:**
```
Grep: ThrottlerModule|@Throttle|rateLimit|express-rate-limit
Glob: **/app.module.ts, **/main.ts
```

**Check for:**
- [ ] Global throttler configured
- [ ] Reasonable limits (100-1000 req/min typical)

**Required setup:**
```typescript
ThrottlerModule.forRoot([{
  ttl: 60000,  // 1 minute
  limit: 100,  // 100 requests per minute
}])
```

### 1.2 Endpoint-Specific Limits

**Search:**
```
Grep: @Throttle\(
Glob: **/*.controller.ts
```

**Check stricter limits on:**
- [ ] Login endpoint (5-10/min)
- [ ] Register endpoint (3-5/min)
- [ ] Password reset (3-5/min)
- [ ] OTP/verification (5/min)
- [ ] File uploads (10-20/min)

**Example:**
```typescript
// GOOD: Strict limit on auth endpoints
@Throttle({ default: { limit: 5, ttl: 60000 } })
@Post('login')
async login() { ... }
```

### 1.3 Resource Limits

**Search:**
```
Grep: @Query.*limit|take\(|limit\(|@Max\(|MaxLength
Glob: **/*.dto.ts, **/*.controller.ts
```

**Check for:**
- [ ] Pagination has max limit (e.g., 100 items)
- [ ] Query complexity limits
- [ ] No unbounded queries

**Vulnerable pattern:**
```typescript
// BAD: No pagination limit
@Get()
findAll(@Query('limit') limit?: number) {
  return this.service.find({ take: limit }); // Could be millions!
}
```

**Secure pattern:**
```typescript
// GOOD: Enforced max limit
@Get()
findAll(@Query('limit') @Max(100) limit: number = 20) {
  return this.service.find({ take: Math.min(limit, 100) });
}
```

---

## 2. File Upload Limits (API4)

### 2.1 Size Limits

**Search:**
```
Grep: multer|FileInterceptor|@UploadedFile|maxFileSize|fileSize|limits
Glob: **/*.controller.ts, **/main.ts
```

**Check for:**
- [ ] File size limits configured
- [ ] Reasonable limits for file type
- [ ] Limits enforced server-side

**Example:**
```typescript
@UseInterceptors(FileInterceptor('file', {
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB
}))
```

### 2.2 File Type Validation

**Check for:**
- [ ] MIME type validation
- [ ] File extension validation
- [ ] Magic bytes verification (for strict validation)

---

## 3. Business Logic Protection (API6)

### 3.1 Automation Protection

**Search:**
```
Grep: captcha|recaptcha|turnstile|hCaptcha
Glob: **/*.ts
```

**Check for CAPTCHA on:**
- [ ] Registration forms
- [ ] Contact forms
- [ ] Public submission forms
- [ ] Password reset

### 3.2 Race Conditions

**Search:**
```
Grep: transaction|@Transaction|BEGIN|COMMIT|ROLLBACK|FOR UPDATE
Glob: **/*.service.ts
```

**Check for race condition protection on:**
- [ ] Financial transactions
- [ ] Inventory/quantity updates
- [ ] Coupon/promo code redemption
- [ ] Limited availability items

**Vulnerable pattern:**
```typescript
// BAD: Race condition possible
async purchaseItem(itemId: string) {
  const item = await this.repo.findOne(itemId);
  if (item.quantity > 0) {
    item.quantity--;
    await this.repo.save(item);
  }
}
```

**Secure pattern:**
```typescript
// GOOD: Transaction with locking
async purchaseItem(itemId: string) {
  await this.dataSource.transaction(async (manager) => {
    const item = await manager.findOne(Item, {
      where: { id: itemId },
      lock: { mode: 'pessimistic_write' },
    });
    if (item.quantity > 0) {
      item.quantity--;
      await manager.save(item);
    }
  });
}
```

### 3.3 Idempotency

**Search:**
```
Grep: idempotency|idempotent|requestId|X-Idempotency-Key
```

**Check for idempotency keys on:**
- [ ] Payment processing
- [ ] Order creation
- [ ] Critical state changes

---

## 4. SSRF Prevention (API7)

### 4.1 URL Fetching

**Search:**
```
Grep: fetch\(|axios|http\.get|request\(|got\(|urllib|HttpService
Glob: **/*.ts
```

**For each URL fetch, check:**
- [ ] URL not from user input, OR
- [ ] URL validated against whitelist, OR
- [ ] Private IPs blocked

**Vulnerable pattern:**
```typescript
// BAD: User controls URL
@Get('fetch')
async fetchUrl(@Query('url') url: string) {
  return this.httpService.get(url); // SSRF!
}
```

**Secure pattern:**
```typescript
// GOOD: Whitelist validation
@Get('fetch')
async fetchUrl(@Query('url') url: string) {
  const parsed = new URL(url);

  // Block private IPs
  if (this.isPrivateIP(parsed.hostname)) {
    throw new BadRequestException('Invalid URL');
  }

  // Whitelist domains
  const allowedDomains = ['api.trusted.com', 'cdn.trusted.com'];
  if (!allowedDomains.includes(parsed.hostname)) {
    throw new BadRequestException('Domain not allowed');
  }

  return this.httpService.get(url);
}

private isPrivateIP(hostname: string): boolean {
  // Check for private IP ranges
  const privateRanges = [
    /^10\./,
    /^192\.168\./,
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
    /^127\./,
    /^169\.254\./,
    /^0\./,
    /localhost/i,
  ];
  return privateRanges.some(r => r.test(hostname));
}
```

### 4.2 File Protocol

**Check for:**
- [ ] No file:// protocol allowed
- [ ] No data: protocol allowed (if fetching)

---

## 5. API Inventory (API9)

### 5.1 Deprecated Endpoints

**Search:**
```
Grep: @deprecated|Deprecated|/v1/|/api/v1
Glob: **/*.controller.ts
```

**Check for:**
- [ ] Old API versions properly disabled
- [ ] Deprecated endpoints return 410 Gone
- [ ] Migration path documented

### 5.2 Undocumented Endpoints

**Compare routes in controllers vs Swagger documentation:**
- [ ] All endpoints documented
- [ ] Hidden endpoints intentionally unlisted
- [ ] No forgotten test endpoints

### 5.3 Internal/Debug Endpoints

**Search:**
```
Grep: /internal|/debug|/test|/admin|/metrics|/health
Glob: **/*.controller.ts, **/main.ts
```

**Check for:**
- [ ] Internal endpoints not exposed publicly
- [ ] Debug endpoints disabled in production
- [ ] Admin endpoints protected

**Flag:** Any exposed /debug or /internal endpoint

---

## 6. Third-Party API Security (API10)

### 6.1 API Key Management

**Search:**
```
Grep: apiKey|api_key|API_KEY|Bearer|authorization.*['"]
Glob: **/*.ts
```

**Check for:**
- [ ] Third-party API keys in environment (not code)
- [ ] Keys rotated periodically
- [ ] Minimum required permissions

### 6.2 Response Validation

**Search:**
```
Grep: axios\.get|httpService\.get|fetch\(
Glob: **/*.service.ts
```

**Check for:**
- [ ] External API responses validated
- [ ] Type checking on response data
- [ ] Error handling for malformed responses

**Vulnerable pattern:**
```typescript
// BAD: Trusting external data
const response = await axios.get(externalApi);
return response.data; // Could contain anything!
```

**Secure pattern:**
```typescript
// GOOD: Validate external data
const response = await axios.get(externalApi);
const validated = plainToInstance(ExternalDto, response.data);
const errors = await validate(validated);
if (errors.length > 0) {
  throw new Error('Invalid external API response');
}
return validated;
```

### 6.3 Timeout Configuration

**Search:**
```
Grep: timeout|setTimeout|deadline|axios\.create
```

**Check for:**
- [ ] Timeouts on external API calls
- [ ] Reasonable timeout values (5-30 seconds)
- [ ] Graceful handling of timeouts

### 6.4 Error Handling

**Check for:**
- [ ] Graceful degradation when third-party fails
- [ ] Circuit breaker pattern for unreliable APIs
- [ ] Retry logic with backoff

---

## 7. Request Size Limits (API4)

### 7.1 Body Size

**Search:**
```
Grep: bodyParser|json\(\)|urlencoded|limit.*mb|limit.*kb
Glob: **/main.ts
```

**Check for:**
- [ ] JSON body limit configured
- [ ] Form data limit configured
- [ ] Reasonable limits for use case

**Example:**
```typescript
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));
```

---

## 8. Severity Classification

### Critical
- SSRF with unrestricted URL fetching
- No rate limiting on auth endpoints
- Exposed debug/internal endpoints
- Third-party API keys in code

### High
- Missing pagination limits (unbounded queries)
- No file upload size limits
- Race conditions in financial ops
- Missing third-party response validation

### Medium
- Missing rate limiting on general endpoints
- Deprecated endpoints still active
- No request timeout on external calls
- Missing idempotency on critical ops

### Low
- Undocumented endpoints (if protected)
- Missing graceful degradation
- Suboptimal pagination defaults
- No circuit breaker pattern

---

## 9. Output Format

For each finding:

```
FINDING: [OWASP-ID] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file.ts:lineNumber
DESCRIPTION: Detailed explanation of the API vulnerability
CODE:
```typescript
// Vulnerable code snippet
```
REMEDIATION: Step-by-step fix with secure code example
```
