---
description: "[Internal] Auth & access control agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# Auth & Access Control Security Agent

Scan for vulnerabilities related to:
- **A01** - Broken Access Control
- **A07** - Authentication Failures
- **API1** - Broken Object Level Authorization (BOLA)
- **API2** - Broken Authentication
- **API3** - Broken Object Property Level Authorization
- **API5** - Broken Function Level Authorization (BFLA)

---

## 1. Authentication Implementation (A07, API2)

### 1.1 Password Policies

**Search:**
```
Glob: **/dto/**password*.ts, **/validation/**password*.ts, **/shared*/**password*.ts
Grep: MinLength|MaxLength|Matches|PASSWORD
```

**Check for:**
- [ ] Minimum length >= 8 characters
- [ ] Maximum length enforced (prevent DoS)
- [ ] Complexity requirements (upper, lower, number, special char)
- [ ] Password regex validation

**Vulnerable pattern:**
```typescript
// BAD: No complexity requirements
@MinLength(4)
password: string;
```

**Secure pattern:**
```typescript
// GOOD: Strong password policy
@MinLength(8)
@MaxLength(128)
@Matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])/)
password: string;
```

### 1.2 JWT Configuration

**Search:**
```
Glob: **/*.module.ts, **/auth/**/*.ts, **/config/**jwt*.ts
Grep: JwtModule|signOptions|expiresIn|secret|JWT_SECRET
```

**Check for:**
- [ ] Token expiration configured (access: 15-60min, refresh: 1-7 days)
- [ ] Secret from environment variable (not hardcoded)
- [ ] Secret strength >= 256 bits
- [ ] Algorithm explicitly specified (not 'none')
- [ ] Refresh token mechanism exists

**Vulnerable patterns:**
```typescript
// BAD: Long expiration
JwtModule.register({ signOptions: { expiresIn: '30d' } })

// BAD: Hardcoded secret
JwtModule.register({ secret: 'my-secret-key' })

// BAD: Weak secret
JWT_SECRET=password123
```

### 1.3 Token Storage (Frontend)

**Search:**
```
Glob: **/services/auth*.ts, **/interceptors/*.ts
Grep: localStorage|sessionStorage|setItem.*token|getItem.*token
```

**Check for:**
- [ ] Token storage location (localStorage = XSS vulnerable)
- [ ] Token cleared on logout
- [ ] Refresh token rotation

**Flag:** Using localStorage for tokens (Medium severity)
**Recommend:** HttpOnly cookies for sensitive tokens

### 1.4 Session Management

**Search:**
```
Grep: session|regenerate|invalidate|logout
```

**Check for:**
- [ ] Session regeneration after login
- [ ] Session invalidation on logout
- [ ] Session timeout configured

---

## 2. Access Control (A01, API1, API3, API5)

### 2.1 Public Endpoints

**Search:**
```
Grep: @Public\(\)|IS_PUBLIC_KEY|isPublic
```

**For each @Public() endpoint, verify:**
- [ ] Endpoint should genuinely be public
- [ ] No sensitive data exposed
- [ ] Document reason for public access

**Flag:** Auth endpoints missing @Public() or protected endpoints marked @Public()

### 2.2 Role-Based Access Control

**Search:**
```
Glob: **/*guard*.ts, **/decorators/*.ts
Grep: @Roles|@RequireRoles|RolesGuard|canActivate.*role
```

**Check for:**
- [ ] RolesGuard registered globally or per-route
- [ ] All admin endpoints have @Roles(ADMIN)
- [ ] Role hierarchy properly implemented

**Vulnerable pattern:**
```typescript
// BAD: Admin endpoint without role guard
@Delete(':id')
deleteUser(@Param('id') id: string) { ... }
```

**Secure pattern:**
```typescript
// GOOD: Protected with role guard
@Delete(':id')
@Roles(UserRole.ADMIN)
deleteUser(@Param('id') id: string) { ... }
```

### 2.3 IDOR Vulnerabilities (API1)

**Search:**
```
Glob: **/*.controller.ts
Grep: @Param\(['"]id['"]\)|findOne|findById|update|delete
```

**For each endpoint with ID parameter, check:**
- [ ] Ownership verification before access
- [ ] User can only access their own resources
- [ ] Admin bypass is intentional

**Vulnerable pattern:**
```typescript
// BAD: No ownership check (IDOR vulnerability)
@Get(':id')
findOne(@Param('id') id: string) {
  return this.service.findById(id);
}
```

**Secure pattern:**
```typescript
// GOOD: Ownership verification
@Get(':id')
findOne(@Param('id') id: string, @CurrentUser() user: User) {
  const resource = await this.service.findById(id);
  if (resource.userId !== user.id && user.role !== 'ADMIN') {
    throw new ForbiddenException();
  }
  return resource;
}
```

### 2.4 Mass Assignment (API3)

**Search:**
```
Glob: **/dto/*.dto.ts
Grep: ValidationPipe|whitelist|forbidNonWhitelisted
```

**Check for:**
- [ ] ValidationPipe with `whitelist: true`
- [ ] `forbidNonWhitelisted: true` enabled
- [ ] DTOs have explicit fields (not `any` or generic)
- [ ] Sensitive fields excluded from update DTOs (role, id, etc.)

**Vulnerable pattern:**
```typescript
// BAD: Accepts any fields
@Patch(':id')
update(@Body() body: any) { ... }
```

**Secure pattern:**
```typescript
// GOOD: Whitelist enabled, explicit DTO
app.useGlobalPipes(new ValidationPipe({
  whitelist: true,
  forbidNonWhitelisted: true,
}));

// DTO with explicit fields only
export class UpdateUserDto {
  @IsOptional()
  @IsString()
  firstName?: string;
  // role field intentionally excluded
}
```

### 2.5 Function-Level Authorization (API5)

**Search:**
```
Grep: @Post|@Put|@Patch|@Delete
```

**For each state-changing endpoint:**
- [ ] Has authentication guard
- [ ] Has appropriate role/permission guard
- [ ] Admin functions separated from user functions

---

## 3. Severity Classification

### Critical
- Missing authentication on sensitive endpoints
- Hardcoded JWT secrets
- No token expiration
- Direct object access without any authorization

### High
- Missing ownership checks (IDOR)
- Admin functions without role guards
- Weak password policies (< 8 chars, no complexity)
- JWT secret < 256 bits

### Medium
- Token stored in localStorage
- Missing rate limiting on auth endpoints
- Session timeout too long (> 8 hours)
- Verbose auth error messages

### Low
- Missing @Public() documentation
- No password history enforcement
- No MFA available

---

## 4. Output Format

For each finding:

```
FINDING: [OWASP-ID] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file.ts:lineNumber
DESCRIPTION: Detailed explanation of the vulnerability
CODE:
```typescript
// Vulnerable code snippet
```
REMEDIATION: Step-by-step fix instructions
```
