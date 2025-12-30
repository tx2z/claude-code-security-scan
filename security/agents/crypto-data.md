---
description: "[Internal] Crypto & data protection agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# Crypto & Data Protection Agent

Scan for vulnerabilities related to:
- **A04** - Cryptographic Failures
- **A08** - Data Integrity Failures

---

## 1. Password Hashing (A04)

### 1.1 Hashing Algorithm

**Search:**
```
Grep: bcrypt|argon2|scrypt|pbkdf2|md5|sha1|sha256|crypto\.createHash
Glob: **/*.ts
```

**Classification:**
- **GOOD:** bcrypt, argon2id, scrypt, pbkdf2
- **BAD:** MD5, SHA1, SHA256 (without proper KDF)

**Vulnerable patterns:**
```typescript
// BAD: Weak hash for passwords
const hash = crypto.createHash('md5').update(password).digest('hex');
const hash = crypto.createHash('sha1').update(password).digest('hex');
const hash = crypto.createHash('sha256').update(password).digest('hex');
```

**Secure pattern:**
```typescript
// GOOD: bcrypt with proper rounds
import * as bcrypt from 'bcrypt';
const hash = await bcrypt.hash(password, 12);
```

### 1.2 Bcrypt Configuration

**Search:**
```
Grep: bcrypt\.hash|genSalt\(|saltRounds|SALT_ROUNDS
```

**Check for:**
- [ ] Salt rounds >= 10 (recommend 12)
- [ ] Consistent salt rounds across codebase

**Vulnerable pattern:**
```typescript
// BAD: Low salt rounds
const hash = await bcrypt.hash(password, 4);
```

### 1.3 Plaintext Storage

**Search:**
```
Grep: password.*=.*req\.|\.password\s*=|user\.password\s*=
Glob: **/*.service.ts
```

**Check for:**
- [ ] Password never stored directly
- [ ] Only hash stored in database

---

## 2. Encryption (A04)

### 2.1 Encryption Algorithms

**Search:**
```
Grep: AES|DES|3DES|Blowfish|RC4|createCipheriv|crypto\.(encrypt|cipher)
```

**Classification:**
- **GOOD:** AES-256-GCM, AES-256-CBC (with HMAC), ChaCha20-Poly1305
- **BAD:** DES, 3DES, RC4, ECB mode, AES without authentication

**Vulnerable patterns:**
```typescript
// BAD: Weak algorithms
crypto.createCipher('des', key);
crypto.createCipheriv('aes-128-ecb', key, '');

// BAD: No authentication (CBC without HMAC)
crypto.createCipheriv('aes-256-cbc', key, iv);
```

**Secure pattern:**
```typescript
// GOOD: AES-GCM (authenticated encryption)
crypto.createCipheriv('aes-256-gcm', key, iv);
```

### 2.2 Key Management

**Search:**
```
Grep: createCipheriv.*['"][A-Za-z0-9+/=]{16,}['"]|Buffer\.from\(['"][A-Za-z0-9]
Glob: **/*.ts
```

**Check for:**
- [ ] No hardcoded encryption keys
- [ ] Keys from environment/secrets manager
- [ ] Key rotation mechanism exists

**Flag as Critical:** Any hardcoded encryption key

### 2.3 IV/Nonce Usage

**Search:**
```
Grep: createCipheriv|iv\s*=|nonce\s*=|randomBytes
```

**Check for:**
- [ ] IV/nonce is randomly generated for each encryption
- [ ] IV is stored/transmitted with ciphertext
- [ ] Never reuse IV with same key

**Vulnerable pattern:**
```typescript
// BAD: Static IV
const iv = Buffer.from('1234567890123456');
crypto.createCipheriv('aes-256-gcm', key, iv);
```

**Secure pattern:**
```typescript
// GOOD: Random IV each time
const iv = crypto.randomBytes(16);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
```

---

## 3. Sensitive Data Exposure (A04)

### 3.1 Logging

**Search:**
```
Grep: console\.log|logger\.(log|info|debug|warn|error)|\.log\(
Glob: **/*.ts
```

**Check logs for:**
- [ ] No passwords logged
- [ ] No tokens/secrets logged
- [ ] No credit card numbers
- [ ] No SSN/personal identifiers

**Vulnerable pattern:**
```typescript
// BAD: Logging sensitive data
console.log('User login:', { email, password });
this.logger.debug(`Token: ${accessToken}`);
```

### 3.2 Entity Exclusion

**Search:**
```
Glob: **/entities/*.ts, **/models/*.ts
Grep: @Exclude|@Expose|class-transformer
```

**Check that these fields have @Exclude():**
- [ ] passwordHash
- [ ] password
- [ ] refreshToken
- [ ] passwordResetToken
- [ ] apiKey
- [ ] secret

**Vulnerable pattern:**
```typescript
// BAD: No exclusion
@Entity()
export class User {
  @Column()
  passwordHash: string;
}
```

**Secure pattern:**
```typescript
// GOOD: Excluded from serialization
@Entity()
export class User {
  @Column()
  @Exclude()
  passwordHash: string;
}
```

### 3.3 API Responses

**Search:**
```
Glob: **/dto/*response*.dto.ts, **/dto/*output*.dto.ts
```

**Verify:**
- [ ] Response DTOs don't expose sensitive fields
- [ ] Passwords never in responses
- [ ] Internal IDs properly handled

### 3.4 URL Parameters

**Search:**
```
Grep: @Query\(|@Param\(|req\.query|req\.params
```

**Check for sensitive data in URLs:**
- [ ] No tokens in query parameters
- [ ] No passwords in URLs
- [ ] No sensitive identifiers exposed

**Flag:** Tokens or secrets in URL (logged in browser history, server logs)

---

## 4. JWT Security (A04)

### 4.1 Secret Strength

**Search:**
```
Grep: JWT_SECRET|JWT_REFRESH_SECRET|jwtSecret|secret.*jwt
Glob: **/.env*, **/config/*.ts
```

**Check for:**
- [ ] Secret >= 256 bits (32+ characters of random data)
- [ ] Different secrets for access and refresh tokens
- [ ] Secrets from environment (not hardcoded)

### 4.2 Algorithm Configuration

**Search:**
```
Grep: algorithm.*HS256|RS256|ES256|signOptions|verifyOptions
```

**Check for:**
- [ ] Algorithm explicitly specified
- [ ] No 'none' algorithm allowed
- [ ] RS256/ES256 for distributed systems (shared verification)

---

## 5. Data Integrity (A08)

### 5.1 Signature Verification

**Search:**
```
Grep: verify\(|validateSignature|checksum|hmac|createHmac
```

**Check for:**
- [ ] Critical data is signed
- [ ] Signatures verified before use
- [ ] Webhooks verify signatures

### 5.2 Deserialization

**Search:**
```
Grep: JSON\.parse|deserialize|unserialize|pickle|yaml\.load
```

**Check for:**
- [ ] Deserialized data is validated
- [ ] Type checking after deserialization
- [ ] No arbitrary code execution from deserialization

### 5.3 Client-Side Trust

**Search:**
```
Grep: req\.body\.role|req\.body\.isAdmin|body\.price|body\.amount
```

**Check for:**
- [ ] Server doesn't trust client-sent roles/permissions
- [ ] Prices/amounts validated server-side
- [ ] Critical business logic on server

**Vulnerable pattern:**
```typescript
// BAD: Trusting client-sent role
const user = await this.userRepo.create({
  ...createUserDto,
  role: createUserDto.role, // Client can set admin!
});
```

---

## 6. TLS/HTTPS (A04)

### 6.1 HTTP Usage

**Search:**
```
Grep: http://|HTTP:|port\s*:\s*80[^0-9]
Glob: **/*.ts, **/.env*
```

**Check for:**
- [ ] All external URLs use HTTPS
- [ ] API endpoints use HTTPS in production
- [ ] No mixed content

### 6.2 Certificate Validation

**Search:**
```
Grep: rejectUnauthorized.*false|NODE_TLS_REJECT_UNAUTHORIZED|agent.*rejectUnauthorized
```

**Flag as Critical:** Disabled TLS verification

---

## 7. Severity Classification

### Critical
- Passwords stored in plaintext
- Hardcoded encryption keys
- MD5/SHA1 for password hashing
- Disabled TLS verification
- Hardcoded JWT secrets

### High
- Sensitive data in logs
- Missing @Exclude() on password fields
- Weak encryption (DES, 3DES, ECB mode)
- JWT secret < 256 bits

### Medium
- Bcrypt rounds < 10
- Sensitive data in URL parameters
- Static IV in encryption
- Missing signature verification on webhooks

### Low
- SHA256 without proper KDF (for non-password use)
- Unnecessary sensitive data in responses
- Missing HTTPS redirect

---

## 8. Output Format

For each finding:

```
FINDING: [OWASP-ID] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file.ts:lineNumber
DESCRIPTION: Detailed explanation of the cryptographic/data vulnerability
CODE:
```typescript
// Vulnerable code snippet
```
REMEDIATION: Step-by-step fix with secure code example
```
