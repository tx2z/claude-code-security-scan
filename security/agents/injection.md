---
description: "[Internal] Injection agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep
---

# Injection Security Agent

Scan for vulnerabilities related to:
- **A05** - Injection (SQL, NoSQL, OS Command, LDAP, XSS)

---

## 1. SQL Injection

### 1.1 Raw Queries

**Search:**
```
Grep: \.query\(|\.execute\(|\.raw\(|createQueryBuilder.*\$\{
Glob: **/*.service.ts, **/*.repository.ts
```

**Check for:**
- [ ] String concatenation in SQL queries
- [ ] Template literals with user input
- [ ] Raw queries without parameterization

**Vulnerable patterns:**
```typescript
// BAD: String concatenation
const users = await this.query(`SELECT * FROM users WHERE id = '${userId}'`);

// BAD: Template literal in QueryBuilder
queryBuilder.where(`user.email = '${email}'`);
```

**Secure patterns:**
```typescript
// GOOD: Parameterized query
const users = await this.query('SELECT * FROM users WHERE id = $1', [userId]);

// GOOD: Named parameters in QueryBuilder
queryBuilder.where('user.email = :email', { email });
```

### 1.2 TypeORM Specific

**Search:**
```
Grep: createQueryBuilder|\.find\(|\.findOne\(|\.where\(
```

**Check for:**
- [ ] User input in where clauses uses parameters
- [ ] No string interpolation in queries
- [ ] Complex queries use QueryBuilder with bindings

### 1.3 Prisma Specific

**Search:**
```
Grep: prisma\.|\.findMany\(|\.findUnique\(|\$queryRaw
```

**Check for:**
- [ ] $queryRaw uses parameterized queries
- [ ] No string concatenation in raw queries

---

## 2. NoSQL Injection

### 2.1 MongoDB Operators

**Search:**
```
Grep: \$where|\$regex|\$ne|\$gt|\$lt|\$in|\$or|\$and
Glob: **/*.service.ts, **/*.repository.ts
```

**Check for:**
- [ ] User input not directly passed to MongoDB operators
- [ ] Query operators validated before use

**Vulnerable pattern:**
```typescript
// BAD: User input as query object
const user = await this.userModel.findOne(req.body);

// BAD: $where with user input
await this.collection.find({ $where: userInput });
```

**Secure pattern:**
```typescript
// GOOD: Explicit field selection
const user = await this.userModel.findOne({ email: req.body.email });
```

### 2.2 JSON Body Injection

**Search:**
```
Grep: JSON\.parse|req\.body\[|body\[
```

**Check for:**
- [ ] JSON parsed from user input is validated
- [ ] Nested objects are type-checked with DTOs

---

## 3. Command Injection

### 3.1 Shell Commands

**Search:**
```
Grep: exec\(|execSync\(|spawn\(|spawnSync\(|child_process|shelljs
Glob: **/*.ts
```

**Check for:**
- [ ] User input not passed to shell commands
- [ ] If shell commands needed, use parameterized approach
- [ ] Whitelist allowed commands/arguments

**Vulnerable pattern:**
```typescript
// BAD: User input in shell command
exec(`ls ${userInput}`, callback);

// BAD: Command from user
exec(userProvidedCommand, callback);
```

**Secure pattern:**
```typescript
// GOOD: No user input, or strict validation
import { execFile } from 'child_process';
execFile('ls', ['-la', '/safe/path'], callback);
```

### 3.2 Dynamic Code Execution

**Search:**
```
Grep: eval\(|Function\(|new Function|setTimeout.*,.*\)|setInterval.*,.*\)
```

**Check for:**
- [ ] No eval() with user input
- [ ] No new Function() with user strings
- [ ] setTimeout/setInterval not used with string argument

**Flag as Critical:** Any eval() or new Function() with external data

---

## 4. Cross-Site Scripting (XSS)

### 4.1 Angular Templates

**Search:**
```
Glob: **/*.html, **/*.component.ts
Grep: \[innerHTML\]|\[innerHtml\]|bypassSecurityTrust|DomSanitizer
```

**Check for:**
- [ ] No [innerHTML] with unsanitized user input
- [ ] bypassSecurityTrust* only used when absolutely necessary
- [ ] DomSanitizer used correctly

**Vulnerable pattern:**
```html
<!-- BAD: User input directly in innerHTML -->
<div [innerHTML]="userComment"></div>
```

**Secure pattern:**
```html
<!-- GOOD: Use text binding (auto-escaped) -->
<div>{{ userComment }}</div>

<!-- GOOD: If HTML needed, sanitize first -->
<div [innerHTML]="sanitizedHtml"></div>
```

### 4.2 React/Vue Templates

**Search:**
```
Grep: dangerouslySetInnerHTML|v-html
```

**Flag any usage** and verify sanitization.

### 4.3 API Response Encoding

**Search:**
```
Grep: Content-Type.*text/html|res\.send\(|res\.write\(
```

**Check for:**
- [ ] API responses are JSON (not HTML)
- [ ] If HTML returned, properly encoded

---

## 5. Template Injection

### 5.1 Server-Side Template Injection

**Search:**
```
Grep: render\(|template\(|compile\(|handlebars|ejs|pug|mustache
```

**Check for:**
- [ ] User input not directly in templates
- [ ] Template engine auto-escapes by default

---

## 6. Path Traversal

### 6.1 File Operations

**Search:**
```
Grep: readFile|writeFile|fs\.|createReadStream|path\.join.*req|path\.resolve.*req
Glob: **/*.ts
```

**Check for:**
- [ ] User input not used directly in file paths
- [ ] Path validation (no ../ sequences)
- [ ] Whitelist of allowed directories

**Vulnerable pattern:**
```typescript
// BAD: User controls file path
const filePath = path.join('/uploads', req.query.filename);
const content = fs.readFileSync(filePath);
```

**Secure pattern:**
```typescript
// GOOD: Validate and sanitize path
const filename = path.basename(req.query.filename); // Remove path components
if (!ALLOWED_EXTENSIONS.includes(path.extname(filename))) {
  throw new BadRequestException('Invalid file type');
}
const filePath = path.join('/uploads', filename);
```

---

## 7. Input Validation Review

### 7.1 DTO Completeness

**Search:**
```
Glob: **/dto/*.ts
Grep: @IsString|@IsNumber|@IsEmail|@IsUUID|@MaxLength|@MinLength
```

**For each DTO field, verify:**
- [ ] Strings have @MaxLength (prevent DoS)
- [ ] Numbers have @Min/@Max where applicable
- [ ] Emails validated with @IsEmail
- [ ] UUIDs validated with @IsUUID
- [ ] Arrays have @ArrayMaxSize

**Vulnerable pattern:**
```typescript
// BAD: No length limit (potential DoS)
@IsString()
description: string;
```

**Secure pattern:**
```typescript
// GOOD: Length limited
@IsString()
@MaxLength(10000)
description: string;
```

### 7.2 Global Validation

**Search:**
```
Grep: ValidationPipe|useGlobalPipes
```

**Verify in main.ts:**
- [ ] ValidationPipe is globally applied
- [ ] whitelist: true
- [ ] forbidNonWhitelisted: true
- [ ] transform: true

---

## 8. Severity Classification

### Critical
- SQL injection with string concatenation
- Command injection (exec with user input)
- eval() with external data
- [innerHTML] with unsanitized user data

### High
- Missing input validation on endpoints
- NoSQL operator injection
- Path traversal in file operations
- Template injection

### Medium
- Missing @MaxLength on string fields
- Regex without bounds (ReDoS potential)
- JSON.parse without try-catch

### Low
- Missing @IsOptional() on optional fields
- Inconsistent validation across DTOs
- Non-critical fields without validation

---

## 9. Output Format

For each finding:

```
FINDING: [A05] Title
SEVERITY: Critical|High|Medium|Low
FILE: path/to/file.ts:lineNumber
DESCRIPTION: Detailed explanation of the injection vulnerability
CODE:
```typescript
// Vulnerable code snippet
```
REMEDIATION: Step-by-step fix with secure code example
```
