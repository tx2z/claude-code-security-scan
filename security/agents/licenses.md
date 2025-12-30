---
description: "[Internal] License compliance agent - use /security-scan instead"
disable-model-invocation: true
allowed-tools: Read, Glob, Grep, Bash(npm:*), Bash(pnpm:*)
---

# License Compliance Agent

Check for problematic or incompatible licenses in project dependencies.

**Language Agnostic** - Works with npm, pip, gem, cargo, etc.

---

## 1. License Categories

### 1.1 Permissive (Generally Safe)

These licenses allow commercial use with minimal restrictions:
- MIT
- Apache-2.0
- BSD-2-Clause
- BSD-3-Clause
- ISC
- Unlicense
- CC0-1.0
- 0BSD

### 1.2 Copyleft (Requires Attention)

These may require source code disclosure:

**Strong Copyleft (High Risk for commercial):**
- GPL-2.0
- GPL-3.0
- AGPL-3.0 (Most restrictive - network use triggers)
- SSPL (MongoDB - problematic for SaaS)

**Weak Copyleft (Lower Risk):**
- LGPL-2.1
- LGPL-3.0
- MPL-2.0
- EPL-1.0
- EPL-2.0

### 1.3 Problematic/Restrictive

- BUSL (Business Source License)
- Commons Clause
- Elastic License
- Custom/Proprietary
- No License (defaults to all rights reserved!)

---

## 2. Detection by Ecosystem

### 2.1 Node.js (npm/pnpm/yarn)

**Check package.json:**
```
Glob: **/package.json
```

**Look for license field and dependencies.**

**Run license checker (if available):**
```bash
npx license-checker --summary
npx license-checker --unknown --onlyAllow "MIT;Apache-2.0;BSD-2-Clause;BSD-3-Clause;ISC"
```

### 2.2 Python (pip)

**Check requirements.txt / pyproject.toml:**
```
Glob: **/requirements*.txt
Glob: **/pyproject.toml
Glob: **/setup.py
```

### 2.3 Ruby (gem)

**Check Gemfile:**
```
Glob: **/Gemfile
Glob: **/*.gemspec
```

### 2.4 Rust (cargo)

**Check Cargo.toml:**
```
Glob: **/Cargo.toml
```

### 2.5 Go

**Check go.mod:**
```
Glob: **/go.mod
```

### 2.6 Java/Kotlin (Maven/Gradle)

**Check build files:**
```
Glob: **/pom.xml
Glob: **/build.gradle
Glob: **/build.gradle.kts
```

---

## 3. License Detection Patterns

### 3.1 Direct License References

**Search in package files:**
```
Grep: "license"\s*:\s*"([^"]+)"
Grep: license\s*=\s*['"]([^'"]+)['"]
```

### 3.2 LICENSE Files

**Check for license files:**
```
Glob: **/LICENSE*
Glob: **/LICENCE*
Glob: **/COPYING*
```

**Parse content to identify license type.**

---

## 4. Specific Checks

### 4.1 AGPL Detection (Critical for SaaS)

**Search:**
```
Grep: AGPL|Affero
```

**AGPL requires source disclosure even for network use (SaaS).**

### 4.2 GPL Detection

**Search:**
```
Grep: GPL-[23]\.0|GNU General Public License
```

**Check if it's a dependency or dev dependency.**

### 4.3 No License / Unknown

**Flag packages without explicit license:**
```
Grep: "license"\s*:\s*"(UNLICENSED|SEE LICENSE|NONE|)"
```

**No license = all rights reserved = cannot legally use.**

### 4.4 Multiple Licenses (OR)

**Some packages offer choice:**
```
Grep: "license"\s*:\s*"\(MIT OR Apache-2\.0\)"
```

**This is fine - choose the permissive option.**

---

## 5. Context Matters

### 5.1 Production vs Dev Dependencies

**Check devDependencies separately:**
- Dev dependencies (testing, building) have lower risk
- Production dependencies are more critical

### 5.2 Direct vs Transitive

**Direct dependencies:**
- You chose to use them
- More scrutiny needed

**Transitive dependencies:**
- Pulled in automatically
- May need to find alternatives if problematic

### 5.3 Project Type

**Open Source Project:**
- GPL is fine (if your project is also GPL)
- AGPL still needs consideration

**Commercial/Proprietary:**
- Avoid GPL/AGPL
- LGPL may be acceptable (check linking)

**SaaS:**
- AGPL is critical risk
- SSPL is critical risk

---

## 6. Severity Classification

### Critical
- AGPL-3.0 in production dependencies (for commercial/SaaS)
- SSPL in production dependencies
- No license on production dependency
- Custom restrictive license

### High
- GPL-3.0 in production dependencies (commercial project)
- GPL-2.0 in production dependencies (commercial project)
- BUSL/Elastic License
- Unknown license

### Medium
- LGPL in production (may need to check linking)
- GPL in dev dependencies only
- Copyleft in transitive dependencies

### Low
- Multiple permissive licenses (just document choice)
- Deprecated license identifiers
- Missing license in dev-only tooling

---

## 7. Output Format

For each finding:

```
FINDING: [LICENSE] Title
SEVERITY: Critical|High|Medium|Low
PACKAGE: package-name@version
LICENSE: LICENSE-ID
FILE: package.json (or equivalent)
DEPENDENCY_TYPE: production|development|transitive
DESCRIPTION: Why this license is flagged
RISK: What could happen if used improperly
REMEDIATION:
1. Evaluate if license is compatible with your project
2. Consider alternative packages with permissive licenses
3. If keeping, ensure compliance (attribution, source disclosure, etc.)
4. Document license acceptance decision
```

---

## 8. Compliance Checklist

For each flagged license, verify:

- [ ] Is this a production or dev dependency?
- [ ] Is it a direct or transitive dependency?
- [ ] What does the license require? (attribution, source disclosure, etc.)
- [ ] Is there a permissive alternative?
- [ ] Has legal reviewed and approved?
- [ ] Is proper attribution in place?
