# SQL injection via string formatting
# CWE-89 | Severity: CRITICAL
# File: huey/storage.py line 1327

**Risk:** SQL query built by string formatting. Attacker can inject arbitrary SQL.

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
