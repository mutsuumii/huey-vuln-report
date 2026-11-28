# SQL injection via string formatting
# CWE-89 | Severity: CRITICAL
# File: huey/tests/test_postgres.py line 135

**Risk:** SQL query built by string formatting. Attacker can inject arbitrary SQL.

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
