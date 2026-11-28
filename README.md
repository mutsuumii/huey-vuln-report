# Security audit: coleifer/huey

Date: 2026-11-28 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 17 issue(s): 12 critical, 1 high, 4 medium.

## Findings

### 1. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/tests/test_postgres.py` line 52

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
conn.execute('drop table if exists %s' % tbl)
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 2. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/tests/test_postgres.py` line 124

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
admin.execute('drop table if exists %s' % tbl)
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 3. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/tests/test_postgres.py` line 135

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
admin.execute('drop table if exists %s' % tbl)
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 4. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 910

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
conn.execute('pragma cache_size=%s' % (-1000 * self._cache_mb))
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 5. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 912

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
conn.execute('pragma synchronous=%s' % (2 if self._fsync else 0))
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 6. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 923

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
conn.execute('pragma journal_mode="%s"' % self._journal_mode)
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 7. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 985

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
curs.execute('delete from schedule where id in (%s)' %
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 8. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 1211

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
conn.execute('listen "%s"' % self.channel.replace('"', '""'))
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 9. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 1220

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
curs.execute('select pg_notify(%s, %s)', (self.channel, ''))
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 10. [CRITICAL] SQL injection via string formatting

**CWE-89** | `huey/storage.py` line 1327

SQL query built by string formatting. Attacker can inject arbitrary SQL.

```
curs.execute('delete from {} where queue = %s and key = %s '
```

**Fix:** Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id=%s', (val,))
---

### 11. [MEDIUM] Weak hash for security use

**CWE-328** | `huey/storage.py` line 1532

MD5/SHA-1 used for passwords or tokens. Both are broken for this purpose.

```
checksum = hashlib.md5(key).hexdigest()
```

**Fix:** Use bcrypt, scrypt, or argon2 for passwords. SHA-256+ for integrity checks.
---

### 12. [MEDIUM] Weak hash for security use

**CWE-328** | `huey/storage.py` line 1608

MD5/SHA-1 used for passwords or tokens. Both are broken for this purpose.

```
return os.path.join(self.counter_path, hashlib.md5(key).hexdigest())
```

**Fix:** Use bcrypt, scrypt, or argon2 for passwords. SHA-256+ for integrity checks.
---

### 13. [CRITICAL] Insecure deserialization

**CWE-502** | `huey/serializer.py` line 31

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
return pickle.loads(data)
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 14. [MEDIUM] Weak hash for security use

**CWE-328** | `huey/serializer.py` line 67

MD5/SHA-1 used for passwords or tokens. Both are broken for this purpose.

```
self._key = hashlib.sha1(self.salt + self.secret).digest()
```

**Fix:** Use bcrypt, scrypt, or argon2 for passwords. SHA-256+ for integrity checks.
---

### 15. [CRITICAL] Insecure deserialization

**CWE-502** | `huey/tests/test_api.py` line 1173

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
exc = pickle.loads(pickle.dumps(RateLimitExceeded('k', 12.5, False)))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 16. [HIGH] Hardcoded credentials

**CWE-798** | `huey/tests/test_api.py` line 2909

Credentials hardcoded in source. Anyone with repo access can extract them.

```
self.huey.serializer = SignedSerializer(secret='test secret')
```

**Fix:** Use os.environ.get('SECRET') or a secrets manager. Never commit credentials.
---

### 17. [MEDIUM] Weak hash for security use

**CWE-328** | `huey/tests/test_storage.py` line 697

MD5/SHA-1 used for passwords or tokens. Both are broken for this purpose.

```
checksum = hashlib.md5(key).hexdigest()
```

**Fix:** Use bcrypt, scrypt, or argon2 for passwords. SHA-256+ for integrity checks.
---
