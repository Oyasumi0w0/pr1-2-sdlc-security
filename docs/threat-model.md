
# Модель загроз (STRIDE)

## Контекст
Публічний Flask вебдодаток, SQLite, мінімальна аутентифікація.

## STRIDE-матриця (коротко)
- **S**poofing: підробка облікових даних, сесійні cookie без флагів.
- **T**ampering: SQLi для модифікації даних.
- **R**epudiation: недостатній аудит логінів.
- **I**nformation Disclosure: XSS для крадіжки cookie; витік конфігів.
- **D**enial of Service: зловмисні запити до /search.
- **E**levation of Privilege: слабкі ролі/перевірки доступу.

## 3 сценарії атак
1) **SQL Injection у /search**  
   - Вектор: параметр `q` прямо в SQL.  
   - Виявлення: SAST (Semgrep/Bandit), DAST (ZAP SQLi), мануальні тести.  
   - Пом'якшення: параметризовані запити.

2) **Reflected XSS у /echo**  
   - Вектор: параметр `msg` повертається як HTML без екранування.  
   - Виявлення: ZAP, браузерні індикатори.  
   - Пом'якшення: escaping, CSP, валідатори.

3) **Слабка автентифікація /login**  
   - Вектор: паролі в БД у відкритому вигляді, відсутнє rate limiting.  
   - Виявлення: SAST, пентест-чекліст; лог-аналіз.  
   - Пом'якшення: хешування (PBKDF2/Argon2), lockout, 2FA (опційно).

## Виявлені ризики/знахідки
- [x] R1 SQLi: підтверджено Semgrep (власне правило `sql-injection-fstring`, `docs/reports/semgrep_before.txt`) і Bandit (`B608`, `docs/reports/bandit_before.txt`).
- [x] R2 XSS: підтверджено — `/echo` повертає параметр `msg` без екранування (ручна перевірка + заплановано у DAST-кроці).
- [x] R3 Weak auth: підтверджено Semgrep (`plaintext-password-compare`) — пароль порівнюється у відкритому вигляді, локаут відсутній.
- [x] R4 Dependency vulns: підтверджено `pip-audit` — `flask==3.0.3` має відому вразливість `PYSEC-2026-2151` (`docs/reports/pip_audit_before.txt`).
