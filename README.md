
# SDLC Security Demo Project (Flask)

Демонстраційний проєкт до практичної роботи **«Інтеграція безпеки в SDLC»**:
впровадження вимог безпеки, моделі загроз, статичного (SAST) та динамічного
(DAST) тестування в цикл розробки.

## Швидкий старт (локально)

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export FLASK_APP=src/app.py
export SECRET_KEY=dev-please-change-me
python src/db.py  # ініціалізація БД
flask run  # або: python src/app.py
```

Відкрийте: http://127.0.0.1:5000

## Структура
- `src/` — вихідний код Flask-застосунку.
- `docs/` — вимоги безпеки, модель загроз (STRIDE), реєстр ризиків, процеси SAST/DAST, підсумковий аудит, звіти сканувань (`docs/reports/`).
- `tools/dast_check.py` — локальний DAST-скрипт (reflected XSS, SQLi, захисні заголовки, cookie, лок-аут).
- `.semgrep.yml` — власний набір SAST-правил (SQLi, debug-режим, хардкод секретів, порівняння пароля у відкритому вигляді).
- `.github/workflows/` — CI з **SAST** (Semgrep, Bandit, pip-audit) і **DAST** (OWASP ZAP baseline).
- `Dockerfile`, `docker-compose.yml` — контейнеризація.
- `Makefile` — команди для локального запуску сканувань.

## Історія виправлень
Початкова версія застосунку містила навмисно внесені вразливості (SQLi, XSS,
зберігання паролів у відкритому вигляді, хардкод секрету, `debug=True`) —
використані як відправна точка для відпрацювання SDLC-процесу безпеки.
Усі вони знайдені інструментами (Semgrep/Bandit/pip-audit/DAST-скрипт) і усунені;
хід робіт — у `docs/threat-model.md`, `docs/risk-register.csv` та `docs/audit-report.md`.
