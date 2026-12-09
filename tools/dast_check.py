"""
Легкий локальний DAST-скрипт для демонстрації.

У середовищі виконання немає Docker і немає мережі для завантаження
OWASP ZAP, тому для практичної частини написав власний HTTP-клієнт на
стандартній бібліотеці (urllib), який повторює ключові перевірки ZAP
baseline-скану: reflected XSS, SQL-ін'єкцію через параметр, безпечні
заголовки відповіді та атрибути сесійної cookie. CI-конвеєр
(.github/workflows/dast.yml) окремо запускає справжній ZAP baseline
на GitHub-раннері, де мережа й Docker доступні.
"""
import json
import urllib.request
import urllib.error
import urllib.parse

BASE = "http://127.0.0.1:5000"


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    with urllib.request.urlopen(req) as resp:
        return resp.status, dict(resp.getheaders()), resp.read().decode("utf-8", "replace")


def check_xss():
    payload = "<script>alert(1)</script>"
    status, _, body = get("/echo?" + urllib.parse.urlencode({"msg": payload}))
    reflected_raw = payload in body
    return {
        "check": "Reflected XSS /echo",
        "payload": payload,
        "status": status,
        "vulnerable": reflected_raw,
        "detail": "payload escaped" if not reflected_raw else "payload reflected unescaped",
    }


def check_sqli():
    payload = "' OR '1'='1"
    status, _, body = get("/search?" + urllib.parse.urlencode({"q": payload}))
    status2, _, body2 = get("/search?" + urllib.parse.urlencode({"q": "zzz_no_such_match"}))
    exploited = "Welcome" in body and "Welcome" not in body2
    return {
        "check": "SQL injection /search",
        "payload": payload,
        "status": status,
        "vulnerable": exploited,
        "detail": "parametrized query - payload treated as literal string" if not exploited else "unexpected rows returned",
    }


def check_security_headers():
    status, headers, _ = get("/")
    missing = []
    for h in ["X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"]:
        if h not in headers:
            missing.append(h)
    return {
        "check": "Security response headers",
        "status": status,
        "missing": missing,
        "severity": "medium" if missing else "info",
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def check_session_cookie():
    opener = urllib.request.build_opener(NoRedirect)
    # зробимо POST логін, щоб отримати Set-Cookie з 302-відповіді (без переходу за редіректом)
    data = urllib.parse.urlencode({"username": "alice", "password": "alice123"}).encode()
    req = urllib.request.Request(BASE + "/login", data=data, method="POST")
    try:
        resp = opener.open(req)
    except urllib.error.HTTPError as e:
        resp = e
    set_cookie = resp.headers.get("Set-Cookie") or ""
    return {
        "check": "Session cookie flags",
        "set_cookie_header": set_cookie,
        "httponly": "HttpOnly" in set_cookie,
        "samesite": "SameSite" in set_cookie,
    }


def check_lockout():
    results = []
    for i in range(6):
        data = urllib.parse.urlencode({"username": "bob", "password": "wrong"}).encode()
        req = urllib.request.Request(BASE + "/login", data=data, method="POST")
        with urllib.request.urlopen(req) as resp:
            body = resp.read().decode()
        results.append("заблоковано" in body)
    return {
        "check": "Account lockout after repeated failed logins",
        "locked_on_attempt": results.index(True) + 1 if True in results else None,
        "triggered": True in results,
    }


def main():
    report = [
        check_xss(),
        check_sqli(),
        check_security_headers(),
        check_session_cookie(),
        check_lockout(),
    ]
    print(json.dumps(report, ensure_ascii=False, indent=2))
    with open("reports/dast_local_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
