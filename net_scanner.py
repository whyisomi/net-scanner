#!/usr/bin/env python3
"""NetScanner — лёгкий сетевой сканер безопасности на стандартной библиотеке Python.

Используйте только на системах, на которые у вас есть разрешение.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import http.client
import json
import socket
import ssl
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 9000, 9200, 27017,
]
SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    9000: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}
RISKY_PORTS = {
    21: ("FTP без шифрования", "Используйте SFTP/FTPS, отключите FTP при возможности."),
    23: ("Telnet без шифрования", "Отключите Telnet, используйте SSH."),
    445: ("SMB открыт наружу", "Не публикуйте SMB в интернет, ограничьте firewall."),
    3306: ("База данных MySQL доступна по сети", "Закройте порт наружу, разрешите только доверенным хостам."),
    3389: ("RDP доступен по сети", "Закройте RDP наружу или поместите за VPN/NLA."),
    5432: ("База данных PostgreSQL доступна по сети", "Ограничьте порт только доверенными хостами."),
    6379: ("Redis доступен по сети", "Включите authentication/ACL и сетевой фильтр."),
    9200: ("Elasticsearch доступен по сети", "Не публикуйте API БД без аутентификации и TLS."),
    2375: ("Docker API без TLS", "Никогда не публикуйте Docker API наружу без TLS/auth."),
    27017: ("MongoDB доступна по сети", "Включите auth и ограничьте сетевой доступ."),
}
DEDUCTIONS = {"high": 15, "medium": 8, "low": 3, "info": 0}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    recommendation: str


@dataclass
class PortResult:
    port: int
    service: str
    banner: str


@dataclass
class ScanResult:
    target: str
    host: str
    ip: str
    scheme: str | None
    started_at: str
    duration_sec: float
    open_ports: list[PortResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    web: dict = field(default_factory=dict)
    tls: dict = field(default_factory=dict)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(DEDUCTIONS.get(f.severity, 0) for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"


def parse_ports(spec: str | None) -> list[int]:
    if not spec or spec == "common":
        return list(COMMON_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid:
        raise ValueError(f"Недопустимые порты: {invalid}")
    return sorted(ports)


def parse_target(raw: str) -> tuple[str, str | None, int | None]:
    """Вернуть (хост, схема|None, явный порт|None)."""
    raw = raw.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        if not parsed.hostname:
            raise ValueError(f"Не удалось извлечь хост из '{raw}'")
        return parsed.hostname, parsed.scheme.lower(), parsed.port
    host, port = raw, None
    if raw.count(":") == 1:
        host, port_s = raw.rsplit(":", 1)
        if port_s.isdigit():
            port = int(port_s)
    return host.strip().strip("/"), None, port


async def _probe(ip: str, port: int, host: str, timeout: float, sem: asyncio.Semaphore):
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout)
        except Exception:
            return None
        banner = ""
        try:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 2.0))
            if data:
                banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0][:200]
        except Exception:
            pass
        finally:
            writer.close()
        return PortResult(port=port, service=SERVICE_NAMES.get(port, "unknown"), banner=banner)


async def scan_ports(ip: str, host: str, ports: list[int], timeout: float, concurrency: int):
    sem = asyncio.Semaphore(max(1, concurrency))
    results = await asyncio.gather(*(_probe(ip, p, host, timeout, sem) for p in ports))
    return [r for r in results if r is not None]


def fetch_http(host: str, port: int, use_tls: bool, timeout: float) -> dict:
    conn_cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
    kwargs = {"timeout": timeout}
    if use_tls:
        kwargs["context"] = ssl._create_unverified_context()  # цель — инспекция, не доверенное подключение
    conn = conn_cls(host, port, **kwargs)
    try:
        conn.request("GET", "/", headers={"User-Agent": "NetScanner/1.0"})
        resp = conn.getresponse()
        resp.read(16384)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return {"status": resp.status, "reason": resp.reason, "headers": headers,
                "set_cookie": resp.getheader("Set-Cookie") or ""}
    finally:
        conn.close()


def _decode_cert_dict(host: str, port: int, timeout: float) -> tuple[dict, str, bool]:
    """Пробуем верифицированный контекст; при ошибке достаём сертификат отдельно."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert(), ssock.version() or "", True
    except Exception:
        ctx = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                version, der = ssock.version() or "", ssock.getpeercert(binary_form=True)
        cert: dict = {}
        if der:
            with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as tmp:
                tmp.write(der)
                path = tmp.name
            try:
                cert = ssl._ssl._test_decode_cert(path)  # stdlib fallback
            finally:
                Path(path).unlink(missing_ok=True)
        return cert, version, False


def check_tls(host: str, port: int, timeout: float) -> dict:
    cert, version, verified = _decode_cert_dict(host, port, timeout)
    info: dict = {"version": version, "verified": verified, "cert": {}}
    if cert:
        info["cert"] = {
            "subject": str(cert.get("subject")),
            "issuer": str(cert.get("issuer")),
            "not_after": cert.get("notAfter", ""),
        }
    return info


def _cert_days_left(not_after: str) -> float | None:
    try:
        normalized = " ".join(not_after.split())
        dt = datetime.strptime(normalized, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (dt - datetime.now(timezone.utc)).total_seconds() / 86400
    except Exception:
        return None


def analyse_web(web: dict, tls: dict | None) -> list[Finding]:
    findings: list[Finding] = []
    headers = web.get("headers", {})
    required = {
        "strict-transport-security": ("HSTS отсутствует", "Добавьте Strict-Transport-Security для HTTPS."),
        "content-security-policy": ("CSP отсутствует", "Задайте Content-Security-Policy."),
        "x-frame-options": ("X-Frame-Options / CSP frame-ancestors отсутствует",
                            "Защитите от clickjacking: X-Frame-Options: DENY/SAMEORIGIN."),
        "x-content-type-options": ("X-Content-Type-Options отсутствует",
                                    "Добавьте X-Content-Type-Options: nosniff."),
        "referrer-policy": ("Referrer-Policy отсутствует", "Ограничьте передачу Referer."),
    }
    is_https = web.get("tls")
    for name, (title, rec) in required.items():
        if name == "strict-transport-security" and not is_https:
            findings.append(Finding("low", title, "Для HTTP-ответа HSTS не применим; включите его после HTTPS.",
                                    "Переведите сайт на HTTPS и добавьте HSTS."))
        elif name not in headers:
            sev = "medium" if name == "content-security-policy" else "low"
            findings.append(Finding(sev, title, f"Заголовок '{name}' не найден в ответе.", rec))
    if "server" in headers:
        findings.append(Finding("low", "Раскрытие версии сервера (Server)",
                                f"Server: {headers['server']}", "Уберите/обезличьте заголовок Server."))
    if "x-powered-by" in headers:
        findings.append(Finding("low", "Раскрытие технологии (X-Powered-By)",
                                f"X-Powered-By: {headers['x-powered-by']}", "Уберите заголовок X-Powered-By."))
    cookie = web.get("set_cookie", "")
    if cookie:
        low = cookie.lower()
        missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in low]
        if missing:
            findings.append(Finding("medium", "Cookie без защитных флагов",
                                    f"Set-Cookie: {cookie[:160]}; нет: {', '.join(missing)}.",
                                    "Ставьте HttpOnly, Secure и SameSite на cookies."))
    if tls:
        days = _cert_days_left(tls.get("cert", {}).get("not_after", ""))
        if tls.get("cert", {}).get("not_after") and days is not None:
            if days < 0:
                findings.append(Finding("high", "TLS-сертификат истёк",
                                        f"notAfter: {tls['cert']['not_after']}", "Обновите сертификат."))
            elif days < 30:
                findings.append(Finding("medium", "TLS-сертификат скоро истекает",
                                        f"Осталось {days:.0f} дн. ({tls['cert']['not_after']}).",
                                        "Настройте автопродление сертификата."))
        if not tls.get("verified", True):
            findings.append(Finding("medium", "TLS-сертификат не проходит проверку",
                                    "Цепочка/имя не подтверждены: self-signed или ошибка CA.",
                                    "Установите сертификат от доверенного CA."))
        if tls.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(Finding("high", "Устаревший протокол TLS",
                                    f"Используется {tls['version']}.", "Отключите протоколы старше TLS 1.2."))
    return findings


async def scan_target(raw_target: str, ports: list[int], timeout: float, concurrency: int,
                      do_web: bool = True) -> ScanResult:
    host, scheme, explicit_port = parse_target(raw_target)
    ip = socket.gethostbyname(host)
    if explicit_port and explicit_port not in ports:
        ports = sorted([*ports, explicit_port])
    started = datetime.now(timezone.utc)
    result = ScanResult(target=raw_target, host=host, ip=ip, scheme=scheme,
                        started_at=started.isoformat(), duration_sec=0.0)

    result.open_ports = await scan_ports(ip, host, ports, timeout, concurrency)
    for p in result.open_ports:
        if p.port in RISKY_PORTS:
            title, rec = RISKY_PORTS[p.port]
            result.findings.append(Finding("high" if p.port in (21, 23, 3306, 5432, 6379, 9200, 2375, 27017) else "medium",
                                           f"{title} (порт {p.port}/{p.service})",
                                           p.banner or "Порт отвечает на подключение.", rec))

    if do_web:
        web_ports = [p for p in result.open_ports
                     if p.service.startswith("http") or p.banner.startswith("HTTP/")]
        for p in web_ports[:3]:
            use_tls = scheme == "https" or p.port in (443, 8443) or p.service.startswith("https")
            try:
                web = fetch_http(host, p.port, use_tls, timeout)
                web["tls"] = use_tls
                web["port"] = p.port
                tls_info = None
                if use_tls:
                    try:
                        tls_info = check_tls(host, p.port, timeout)
                    except Exception as exc:
                        tls_info = {"error": str(exc)}
                result.web = web
                result.tls = tls_info or {}
                result.findings.extend(analyse_web(web, tls_info if tls_info and "error" not in tls_info else None))
            except Exception as exc:
                result.findings.append(Finding("info", f"Веб-проверка порта {p.port} не удалась",
                                               str(exc), "Проверьте доступность сервиса вручную."))

    result.duration_sec = round((datetime.now(timezone.utc) - started).total_seconds(), 2)
    return result


def render_html(r: ScanResult) -> str:
    rows_ports = "".join(
        f"<tr><td>{p.port}</td><td>{html.escape(p.service)}</td><td>{html.escape(p.banner or '—')}</td></tr>"
        for p in r.open_ports) or "<tr><td colspan='3'>Открытых портов не найдено</td></tr>"
    rows_findings = "".join(
        f"<tr><td class='sev-{html.escape(f.severity)}'>{html.escape(f.severity.upper())}</td>"
        f"<td>{html.escape(f.title)}</td><td>{html.escape(f.detail)}</td><td>{html.escape(f.recommendation)}</td></tr>"
        for f in r.findings) or "<tr><td colspan='4'>Замечаний не найдено</td></tr>"
    return f"""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<title>Отчёт NetScanner — {html.escape(r.host)}</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;margin:2rem}}
h1{{color:#58a6ff}} table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #30363d;padding:.5rem;text-align:left}} .score{{font-size:2rem}}
.sev-high{{color:#f85149;font-weight:bold}} .sev-medium{{color:#d29922}}
.sev-low{{color:#58a6ff}} footer{{opacity:.7;margin-top:2rem}}</style></head><body>
<h1>Отчёт NetScanner</h1>
<p>Цель: <b>{html.escape(r.target)}</b> ({html.escape(r.ip)}) · {html.escape(r.started_at)} · {r.duration_sec} с</p>
<p class="score">Оценка безопасности: {r.score}/100 ({r.grade})</p>
<h2>Открытые порты</h2><table><tr><th>Порт</th><th>Сервис</th><th>Баннер</th></tr>{rows_ports}</table>
<h2>Находки</h2><table><tr><th>Уровень</th><th>Проблема</th><th>Детали</th><th>Рекомендация</th></tr>{rows_findings}</table>
<footer>Сканируйте только разрешённые цели.</footer>
</body></html>"""


def print_result(r: ScanResult) -> None:
    print(f"\nЦель: {r.target} ({r.ip})  ·  Оценка: {r.score}/100 ({r.grade})  ·  {r.duration_sec} с")
    print("\nОткрытые порты:")
    if r.open_ports:
        for p in r.open_ports:
            print(f"  {p.port}/{p.service:<14} {p.banner}")
    else:
        print("  — нет —")
    print("\nНаходки:")
    if r.findings:
        for f in r.findings:
            print(f"  [{f.severity.upper():6}] {f.title} — {f.detail}")
    else:
        print("  Замечаний не найдено.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="NetScanner — сканер безопасности сети. ")
    parser.add_argument("target", help="Хост, IP или URL, напр. 127.0.0.1 или https://example.com")
    parser.add_argument("--ports", default="common", help="'common', '22,80,443' или '1-1024' (по умолчанию common)")
    parser.add_argument("--timeout", type=float, default=1.5)
    parser.add_argument("--concurrency", type=int, default=100)
    parser.add_argument("--json", dest="json_path", help="Сохранить JSON-отчёт в файл")
    parser.add_argument("--html", dest="html_path", help="Сохранить HTML-отчёт в файл")
    parser.add_argument("--skip-web", action="store_true", help="Пропустить веб/TLS проверки")
    args = parser.parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        result = asyncio.run(scan_target(args.target, ports, args.timeout,
                                          args.concurrency, do_web=not args.skip_web))
    except (ValueError, socket.gaierror) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    print_result(result)
    if args.json_path:
        payload = asdict(result)
        payload["score"], payload["grade"] = result.score, result.grade
        Path(args.json_path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.html_path:
        Path(args.html_path).write_text(render_html(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
