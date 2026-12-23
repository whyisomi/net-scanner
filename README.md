# NetScanner — сканер безопасности сети

[![Tests](https://github.com/whyisomi/net-scanner/actions/workflows/test.yml/badge.svg)](https://github.com/whyisomi/net-scanner/actions/workflows/test.yml)

![Пример HTML-отчёта NetScanner](docs/report.png)


Лёгкий CLI-сканер на чистом Python (только стандартная библиотека, без `pip install`):
асинхронный скан портов, захват баннеров, проверка HTTP-заголовков безопасности,
Cookie-флагов и TLS-сертификата. Результат — оценка 0–100, находки с рекомендациями
и отчёты в JSON/HTML.

## Возможности

- **Порты**: предустановленный набор common либо свой список/диапазон (`22,80,443`, `1-1024`)
- **Баннеры**: первый ответ сервиса + угадывание службы по порту
- **Рискованные сервисы**: FTP/Telnet, открытые БД (MySQL/PostgreSQL/Mongo/Redis/Elasticsearch), SMB, RDP, Docker API
- **Веб**: отсутствие HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy;
  раскрытие Server/X-Powered-By; Cookie без HttpOnly/Secure/SameSite
- **TLS**: срок сертификата (истёк / < 30 дней), недоверенная цепочка, устаревшие TLSv1/1.1
- **Оценка**: старт 100, минус 15/8/3 за high/medium/low, итоговая буква A–F
- **Отчёты**: терминал, JSON (`--json`), HTML (`--html`)

## Запуск

Требуется Python 3.10+. Зависимостей нет.

```bash
# свой компьютер / локальный сервер
python3 net_scanner.py 127.0.0.1

# сайт + отчёты
python3 net_scanner.py https://example.com --json report.json --html report.html

# свои порты и таймаут
python3 net_scanner.py 192.168.1.1 --ports 22,80,443,8080 --timeout 2

# только порты, без веб-проверок
python3 net_scanner.py 127.0.0.1 --ports 1-1024 --skip-web
```

## Тесты

```bash
python3 -m unittest -v
```

## Пример вывода

```
Цель: 127.0.0.1 (127.0.0.1)  ·  Оценка: 78/100 (B)  ·  0.42 с

Открытые порты:
  22/ssh            SSH-2.0-OpenSSH_9.6
  80/http           HTTP/1.1 200 OK

Находки:
  [MEDIUM] CSP отсутствует — Заголовок 'content-security-policy' не найден в ответе.
```

## Ограничения и этика

- Сканируйте **только** хосты, на которые у вас есть разрешение. Несанкционированное
  сканирование может нарушать закон и правила сетей.
- IPv6 пока не поддерживается (только IPv4), порты до 65535 сканируются по мере списка.
- Веб-проверки выполняются для первых 3 найденных HTTP-портов.
- Это учебный/портфолио-инструмент, а не замена профессиональным сканерам.

## Структура

```
net_scanner.py    — сканер: порты, баннеры, HTTP/TLS проверки, отчёты
test_scanner.py   — unit + интеграционный тесты (локальный HTTP-сервер)
```

