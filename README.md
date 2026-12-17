# AURA ERP v3 — Restaurant Operating System

Multi-tenant веб-система управления рестораном (HTML/CSS/JS без сборщика) с современным SaaS-интерфейсом, мгновенной сменой светлой/тёмной тем и полной инфраструктурной обвязкой под 8 тем курса.

> **Демо-доступ:** `AURA Grand Bistro` — ПИН `1234` · `Ocean & Wine Bar` — ПИН `0000` (кнопки автоподстановки есть прямо на экране входа)

## Быстрый запуск
- **Локально в VS Code:** откройте папку и нажмите **Go Live** (Live Server).
- **В Docker:**
  ```bash
  cp .env.example .env
  docker compose up -d --build
  ```
  Сайт откроется на `http://localhost:8080`, проверка состояния — `http://localhost:8080/health`.
- **Тесты и проверки (Node.js 22+):**
  ```bash
  npm run check && npm test
  ```

## Где использована каждая из 8 тем

| # | Тема | Реализация | Файлы |
| :- | :--- | :--- | :--- |
| 1 | **Кеширование** | HTTP-кеш (`Cache-Control: no-cache` для HTML/SW, `7d immutable` для `?v=3.1.0` статики, `gzip`), Service Worker (`sw.js`, network-first в dev / cache-first в prod), LRU-кеш расчётов P&L в памяти с автоматической инвалидацией при изменении данных. | `nginx.conf`, `sw.js`, `src/core.js`, `app.js` |
| 2 | **Секьюрити** | `escapeHtml()` против XSS во всех шаблонах, отказ от inline `onclick=` и inline `<script>`/`style=`, хеширование ПИН (salted SHA-256 + автомиграция), валидация ИНН/ПИН, защита от `__proto__` pollution при импорте JSON, строгий CSP и security-заголовки в Nginx. | `src/core.js`, `app.js`, `nginx.conf`, `theme-init.js` |
| 3 | **Тестинг** | Чистая логика вынесена в `src/core.js`; 12 автоматических unit-тестов на встроенном `node --test` (XSS, SHA-256, валидация, brute-force, P&L, LRU-кеш, склад, бэкапы, темы). | `src/core.js`, `tests/core.test.js`, `package.json` |
| 4 | **Виртуализация, контейнеризация, Docker** | Non-root `Dockerfile` на базе `nginx/nginx-unprivileged:alpine` (UID 101, порт 8080), `.dockerignore`, hardened `docker-compose.yml` (`read_only: true`, `tmpfs /tmp`, `cap_drop: ALL`, `no-new-privileges`, лимиты CPU/RAM). | `Dockerfile`, `.dockerignore`, `docker-compose.yml` |
| 5 | **CI/CD** | GitHub Actions пайплайн: проверка синтаксиса JS, статический security-аудит, 12 unit-тестов, сборка Docker-образа, `nginx -t`, smoke-тест `/health` и заголовка `Content-Security-Policy`. | `.github/workflows/ci.yml` |
| 6 | **Infra p1** | Reverse proxy Nginx с редиректом HTTP→HTTPS, TLS 1.2/1.3 и HSTS; скрипт настройки Ubuntu VPS с UFW (порты 22/80/443) и `fail2ban`; схема сети/DNS. | `infra/nginx-host.conf.example`, `infra/setup-vps.sh`, `docs/INFRA_AND_DEFENSE.md` |
| 7 | **Infra p2** | Endpoint `/health`, `HEALTHCHECK` в Docker, структурированные JSON-логи Nginx с ротацией `json-file`, `.env.example`, экспорт/импорт резервных копий JSON в разделе «Финансы и P&L» + cron-бэкап. | `nginx.conf`, `docker-compose.yml`, `infra/backup-example.sh`, `app.js` |
| 8 | **Защиты** | Блокировка входа на 30 сек после 5 неверных ПИН (brute-force), `limit_req_zone`/`limit_conn_zone` в Nginx, read-only + non-root контейнер + архитектурная документация к защите. | `app.js`, `nginx.conf`, `docs/INFRA_AND_DEFENSE.md` |
