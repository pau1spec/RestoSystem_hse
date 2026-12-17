# Архитектура, инфраструктура и шпаргалка к защите AURA ERP v3

## 1. Схема развёртывания (Infra p1 & Docker)

```text
Пользователь (Браузер)
   │  HTTPS (TCP 443, TLS 1.2/1.3, Let's Encrypt)
   ▼
Host Firewall (UFW: разрешены только 22, 80, 443)
   ▼
Host Nginx Reverse Proxy (infra/nginx-host.conf.example)
   │  HTTP 127.0.0.1:8080
   ▼
Docker-контейнер aura-erp (nginx/nginx-unprivileged:alpine)
   ├── UID 101 (non-root), read_only: true, tmpfs: /tmp (16m)
   ├── cap_drop: ALL, no-new-privileges: true, CPU 0.5, RAM 128m
   ├── /health → JSON 200 OK (HEALTHCHECK)
   ├── /index.html, /sw.js → Cache-Control: no-cache
   ├── /*.css, /*.js, /*.svg → Cache-Control: immutable (7d)
   └── JSON access logs → stdout (ротация 10m x 3)
```

## 2. Виртуализация vs Контейнеризация (тема 4)

| Критерий | Виртуальная машина (ВМ) | Docker-контейнер |
| :--- | :--- | :--- |
| Изоляция | Гипервизор + полная гостевая ОС | Общее ядро Linux (`namespaces`, `cgroups`) |
| Размер | Гигабайты | ~40 МБ (`nginx/nginx-unprivileged:alpine`) |
| Запуск | Десятки секунд — минуты | Миллисекунды — секунды |
| Применение | Разные ОС, строгая аппаратная изоляция | Воспроизводимая упаковка и деплой сервисов |

## 3. Что показывать на защите (чек-лист по 8 темам)

1. **Кеширование:** блок `Cache-Control` / `gzip` в `nginx.conf`, офлайн-оболочка в `sw.js` и LRU-кеш `createMemoCache` в `src/core.js` / `app.js` (сбрасывается в `saveData()`).
2. **Секьюрити:** функция `escapeHtml()` против XSS и `hashPin()` (salted SHA-256) в `src/core.js`, отсутствие inline `onclick=`/`<script>`, а также security-заголовки (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`) в `nginx.conf`. Честно уточни: в продакшене авторизация и хранение паролей (Argon2/bcrypt + HttpOnly-куки) переносятся на бэкенд.
3. **Тестинг:** запусти `npm test` — покажи 12 зелёных unit-тестов в `tests/core.test.js`.
4. **Docker:** покажи `Dockerfile` (`nginx/nginx-unprivileged:alpine`, `USER 101`) и `docker-compose.yml` (`read_only: true`, `cap_drop: ALL`, `mem_limit`, `healthcheck`).
5. **CI/CD:** покажи `.github/workflows/ci.yml` и зелёный прогон во вкладке **Actions** на GitHub.
6. **Infra p1:** покажи `infra/nginx-host.conf.example` (TLS 1.2/1.3, HSTS, редирект 80→443) и `infra/setup-vps.sh` (UFW + fail2ban).
7. **Infra p2:** покажи `/health` в `nginx.conf`, JSON-логи, ротацию логов в `docker-compose.yml`, кнопки **Экспорт JSON / Импорт** в разделе **«Финансы и P&L»** и `infra/backup-example.sh`.
8. **Защиты:** введи 5 раз неверный ПИН на экране входа (сработает блокировка на 30 сек) и покажи `limit_req_zone` / `limit_conn_zone` в `nginx.conf`.
