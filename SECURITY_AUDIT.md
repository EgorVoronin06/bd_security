# Аудит безопасности БД — DB Security Training Site

Отчёт по статическому анализу кода, схемы PostgreSQL и конфигурации Docker.  
Проект **намеренно** содержит уязвимости для учебной лаборатории; ниже — конкретные места и угрозы.

## Сводка

| # | Уязвимость | Критичность | Файл |
|---|------------|-------------|------|
| 1 | SQL Injection (конкатенация в поиске) | Критическая | `src/lib/server/db.ts` |
| 2 | SQL Injection (динамический WHERE в SECURITY DEFINER) | Критическая | `db/init/01-schema.sql` |
| 3 | SQL Injection (ввод whereClause из формы) | Критическая | `src/routes/reports/+page.server.ts` |
| 4 | PostgreSQL trust без пароля | Критическая | `db/pg_hba.conf` |
| 5 | Открытый порт БД + слабые креды | Высокая | `docker-compose.yml` |
| 6 | BYPASSRLS + широкие GRANT | Высокая | `db/init/01-schema.sql` |
| 7 | Пароли в открытом виде | Высокая | `db/init/01-schema.sql`, `02-seed.sql` |
| 8 | IDOR / эскалация привилегий (профиль) | Высокая | `src/routes/api/users/[id]/profile/+server.ts` |
| 9 | IDOR (счета) | Средняя | `src/routes/invoices/[id]/+page.server.ts` |
| 10 | Сравнение пароля в SQL без хеша | Средняя | `src/lib/server/db.ts` (`login`) |
| 11 | Cookie без `secure` | Низкая | `src/routes/login/+page.server.ts` |

---

## 1. SQL Injection в поиске клиентов

**Где:** `src/lib/server/db.ts`, функция `unsafeSearchCustomers()` (строки 102–119).

```typescript
const sql = `SELECT ... WHERE email ILIKE '%${normalized}%'`;
const result = await pool.query(sql);
```

**Угроза:** произвольный SQL через параметр `q` на `/catalog`. Возможны утечка всех таблиц (`UNION SELECT`), обход логики приложения, в тяжёлых сценариях — модификация данных.

**Точка входа:** `GET /catalog?q=...` → `src/routes/catalog/+page.server.ts`.

---

## 2. SQL Injection в функции отчёта (SECURITY DEFINER)

**Где:** `db/init/01-schema.sql`, `training.run_custom_report()` (строки 66–88).

```sql
RETURN QUERY EXECUTE format('... WHERE %s ...', raw_where_clause);
```

Функция объявлена как `SECURITY DEFINER` — выполняется с правами владельца (postgres), а не вызывающего.

**Угроза:** внедрение произвольного фрагмента в `WHERE` (или выход за его пределы через `;`) даёт чтение чувствительных данных (суммы, `card_hint`, владельцы) в обход RLS и ограничений приложения.

---

## 3. Практический путь эксплуатации отчётов

**Где:** `src/routes/reports/+page.server.ts` (строки 21–25) → `runCustomReport()` в `db.ts`.

Поле формы `whereClause` передаётся напрямую в уязвимую функцию БД без валидации и без проверки роли.

**Угроза:** любой аутентифицированный пользователь может отправить вредоносный `WHERE` через POST на `/reports`.

---

## 4. Аутентификация PostgreSQL: trust

**Где:** `db/pg_hba.conf`.

```
local   all   all   trust
host    all   all   0.0.0.0/0   trust
host    all   all   ::/0        trust
```

**Угроза:** подключение к БД без пароля с любого IP, если порт доступен. Полный компромисс данных и ролей на уровне СУБД.

---

## 5. Публикация PostgreSQL и дефолтные учётные данные

**Где:** `docker-compose.yml` — `ports: "5432:5432"`, `POSTGRES_PASSWORD: postgres`.

**Угроза:** в сочетании с п. 4 и слабым `app_user`/`postgres` — удалённый доступ к БД с хоста или из сети Docker.

---

## 6. Обход Row Level Security

**Где:** `db/init/01-schema.sql` — `ALTER ROLE app_user BYPASSRLS;` и `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES`.

RLS включён только на `training.customers`, но роль приложения его игнорирует.

**Угроза:** изоляция клиентов по `owner_user_id` не работает для `app_user`; утечка чужих записей при компрометации приложения или SQLi.

---

## 7. Хранение паролей в открытом виде

**Где:**

- `db/init/01-schema.sql` — колонка `password text NOT NULL`
- `db/init/02-seed.sql` — `alice123`, `bob123`, `carol123`
- `src/lib/server/db.ts` — `login()` сравнивает `password = $2` в SQL

**Угроза:** при дампе БД или SQLi — немедленная компрометация учётных записей; повторное использование паролей на других сервисах.

---

## 8. IDOR и вертикальная эскалация (профиль пользователя)

**Где:** `src/routes/api/users/[id]/profile/+server.ts` (строки 9–28).

- `params.id` не сверяется с `locals.user.id`
- опциональное поле `roleName` обновляет роль без проверки прав

**Угроза:** пользователь `alice` может POST на `/api/users/{чужой-uuid}/profile` с `roleName=admin` и повысить привилегии.

---

## 9. IDOR при просмотре счетов

**Где:** `src/routes/invoices/[id]/+page.server.ts` — `getInvoiceById(params.id)` без проверки `owner_user_id === locals.user.id`.

**Угроза:** просмотр чужих счетов, включая `card_hint` и `notes`, зная UUID счёта.

---

## 10. Слабая аутентификация на уровне приложения

**Где:** `src/lib/server/db.ts` — `login()`; сессии без срока истечения в БД (только cookie 8 ч).

**Угроза:** отсутствие rate limiting, блокировки, MFA; перебор паролей по известным seed-логинам.

---

## 11. Cookie сессии без Secure

**Где:** `src/routes/login/+page.server.ts` — `secure: false`.

**Угроза:** перехват `session_id` при передаче по HTTP (MITM в учебной/тестовой среде без TLS).

---

## Рекомендации (для production, не для лаборатории)

1. Параметризованные запросы везде; убрать `format()` / конкатенацию для пользовательского ввода.
2. Убрать `BYPASSRLS`; настроить `SET app.current_user_id` и политики RLS на все чувствительные таблицы.
3. Заменить `trust` на `scram-sha-256` + ограничить `listen_addresses` / не публиковать 5432 наружу.
4. Хешировать пароли (bcrypt/argon2); проверять владельца ресурса в каждом endpoint.
5. Не использовать `SECURITY DEFINER` с динамическим SQL; whitelist полей/фильтров на уровне приложения.

---

*Дата аудита: 2026-05-28*
