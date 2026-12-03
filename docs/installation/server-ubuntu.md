# EloneAl Remote — установка на чистую Ubuntu

**Версия инструкции: 3 декабря 2026 года, ветка `main`.** Серверные SQL-файлы добавлены **после** первого публичного релиза `v0.1.0-alpha.9-public.1`; в старом теге их нет.

**Принцип: никаких дополнительных установщиков.** Структура двух БД создаётся обычными SQL-командами, как на работающем сервере EloneAl Remote. Все инструкции ниже — **для НОВОЙ установки**. На действующем `elalrd` не выполняйте `CREATE DATABASE`, `CREATE USER`, `-mode init` или начальную настройку политики. Работающий сервер при подготовке этой инструкции не менялся.

## 1. Требования

- Ubuntu Server x86_64 с `systemd`, работающими NTP/chrony, Git, Go из `server/go.mod` и **MySQL 8.4 LTS** (не MariaDB).
- Домен, указывающий на новый сервер: в примере `remote.example.com`.
- Второе DNS-имя `authority.remote.example.com` для независимого discovery Authority.
- **Приватный IPv4** сервера: в примере `10.42.0.10`. Relay привязывается к конкретному IP (не `0.0.0.0`); Authority требует именно приватный IPv4 и отклоняет loopback/публичный IP.
- Настроенный внешний firewall/NAT: нужные TLS endpoint по TCP 43871 (Relay) и TCP 43872 (Authority), только согласно выбранной политике допуска. **MySQL 3306 и диагностику 8080 наружу не открывать.**
- Два разных публично доверенных сертификата TLS: один для `remote.example.com`, второй **строго с одним DNS SAN `authority.remote.example.com`** для независимого discovery.

**Nginx не требуется**: Relay и Authority самостоятельно обслуживают TLS 1.3. Простая подстановка reverse proxy с завершением TLS не эквивалентна прямым TLS/mTLS-подключениям.

**Важно о названиях:** параметр `-authority` при инициализации содержит **то же DNS-имя, что Relay**, но порт Authority — `https://remote.example.com:43872`. Отдельное имя `authority.remote.example.com` используется **для discovery через SNI**. Эти имена нельзя произвольно переставлять местами.

## 2. Получаем код и собираем два Go-бинарника

Установите MySQL **именно версии 8.4**, Go подходящей версии и общие утилиты из доверенных репозиториев для своей Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl openssl chrony build-essential certbot
mysql --version
go version
chronyc tracking
```

Пример новой установки из текущей ветки `main`:

```bash
mkdir -p ~/source/repos
cd ~/source/repos
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote_Public/server

go build -trimpath \
  -ldflags "-X elonealremote/server/internal/httpapi.Version=$(cat ../VERSION)" \
  -o /tmp/er-product-relay ./cmd/er-server
go build -trimpath -o /tmp/er-product-authority ./cmd/er-authority-bootstrap
```

Никакой `er-selfhost-policy` или Bash-установщик для БД **не нужен**. Сборку и проверку работы выполняет владелец сервера; эти команды не выполнялись автоматически при написании инструкции.

## 3. Создаём обе базы SQL-командами

В публичном репозитории есть **два основных SQL-файла для нового сервера**:

1. [`server/setup/01-new-databases.sql`](../../server/setup/01-new-databases.sql) — создаёт базы `eloneal_remote` и `eloneal_authority`, затем подключает существующие SQL-миграции таблиц. В результате: **7 таблиц** основной базы и **5 таблиц** Authority. Последние соответствуют схеме реально работающей базы на 3 декабря 2026 года.
2. [`server/setup/02-new-accounts.sql`](../../server/setup/02-new-accounts.sql) — создаёт пять раздельных SQL-учётных записей и выдаёт им права для конкретных задач.

Выполните **из корня репозитория**, а не из каталога `server` — команда `source` внутри SQL-файла использует относительные пути:

```bash
cd ~/source/repos/EloneAl_Remote_Public
sudo mysql < server/setup/01-new-databases.sql
```

Это **неидемпотентная** первичная инициализация. При уже существующих базах выполнение должно завершиться ошибкой. **Повторно не запускать**: MySQL DDL не является одной атомарной транзакцией. При частичном сбое остановиться и разбираться с причиной, а не запускать снова поверх частично созданной схемы.

Для отдельного просмотра, без изменений:

```bash
sudo mysql -N -e "SELECT TABLE_SCHEMA,COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA IN ('eloneal_remote','eloneal_authority') GROUP BY TABLE_SCHEMA;"
```

Ожидаемо: `eloneal_remote` — `7`, `eloneal_authority` — `5`.

## 4. Создаём SQL-пользователей и сохраняем пароли

```bash
cd ~/source/repos/EloneAl_Remote_Public
sudo mysql < server/setup/02-new-accounts.sql
```

MySQL 8.4 поддерживает `CREATE USER ... IDENTIFIED BY RANDOM PASSWORD`. Каждому пользователю MySQL **покажет сгенерированный пароль один раз**. Сохраните пять паролей в защищённом менеджере секретов или непосредственно в root-only файлах конфигурации. Не пересылайте их в чат, не прикладывайте логи выполнения команды, не публикуйте в Git и не сохраняйте в общедоступном терминальном журнале.

| Пользователь SQL | База и назначение |
| --- | --- |
| `er_relay` | Регистрация и поиск ID в `eloneal_remote` |
| `er_authority_reader` | Чтение существующих регистраций/сертификатов |
| `er_authority_issuer` | Выдача/продление TLS-сертификатов |
| `er_authority_policy` | Проверка политики и запись уникальных запросов сеансов |
| `er_authority_setup` | Только первоначальная настройка/отключение политики; **не передавать продуктовым службам** |

SQL-пользователи рассчитаны на `127.0.0.1`, как в примерах Go DSN ниже. Для удалённой СУБД схему пользователей, transport TLS и права нужно адаптировать отдельно. Эти SQL-файлы не создают пользователей Linux.

## 5. Пользователи Linux и две службы

На **чистой** Ubuntu:

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin eloneal-remote
sudo useradd --system --user-group --home /var/lib/eloneal-authority --shell /usr/sbin/nologin eloneal-authority
sudo install -d -o eloneal-authority -g eloneal-authority -m 0700 /var/lib/eloneal-authority

sudo install -o root -g root -m 0755 /tmp/er-product-relay /usr/local/bin/er-product-relay
sudo install -o root -g root -m 0755 /tmp/er-product-authority /usr/local/bin/er-product-authority

sudo install -d -o root -g eloneal-remote -m 0750 /etc/eloneal-remote
sudo install -d -o root -g eloneal-remote -m 0750 /etc/eloneal-remote/tls
```

## 6. Сертификаты

Замените `remote.example.com` своими DNS-именами **до** выполнения команд. Если для ACME HTTP-01 открыт входящий TCP 80 и он свободен:

```bash
sudo certbot certonly --standalone -d remote.example.com
sudo certbot certonly --standalone -d authority.remote.example.com
```

Используйте **раздельные** сертификаты и ключи. Для закрытого порта 80 выберите DNS-01 у своего DNS-провайдера. Сертификат discovery должен иметь только **один DNS SAN** с точным именем `authority.remote.example.com`, без wildcard или дополнительных имён.

Для Relay создайте читаемые только его службой копии:

```bash
sudo install -o root -g eloneal-remote -m 0640 \
  /etc/letsencrypt/live/remote.example.com/fullchain.pem \
  /etc/eloneal-remote/tls/fullchain.pem
sudo install -o root -g eloneal-remote -m 0640 \
  /etc/letsencrypt/live/remote.example.com/privkey.pem \
  /etc/eloneal-remote/tls/privkey.pem
```

Это **копии**, при продлении сертификата их надо безопасно обновить: автоматическая синхронизация пока не реализована.

## 7. Инициализируем Authority один раз

На новой установке (после подстановки настоящего домена):

```bash
sudo -u eloneal-authority /usr/local/bin/er-product-authority \
  -mode init \
  -dir /var/lib/eloneal-authority/credentials \
  -relay https://remote.example.com:43871 \
  -authority https://remote.example.com:43872
```

**Не создавайте заранее каталог `credentials`:** `-mode init` создаст его сам. В нём появятся ключи Authority и `trusted-deployment.json` с новым **случайным `deployment_id`**. Этот профиль имеет публичные поля, а приватные `*.pk8` **никогда** не копируются клиентам или в GitHub.

Для независимого discovery добавьте отдельную пару сертификат/ключ:

```bash
sudo install -o eloneal-authority -g eloneal-authority -m 0600 \
  /etc/letsencrypt/live/authority.remote.example.com/fullchain.pem \
  /var/lib/eloneal-authority/credentials/discovery-cert.pem
sudo install -o eloneal-authority -g eloneal-authority -m 0600 \
  /etc/letsencrypt/live/authority.remote.example.com/privkey.pem \
  /var/lib/eloneal-authority/credentials/discovery-key.pem
```

Relay читает **только публичный JSON** из разрешённой ему директории:

```bash
sudo install -o root -g eloneal-remote -m 0640 \
  /var/lib/eloneal-authority/credentials/trusted-deployment.json \
  /etc/eloneal-remote/trusted-deployment.json
```

## 8. Создаём начальную запись Authority обычным SQL

Для нового сервера в `session_meta` нужна **одна** начальная запись. Это не дополнительная программа, а штатный `INSERT`.

Получите `deployment_id` из **только что созданного** файла:

```bash
sudo cat /var/lib/eloneal-authority/credentials/trusted-deployment.json
sudo mysql eloneal_authority
```

В открытой консоли MySQL вставьте значение поля `deployment_id` (строка Base64URL, обычно 43 символа, **без кавычек внутри значения**) вместо `PASTE_NEW_DEPLOYMENT_ID_HERE`:

```sql
SET @id_text = 'PASTE_NEW_DEPLOYMENT_ID_HERE';

SET @id = FROM_BASE64(CONCAT(
  REPLACE(REPLACE(@id_text, '-', '+'), '_', '/'),
  REPEAT('=', MOD(4 - MOD(CHAR_LENGTH(@id_text), 4), 4))
));

SELECT OCTET_LENGTH(@id) AS deployment_bytes;

INSERT INTO session_meta (deployment_id, epoch, policy_revision, quarantined)
SELECT @id, 1, 1, 0
WHERE OCTET_LENGTH(@id) = 32
  AND @id <> UNHEX(REPEAT('00', 32))
  AND NOT EXISTS (SELECT 1 FROM session_meta);

SELECT ROW_COUNT() AS initialized_rows;
```

**Правильный результат:** `deployment_bytes = 32` и `initialized_rows = 1`. Если получено `0` или ошибка — **не запускайте Authority**, сначала выясните причину. Для уже работающего deployment эта команда **не применяется**. Значение `epoch=1` относится только к первой установке; при восстановлении из резервной копии не надо обнулять/пересоздавать политику.

Текущая штатная `attended`-политика требует действующего сертификата и привязок устройства, независимой проверки разрешения сеанса и согласия на удалённом ПК. Она **не** утверждает, что программно доказано отсутствие клонированных устройств.

## 9. Два файла конфигурации, без генераторов

Создайте `/etc/eloneal-remote/relay.env` и `/etc/eloneal-remote/authority.env` с доступом **root:root, 0600**. Заполните вместо `SECRET_x` пять паролей, созданных MySQL (их никому не показывать). Эти env-файлы читаются менеджером `systemd` при старте служб.

`/etc/eloneal-remote/relay.env`:

```ini
ELONEAL_MYSQL_DSN="er_relay:SECRET_1@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_SERVER_IDENTITY=remote.example.com
ELONEAL_TLS_LISTEN_ADDR=10.42.0.10:43871
ELONEAL_TLS_CERT_FILE=/etc/eloneal-remote/tls/fullchain.pem
ELONEAL_TLS_KEY_FILE=/etc/eloneal-remote/tls/privkey.pem
ELONEAL_PRODUCT_RELAY=1
ELONEAL_ROUTER_PERIMETER_PILOT=1
ELONEAL_TRUST_CONFIG_FILE=/etc/eloneal-remote/trusted-deployment.json
```

`/etc/eloneal-remote/authority.env`:

```ini
ELONEAL_MYSQL_DSN="er_authority_reader:SECRET_2@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_TLS_PROVISIONING_DSN="er_authority_issuer:SECRET_3@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_PRODUCT_AUTHORITY_DSN="er_authority_policy:SECRET_4@tcp(127.0.0.1:3306)/eloneal_authority"
ELONEAL_PRODUCT_AUTHORITY_EPOCH=1
```

`SECRET_5` (учётная запись `er_authority_setup`) **не должен** находиться в runtime env-файлах. Он нужен только для отдельных административных действий и хранится независимо. Пароли MySQL могут содержать спецсимволы: правильно сохраните их в `EnvironmentFile` с учётом правил экранирования systemd, не подставляйте пример буквально.

Ограничьте доступ:

```bash
sudo chown root:root /etc/eloneal-remote/relay.env /etc/eloneal-remote/authority.env
sudo chmod 0600 /etc/eloneal-remote/relay.env /etc/eloneal-remote/authority.env
```

**Не включайте** `ELONEAL_ROUTER_PERIMETER_PILOT=1` на произвольно открытом в интернет Relay без реально настроенного внешнего firewall — этот флаг не создаёт правил защиты.

## 10. systemd

`/etc/systemd/system/eloneal-remote.service`:

```ini
[Unit]
Description=EloneAl Remote Relay
Wants=network-online.target mysql.service
After=network-online.target mysql.service

[Service]
Type=simple
User=eloneal-remote
Group=eloneal-remote
EnvironmentFile=/etc/eloneal-remote/relay.env
ExecStart=/usr/local/bin/er-product-relay
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/eloneal-authority.service`:

```ini
[Unit]
Description=EloneAl Remote Authority
Wants=network-online.target mysql.service
After=network-online.target mysql.service

[Service]
Type=simple
User=eloneal-authority
Group=eloneal-authority
EnvironmentFile=/etc/eloneal-remote/authority.env
ExecStart=/usr/local/bin/er-product-authority -mode product -dir /var/lib/eloneal-authority/credentials -listen 10.42.0.10:43872
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

**Подставьте свой приватный IP** в `ExecStart`. После подготовки DNS, firewall, сертификатов, БД и двух env-файлов владелец новой установки может выполнить:

```bash
sudo systemd-analyze verify /etc/systemd/system/eloneal-remote.service /etc/systemd/system/eloneal-authority.service
sudo systemctl daemon-reload
sudo systemctl enable --now eloneal-authority.service eloneal-remote.service
```

Ни одна из этих команд **не выполнялась автоматически** при подготовке репозитория.

## 11. Проверяем состояние

```bash
systemctl --no-pager status eloneal-remote.service eloneal-authority.service
sudo journalctl -u eloneal-remote.service -n 80 --no-pager
sudo journalctl -u eloneal-authority.service -n 80 --no-pager
sudo ss -lntp
curl --tlsv1.3 --fail-with-body https://remote.example.com:43871/v1/hello
curl --tlsv1.3 --fail-with-body https://authority.remote.example.com:43872/v1/deployment
```

`/v1/hello` — диагностический endpoint и сам по себе **не подтверждает** готовность удалённого управления. Второй `curl` проверяет discovery, не сам положительный сеанс с mTLS. После запуска требуется реальное подключение двух Windows-устройств к **новому** серверу.

## 12. Границы и обновление

- Развёртывание из этих SQL-файлов пока **не проверено на чистой Ubuntu владельцем проекта**. Это последовательность для первой ручной установки, а не обещание «всё работает без настройки».
- **Новая независимая установка:** используйте SQL-схемы из репозитория, но создавайте собственный `deployment_id`, CA-ключи, SQL-пароли и пустой реестр устройств. Данные и секреты другого развёртывания не являются шаблоном для новой установки.
- **Перенос или восстановление существующей установки:** это отдельная процедура. Для сохранения устройств и доверия необходимо согласованно сохранить/перенести обе БД, текущий `deployment_id`, закрытые CA-ключи, профили доверия и необходимые конфигурации/доступы. Не запускайте на перенесённой инсталляции SQL-файлы для новой установки и `Authority -mode init`. Перенос выполняют с защищёнными резервными копиями, контролем доступа и отдельной проверкой целостности и актуальности состояния Authority.
- MySQL DDL не является атомарным установщиком; при частичной ошибке не запускайте повторно SQL на тех же базах.
- Не повторяйте `Authority -mode init`, не восстанавливайте старую `epoch=1` после отката и не редактируйте `session_meta` на работающей системе.
- TLS-сертификаты, скопированные из ACME-каталогов, нужно обновлять после перевыпуска. План восстановления, доступности и возможной ротации Authority остаётся отдельной эксплуатационной задачей.
- Новые SQL-файлы находятся в `main` и **не входят** в уже опубликованный `v0.1.0-alpha.9-public.1`. Для нового бинарного выпуска нужно отдельно собрать и проверить результат.

[Self-hosting](../operations/self-hosting.md) · [Windows](../user-guide/windows.md) · [Первый Release](https://github.com/OneATV/EloneAl_Remote_Public/releases/tag/v0.1.0-alpha.9-public.1).
