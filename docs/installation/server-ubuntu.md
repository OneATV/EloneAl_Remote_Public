# EloneAl Remote — установка собственного сервера на Ubuntu

**Разработка: 3 декабря 2026 года.** Этот документ описывает новую установку из текущей ветки `main` с добавленным bootstrap для Authority; **в опубликованном теге `v0.1.0-alpha.9-public.1` новых установочных файлов ещё нет**. Сборку и развёртывание этих изменений на чистой Ubuntu должен выполнить владелец установки: автоматически тесты, службы и CI не запускались.

> **ВАЖНО.** Команды предназначены **только для нового сервера**, где базы `eloneal_remote` и `eloneal_authority` ещё не существуют. **Не выполняйте** их на действующем `elalrd` или другом работающем экземпляре. `prepare-mysql-new.sh` намеренно откажется работать, если найдёт одну из этих баз. Никогда не выполняйте повторно `er-product-authority -mode init` для действующей установки.

## 1. Как устроена установка

- **Relay:** Go/HTTPS/TLS 1.3, принимает регистрации и соединения, например `https://remote.example.com:43871`.
- **Authority:** независимая служба Go/mTLS на **приватном IPv4**, например `10.42.0.10:43872`. Её обычный origin — `https://remote.example.com:43872`.
- **Независимый discovery Authority:** **другое DNS-имя** `authority.remote.example.com` с **отдельным публичным сертификатом** по SNI на том же порту 43872.
- **MySQL 8.4:** две базы, `eloneal_remote` (устройства и сертификаты) и `eloneal_authority` (состояние допуска и запросы сеансов), разные SQL-пользователи.
- **Nginx не обязателен:** обе Go-службы сами реализуют TLS. Завершение TLS на reverse proxy без дополнительной интеграции может нарушить ожидаемое доверие и mTLS.

Для типовой сетевой топологии требуется:
1. DNS `remote.example.com` и `authority.remote.example.com`, направленные на адрес вашего сервера/маршрутизатора.
2. Приватный IPv4-интерфейс у сервера (допустим `10.42.0.10`). Authority **не примет** `-listen 0.0.0.0:43872`, loopback `127.0.0.1` или публичный IP. Если у VPS только публичный адрес, приватный интерфейс/маршрутизацию придётся организовать отдельно.
3. Настроенный **внешний firewall/NAT**, допускающий только необходимый трафик к Relay/Authority. Флаг `ELONEAL_ROUTER_PERIMETER_PILOT=1` лишь объявляет эту уже существующую защиту, а не включает её.
4. Доступную публикацию HTTPS endpoint (TCP 43871 и предусмотренного политикой доступа TCP 43872). MySQL TCP 3306 и локальный диагностический порт 8080 в интернет не публикуются.
5. Корректное время NTP/chrony на сервере.

В примерах `remote.example.com` и `10.42.0.10` — **заглушки**, не рабочие адреса. Все команды, содержащие их, нужно адаптировать к своей инфраструктуре **до исполнения**.

## 2. Требования и исходники

Ubuntu Server x86_64 с `systemd`, Go, Git, OpenSSL, Certbot или другой ACME-клиент, **MySQL 8.4 LTS**. Версия Go должна удовлетворять `server/go.mod`.

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl openssl chrony build-essential
go version
chronyc tracking
mysql --version
```

Версии Go и MySQL установите отдельно из подходящих доверенных источников. Пакет `mysql-server` из стандартного репозитория Ubuntu может не быть MySQL 8.4. Для SQLite, MariaDB и других СУБД приведённые процедуры не предназначены.

```bash
cd ~/source/repos
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote_Public/server
git rev-parse --short HEAD
go build -trimpath \
  -ldflags "-X elonealremote/server/internal/httpapi.Version=$(cat ../VERSION)" \
  -o /tmp/er-product-relay ./cmd/er-server
go build -trimpath -o /tmp/er-product-authority ./cmd/er-authority-bootstrap
go build -trimpath -o /tmp/er-selfhost-policy ./cmd/er-selfhost-policy
```

Здесь новый `er-selfhost-policy` добавлен **после** первого публичного релиза. Если команда отсутствует, у вас старая версия исходников — проверьте `main`. Сборку и результаты проверки выполняет сам администратор.

## 3. Первоначальная подготовка MySQL — на пустом сервере

В репозитории появились:

- `server/migrations/mysql/authority/0001_authority_schema.up.sql` — **пять таблиц** Authority, снятых со структуры рабочей MySQL 8.4, но в порядке создания FK и **без DROP, пользовательских записей и отключения ограничений**.
- `server/scripts/prepare-mysql-new.sh` — подготовка **только новых** БД, штатных миграций `0001–0004`, пяти отдельных SQL-учётных записей и защищённых env-файлов.

Прочитайте скрипт и только на **новом** сервере выполните из каталога `server`:

```bash
cd ~/source/repos/EloneAl_Remote_Public/server
sudo bash scripts/prepare-mysql-new.sh
```

Требуется доступ локального `root` к MySQL через `mysql`. Скрипт проверяет версию MySQL 8.4 и отсутствие обеих баз. При наличии существующей БД или конфигурации он **откажется** менять установку.

После выполнения создаются:

| Файл | Доступ | Назначение |
| --- | --- | --- |
| `/etc/eloneal-remote/relay.env` | root, 0600 | DSN Relay |
| `/etc/eloneal-remote/authority.env` | root, 0600 | DSN чтения реестра, отдельного выдающего сертификаты аккаунта и SQL-политики |
| `/etc/eloneal-remote/setup.env` | root, 0600 | DSN **отдельного офлайнового администратора первоначальной политики** |

Эти файлы **никогда** не загружаются в GitHub, не прикладываются к issue и не публикуются. Скрипт **не включает политику**, не создаёт CA и не запускает службу. Повторно его не выполняйте.

Контроль состава БД (без вывода секретов):

```bash
sudo mysql -N -e "SELECT TABLE_SCHEMA,COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA IN ('eloneal_remote','eloneal_authority') GROUP BY TABLE_SCHEMA;"
```

Ожидаемо: `eloneal_remote` — 7 таблиц, `eloneal_authority` — 5.

## 4. Создаём изолированные системные учётные записи и устанавливаем EXE

```bash
sudo groupadd --system eloneal-remote
sudo useradd --system --no-create-home --shell /usr/sbin/nologin \
  --gid eloneal-remote eloneal-remote
sudo useradd --system --home /var/lib/eloneal-authority \
  --shell /usr/sbin/nologin eloneal-authority
sudo install -d -o eloneal-authority -g eloneal-authority \
  -m 0700 /var/lib/eloneal-authority

sudo install -o root -g root -m 0755 /tmp/er-product-relay /usr/local/bin/er-product-relay
sudo install -o root -g root -m 0755 /tmp/er-product-authority /usr/local/bin/er-product-authority
sudo install -o root -g root -m 0755 /tmp/er-selfhost-policy /usr/local/bin/er-selfhost-policy
```

Этот блок рассчитан на первое создание пользователей; для существующих пользователей соответствующие `useradd/groupadd` надо пропустить. **Не создавайте заранее** дочерний каталог `/var/lib/eloneal-authority/credentials` — его создаёт `-mode init`.

## 5. TLS-сертификаты и DNS

Нужны **два раздельных публичных TLS-сертификата с разными закрытыми ключами**:

1. `remote.example.com` — Relay.
2. `authority.remote.example.com` — **только для independent discovery**. У discovery-сертификата должен быть **ровно один DNS SAN**, равный этому имени; не wildcard, не сертификат сразу для нескольких DNS.

Выдайте сертификаты доверенным ACME-клиентом (например, Certbot). Для HTTP-01 требуется доступный снаружи TCP 80 и оба DNS-имени, указывающие на ваш сервер. Например, на **новом** сервере без другого веб-сервера на порту 80:

```bash
sudo apt-get install -y certbot
sudo certbot certonly --standalone -d remote.example.com
sudo certbot certonly --standalone -d authority.remote.example.com
```

Эти две операции должны выдать **разные** сертификаты и ключи. Для сети без доступного порта 80 используйте DNS-01 и ACME-клиент вашего провайдера. Сертификаты нельзя просто создать локальным самоподписанным CA и считать эквивалентом общедоступного доверия.

Для Relay поместите защищённые копии сертификата и ключа:

```bash
sudo install -d -o root -g eloneal-remote -m 0750 /etc/eloneal-remote/tls
sudo install -o root -g eloneal-remote -m 0640 \
  /etc/letsencrypt/live/remote.example.com/fullchain.pem \
  /etc/eloneal-remote/tls/fullchain.pem
sudo install -o root -g eloneal-remote -m 0640 \
  /etc/letsencrypt/live/remote.example.com/privkey.pem \
  /etc/eloneal-remote/tls/privkey.pem
```

Если ACME-клиент размещает сертификаты по другим путям, измените команды. Здесь **нет автоматического обновления копий**: при продлении сертификата потребуется безопасно обновить копии и перезапустить соответствующую службу.

## 6. Одноразовая инициализация собственного Authority

**Важно:** в `-authority` ниже указывается **обычное имя Relay** с портом Authority. Отдельное имя `authority.remote.example.com` используется **только для независимого discovery-SNI**. Это следует из действующего клиентского протокола и серверной проверки origin.

```bash
sudo -u eloneal-authority /usr/local/bin/er-product-authority \
  -mode init \
  -dir /var/lib/eloneal-authority/credentials \
  -relay https://remote.example.com:43871 \
  -authority https://remote.example.com:43872
```

Создаются закрытые ключи CA, leaf-сертификат и `trusted-deployment.json` с новым **случайным deployment ID**. На этом этапе клиентские устройства не зарегистрированы. **Никогда не повторяйте init** на существующей установке: ключи и ID deployment должны переживать обновление бинарников.

Копируем только публичный JSON для обработки discovery на Relay:

```bash
sudo install -o root -g root -m 0644 \
  /var/lib/eloneal-authority/credentials/trusted-deployment.json \
  /etc/eloneal-remote/trusted-deployment.json
```

Устанавливаем отдельный сертификат discovery:

```bash
sudo install -o eloneal-authority -g eloneal-authority -m 0600 \
  /etc/letsencrypt/live/authority.remote.example.com/fullchain.pem \
  /var/lib/eloneal-authority/credentials/discovery-cert.pem
sudo install -o eloneal-authority -g eloneal-authority -m 0600 \
  /etc/letsencrypt/live/authority.remote.example.com/privkey.pem \
  /var/lib/eloneal-authority/credentials/discovery-key.pem
```

Не копируйте приватные файлы `*.pk8` на Relay или Windows-устройства. У Relay только публичный профиль `trusted-deployment.json`.

## 7. Первичная политика Authority для attended-сеансов

Отдельная база Authority пока **не содержит** metadata конкретного deployment. Для новой установки в `main` добавлена команда `er-selfhost-policy`.

Штатный текущий `product Authority` использует `NewAttendedPolicy`: при выполнении условий TLS/сертификатов, текущих привязок устройств и согласия на подключение он не требует заранее созданного положительного `session_installations`. Это **attended/self-hosted политика**, а не утверждение о криптографически доказанной защите от клонирования устройства. Администратор **явно** выбирает этот режим только один раз при новой установке.

Проверив выбранные DNS-имена, сертификаты и границы сети, выполните:

```bash
sudo bash -c '
set -a
. /etc/eloneal-remote/setup.env
set +a
exec /usr/local/bin/er-selfhost-policy \
  -action init-attended \
  -deployment-file /var/lib/eloneal-authority/credentials/trusted-deployment.json \
  -epoch 1 -confirm-attended
'
```

Скрипт читает защищённый JSON, проверяет **пустоту всех пяти таблиц** и создаёт одну запись политики с `epoch=1`, `policy_revision=1`, `quarantined=0`. Он откажется повторно настраивать существующую или частично используемую базу. **Он не изменяет существующие записи устройств, не отключает проверки сертификатов и не запускает службы.**

Встроенная команда `-action status` читает политику; `-action quarantine` умеет **только выключать** допуск, с SQL-аудитом. Автоматического снятия карантина или перезапуска на старых ключах нет. Для восстановления нужен отдельный осознанный административный процесс.

## 8. Окончательная конфигурация Relay

`prepare-mysql-new.sh` уже поместил DSN в `/etc/eloneal-remote/relay.env`. Теперь дополните этот root-only файл своими параметрами:

```ini
ELONEAL_SERVER_IDENTITY=remote.example.com
ELONEAL_TLS_LISTEN_ADDR=10.42.0.10:43871
ELONEAL_TLS_CERT_FILE=/etc/eloneal-remote/tls/fullchain.pem
ELONEAL_TLS_KEY_FILE=/etc/eloneal-remote/tls/privkey.pem
ELONEAL_PRODUCT_RELAY=1
ELONEAL_ROUTER_PERIMETER_PILOT=1
ELONEAL_TRUST_CONFIG_FILE=/etc/eloneal-remote/trusted-deployment.json
```

**Не создавайте второй `relay.env` вместо первого:** сохраните уже сгенерированный DSN и добавьте эти строки. Убедитесь, что приложение действительно слушает указанный IP, а внешний firewall обеспечивает perimeter. DNS должен совпадать с SAN сертификата Relay.

`/etc/eloneal-remote/authority.env` уже содержит DSN отдельных аккаунтов и `ELONEAL_PRODUCT_AUTHORITY_EPOCH=1`. Для текущей версии остальные runtime-параметры передаются Authority через аргументы `-mode/-dir/-listen`.

## 9. Службы systemd

Пример `/etc/systemd/system/eloneal-remote.service`:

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

Пример `/etc/systemd/system/eloneal-authority.service`:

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

Замените `10.42.0.10` на IP настоящего приватного интерфейса. Запускать службы до настройки DNS, TLS, firewall и базы **не надо**.

После завершения настройки, на **новом** сервере:

```bash
sudo systemd-analyze verify /etc/systemd/system/eloneal-remote.service /etc/systemd/system/eloneal-authority.service
sudo systemctl daemon-reload
sudo systemctl enable --now eloneal-authority.service eloneal-remote.service
```

Эти команды **не выполнялись автоматически** и не являются подтверждением успешной установки.

## 10. Диагностика

```bash
systemctl --no-pager status eloneal-remote.service eloneal-authority.service
sudo journalctl -u eloneal-remote.service -n 100 --no-pager
sudo journalctl -u eloneal-authority.service -n 100 --no-pager
sudo ss -lntp
curl --tlsv1.3 --fail-with-body https://remote.example.com:43871/v1/hello
curl --tlsv1.3 --fail-with-body https://authority.remote.example.com:43872/v1/deployment
```

Последняя команда проверяет только **публичный discovery**; запросы на Authority, связанные с устройствами/разрешением сеансов, дополнительно требуют mTLS и действующих сертификатов. В текущем коде поле `remote_access_enabled` диагностического `/v1/hello` может показывать `false` даже при включённом product-маршрутизаторе; это не единственный критерий успешного запуска.

**Типичные причины отказа:** неверный DNS SAN или просроченный сертификат; нет указанного приватного IPv4; не совпадает authority-port при init; просрочен срок действия TLS leaf; в БД Authority не создан deployment; неверный `epoch`; неправильно предоставлены SQL-grants; публичный discovery сертификат содержит более одного DNS SAN или его ключ недоступен службе.

## 11. Важные ограничения и дальнейшая эксплуатация

1. **Эта установка — новый код после релиза alpha.9.** Потребуется выполнить сборку владельцем и пройти хотя бы одну установку на чистой Ubuntu. До такой проверки инструкция — **кандидат**, а не обещание гарантированного результата.
2. Предложенная начальная политика — штатный **attended** режим, полагающийся на локальное согласие и действующую TLS-идентичность. Он не предоставляет управляемую историю каждой физической установки и не доказывает невозможность клонирования.
3. MySQL-скрипт устанавливает отдельные SQL-права по используемым запросам. Для удалённой БД, TLS к MySQL, нестандартных DNS/IP и политики firewall потребуется адаптация под свою инфраструктуру.
4. После ACME-продления **нужно обновить локальные копии** обоих публичных сертификатов и перезапустить соответствующую службу. Автоматическое продление/горячее обновление ещё не реализовано.
5. Защищённо сохраняйте **обе MySQL-базы**, каталог `/var/lib/eloneal-authority/credentials`, root-owned env-файлы, публичный deployment-профиль и историю административных решений. Восстановление из бэкапа Authority нельзя приравнивать к обычному безопасному откату: нужна отдельная процедура согласования непрерывности доверия.
6. **Не редактируйте наугад `session_meta`**, не повторяйте инициализацию на работающем сервере, не применяйте `mysqldump --no-data` с `DROP TABLE` как миграцию и не отключайте TLS/Authority при ошибках запуска.

Ссылки: [Self-hosting](../operations/self-hosting.md), [Windows-клиент](../user-guide/windows.md), [Публичный выпуск alpha.9](https://github.com/OneATV/EloneAl_Remote_Public/releases/tag/v0.1.0-alpha.9-public.1).
