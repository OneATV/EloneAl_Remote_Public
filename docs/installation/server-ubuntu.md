# EloneAl Remote — развёртывание сервера на Ubuntu

**Актуализировано: 3 декабря 2026 года. Целевая публикация: `v0.1.0-alpha.9-public.1`.**

> **Статус: инженерная инструкция, а не установка «одной командой».**
> В публичной копии есть рабочие исходники Relay/Authority и SQL-миграции основной базы `0001–0004`. Но пока нет полного опубликованного механизма первичной подготовки **отдельной базы `eloneal_authority`, записей допуска устройств и начальной политики Authority**. На совершенно чистой Ubuntu выполнить *все* шаги до рабочего удалённого сеанса, используя только эту документацию, пока нельзя. Этот пробел отмечен в разделе «Что ещё нужно реализовать». Не подменяйте его отключением проверок безопасности.

Документ предназначен для владельца нового развёртывания. **На существующем рабочем сервере не повторяйте инициализацию Authority, создание БД и миграции.** Если вы обновляете текущую систему, сначала сохраните резервные копии MySQL, ключей и защищённых конфигураций; заменяйте компоненты только с планом отката.

## 1. Архитектура и ограничения сети

| Сервис | Назначение | Пример |
| --- | --- | --- |
| Relay | Регистрация устройств, маршрутизация и пересылка трафика | `https://relay.example.com:43871` |
| Authority | Доверие, выдача сертификатов и разрешение сеансов | `https://authority.relay.example.com:43872` |
| MySQL 8.4 | Реестр устройств и отдельная база политики Authority | Только внутренняя сеть |

Примеры `*.example.com` и `10.42.0.10` **не являются работающими адресами**. Подставляйте *свои* DNS-имена и адреса интерфейсов, существующих в ОС.

- **Nginx не обязателен.** Relay и Authority самостоятельно завершают TLS 1.3 в Go. Обычный HTTP reverse proxy с завершением TLS нельзя считать эквивалентной заменой: клиент использует TLS-идентичность и доверие к конкретным endpoint.
- Для Relay переменная `ELONEAL_TLS_LISTEN_ADDR` принимает **конкретный числовой IP и порт**, а не `0.0.0.0` или DNS-имя. Наличие TLS-сертификата для публичного DNS-имени проверяется отдельно.
- Для Authority `-listen` дополнительно требуется **приватный IPv4**. В URL Authority (заданном при `init`) должен быть тот же **порт**, что и в `-listen`. Это важно для VPS, у которого есть только публичный IP: копирование примера без организации приватного интерфейса не сработает.
- Продуктовый Relay требует `ELONEAL_ROUTER_PERIMETER_PILOT=1`. Это **заявление оператора о реальном внешнем firewall/маршрутизаторе**, а не включение фильтрации в приложении. Нельзя устанавливать эту переменную вместо настройки сетевой безопасности.
- Для независимого обнаружения Authority клиент использует DNS-имя вида `authority.<домен Relay>` и порт `43872`. Публичный сертификат этого имени для discovery, ключи Authority и маршрут к его HTTPS-endpoint требуют отдельной настройки.
- Не выставляйте MySQL, локальную диагностику и интерфейсы администрирования в интернет. Не открывайте Authority произвольно: публикуйте только необходимые сервису маршруты и только после настройки доверия и сетевой политики.

## 2. Системные требования

Понадобятся Ubuntu Server с `systemd`, работающими NTP/chrony, Git, Go не ниже версии из `server/go.mod` (в этой публикации — `go 1.23`), **MySQL 8.4 LTS**, доступный DNS, отдельные непривилегированные пользователи ОС и сертификаты.

На новой машине можно установить общие утилиты:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl git build-essential chrony openssl
go version
chronyc tracking
```

Go и именно MySQL 8.4 LTS установите из доверенных пакетов, соответствующих вашей Ubuntu. `mysql-server` из стандартного репозитория может иметь **другую** версию. Не меняйте версию существующего сервера MySQL только ради этого примера.

## 3. Получение версии и сборка

Для повторения опубликованного набора фиксируйте тег, а не постоянно меняющийся `main`:

```bash
cd ~/source/repos
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote_Public
git checkout v0.1.0-alpha.9-public.1
git rev-parse HEAD

cd server
go build -trimpath \
  -ldflags "-X elonealremote/server/internal/httpapi.Version=$(cat ../VERSION)" \
  -o /tmp/er-product-relay ./cmd/er-server
go build -trimpath -o /tmp/er-product-authority ./cmd/er-authority-bootstrap
sha256sum /tmp/er-product-relay /tmp/er-product-authority
```

Исходный коммит релиза: `ff5f253225f23f19dca57b42c49d1b14b1f14d68`. Для Ubuntu x86_64 опубликованы также готовые бинарники в [GitHub Releases](https://github.com/OneATV/EloneAl_Remote_Public/releases/tag/v0.1.0-alpha.9-public.1) и файл `SHA256SUMS`. Сборка из исходников не гарантирует идентичный байтовый хеш на другой машине.

На **новом** развёртывании, после выбора пути установки:

```bash
sudo install -o root -g root -m 0755 /tmp/er-product-relay /usr/local/bin/er-product-relay
sudo install -o root -g root -m 0755 /tmp/er-product-authority /usr/local/bin/er-product-authority
```

Это **только размещение бинарников**, без запуска и без настройки сервера. Не выполняйте `install` поверх используемых сейчас исполняемых файлов без резервной копии.

## 4. Основная база MySQL

Для **новой, пустой** установки создайте базу устройств:

```bash
sudo mysql -e "CREATE DATABASE eloneal_remote CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"
```

Затем *один раз* примените миграции по порядку из каталога `server`:

```bash
cd ~/source/repos/EloneAl_Remote_Public/server
for migration in \
  migrations/mysql/0001_foundation.up.sql \
  migrations/mysql/0002_quick_devices.up.sql \
  migrations/mysql/0003_quick_device_tls.up.sql \
  migrations/mysql/0004_quick_device_expiry.up.sql
do
  sudo mysql eloneal_remote < "$migration" || exit 1
done

sudo mysql eloneal_remote -e \
  "SELECT version, applied_at FROM schema_migrations ORDER BY version;"
```

**Не запускайте этот блок повторно** на уже инициализированной БД. Миграции DDL не оформлены как универсальный идемпотентный установщик. `down`-миграции на действующей системе не применяйте.

Для приложения создаются отдельные SQL-пользователи с правами, соответствующими их операциям, и отдельный пользователь миграций. Пароли должны быть индивидуальными и храниться **вне Git**. Не используйте MySQL `root` в службах. Пример синтаксиса DSN драйвера Go:

```text
er_relay:REPLACE_WITH_STRONG_SECRET@tcp(127.0.0.1:3306)/eloneal_remote
```

Это **шаблон**, не готовая учётная запись. Имя пользователя, секрет и реальные `GRANT` необходимо подготовить администратору. DSN продуктового Authority, в отличие от основной базы, должен ссылаться на `eloneal_authority` (см. раздел 5).

**Про временные Host:** миграция `0004` добавляет `quick_devices.expires_at`. Актуальный Go-код задаёт срок **24 часа с первой регистрации** для временного Host; комментарий старой SQL-миграции про семь суток исторический и не определяет фактическую логику. Постоянные ID имеют `expires_at = NULL`.

## 5. Отдельная база Authority — текущий блокирующий этап

Режим `er-product-authority -mode product` требует **отдельную** SQL-базу `eloneal_authority` с собственным аккаунтом. Это не то же самое, что `eloneal_remote`, и миграции `0001–0004` её **не создают**.

В текущем исходном коде `server/internal/sessionauth` при запуске проверяются, в частности:

- Таблицы `eloneal_authority.session_meta`, `session_installations`, `session_requests` с точными типами, индексами и внешними ключами.
- Совпадение `deployment_id` и `epoch`, положительная `policy_revision`, отсутствие карантина.
- Разрешённые действующие привязки установок, отдельные права SQL-пользователя и возможность фиксировать уникальные запросы.

**Публичного завершённого SQL-bootstrap с наполнением этих данных и процедурой первоначального допуска устройств пока нет.** Не создавайте таблицы «по похожему примеру», не выставляйте `epoch=1` наугад и не обходите ошибку `product Authority configuration denied`: это остановка по безопасности, а не косметическая проблема. Именно эта часть должна быть дополнена в продукте для настоящей самостоятельной установки.

## 6. Первичная идентичность Authority — только для новой установки

Для нового сервера создайте отдельного пользователя и родительский каталог:

```bash
sudo useradd --system --home /var/lib/eloneal-authority \
  --shell /usr/sbin/nologin eloneal-authority
sudo install -d -o eloneal-authority -g eloneal-authority \
  -m 0700 /var/lib/eloneal-authority
```

Если пользователь уже создан, `useradd` пропустите. **Не создавайте заранее** дочерний каталог `credentials` — команда `-mode init` сама создаёт его с правами `0700` и запрещает перезапись файлов.

После окончательного выбора DNS-имён единожды выполняется:

```bash
sudo -u eloneal-authority /usr/local/bin/er-product-authority \
  -mode init \
  -dir /var/lib/eloneal-authority/credentials \
  -relay https://relay.example.com:43871 \
  -authority https://authority.relay.example.com:43872
```

Замените оба домена до выполнения. В `credentials` будут созданы `trusted-deployment.json`, `endpoint-ca-key.pk8`, `https-key.pk8` и `https-leaf.der`. Последний сертификат относится к **собственному центру доверия Authority**, а не автоматически к публичному сертификату Relay.

**Нельзя повторять `init`** при обновлении или перезапуске: это привело бы к смене доверия и нарушению существующих регистраций. Каталог целиком включается в защищённое резервное копирование.

Для независимого HTTPS-discovery с SNI предусмотрены отдельные `discovery-cert.pem` и `discovery-key.pem` в этом каталоге: сертификат должен иметь SAN **точно** `authority.relay.example.com`, без wildcard. Пара файлов должна быть полной, защищённой и доступной пользователю Authority. Генератор/автоматическая выдача этих файлов в опубликованном серверном установщике пока не предусмотрены. Нельзя считать наличие `trusted-deployment.json` достаточным для первого подключения внешних клиентов.

## 7. Конфигурация Relay: обязательные параметры

Исходник: `server/cmd/er-server/main.go`. В продуктовом режиме обязательны:

| Переменная | Назначение |
| --- | --- |
| `ELONEAL_MYSQL_DSN` | DSN пользователя основной базы `eloneal_remote` |
| `ELONEAL_SERVER_IDENTITY` | DNS-имя Relay, совпадающее с сертификатом |
| `ELONEAL_TLS_LISTEN_ADDR` | Конкретный числовой IP:порт |
| `ELONEAL_TLS_CERT_FILE` / `ELONEAL_TLS_KEY_FILE` | Цепочка сертификата Relay и приватный ключ |
| `ELONEAL_PRODUCT_RELAY=1` | Включает продуктовые маршруты |
| `ELONEAL_ROUTER_PERIMETER_PILOT=1` | Требует **реального** firewall-периметра |

Пример формата файла `/etc/eloneal-remote/relay.env`:

```ini
ELONEAL_MYSQL_DSN="er_relay:REPLACE_SECRET@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_SERVER_IDENTITY=relay.example.com
ELONEAL_TLS_LISTEN_ADDR=10.42.0.10:43871
ELONEAL_TLS_CERT_FILE=/etc/eloneal-remote/tls/fullchain.pem
ELONEAL_TLS_KEY_FILE=/etc/eloneal-remote/tls/privkey.pem
ELONEAL_PRODUCT_RELAY=1
ELONEAL_ROUTER_PERIMETER_PILOT=1
```

Это **образец формата**, не готовая защищённая настройка. Файл должен быть доступен только администратору, а ключ TLS — только соответствующей службе. **Не сохраняйте образец как рабочий без замены секретов, сертификатов, IP и настройки firewall.**

`ELONEAL_TRUST_CONFIG_FILE` — *необязательная* опция публикации файла доверия на Relay. Нельзя просто подставлять в неё произвольный JSON: обработчик Relay проверяет совпадение обоих HTTPS origin с `ELONEAL_SERVER_IDENTITY`. Для независимого Authority с другим DNS-именем это отдельный вопрос совместимости, не универсальная настройка.

## 8. Конфигурация Authority: обязательные параметры

Продуктовый Authority запускается в формате:

```text
/usr/local/bin/er-product-authority -mode product -dir /var/lib/eloneal-authority/credentials -listen 10.42.0.10:43872
```

Адрес `10.42.0.10` замените приватным IP интерфейса сервера. Нужны:

| Переменная | Назначение |
| --- | --- |
| `ELONEAL_MYSQL_DSN` | SQL-доступ к основному реестру `eloneal_remote` |
| `ELONEAL_TLS_PROVISIONING_DSN` | Необязательный отдельный SQL-аккаунт для выдачи/сохранения сертификатов устройств |
| `ELONEAL_PRODUCT_AUTHORITY_DSN` | **Отдельный** аккаунт БД `eloneal_authority` |
| `ELONEAL_PRODUCT_AUTHORITY_EPOCH` | Ожидаемая проверенная эпоха этой установки |

Пара `ELONEAL_PRODUCT_AUTHORITY_DSN` и `ELONEAL_PRODUCT_AUTHORITY_EPOCH` должна быть задана **вместе**. В коде предусмотрена совместимость с более ранними `ELONEAL_CLOSED_PILOT_AUTHORITY_DSN` / `ELONEAL_CLOSED_PILOT_EPOCH`, но для новой установки предпочтительны продуктовые имена. Не используйте продуктивный MySQL-аккаунт Relay как самостоятельный аккаунт политики Authority: код отклоняет совпадение пользователей.

Обычный продуктовый запуск **не заменяет** первоначальную подготовку БД/политики из раздела 5.

## 9. Примеры systemd после завершения подготовки

Это **шаблоны сервисов**, а не команды для запуска незавершённой установки. Перед активацией настройте SQL-аккаунты, директории, доступ к ключам и настоящие env-файлы. Службам нужны собственные непривилегированные пользователи.

`/etc/systemd/system/eloneal-remote.service`:

```ini
[Unit]
Description=EloneAl Remote product Relay
Wants=network-online.target
After=network-online.target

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

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/eloneal-authority.service`:

```ini
[Unit]
Description=EloneAl Remote product Authority
Wants=network-online.target
After=network-online.target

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

[Install]
WantedBy=multi-user.target
```

Для Relay создайте `eloneal-remote` как отдельного пользователя ОС, подготовьте `/etc/eloneal-remote` с правами `root` и защищённые env-файлы `0600`. Для Authority `authority.env` должен содержать параметры из раздела 8 с **реальными** SQL-учётными данными и проверенной эпохой. Конкретный способ выдачи прав на сертификаты и директории зависит от выбранной установки.

Лишь **после** подготовки базы `eloneal_authority` и доверия можно применять unit-файлы:

```bash
sudo systemd-analyze verify /etc/systemd/system/eloneal-remote.service /etc/systemd/system/eloneal-authority.service
sudo systemctl daemon-reload
sudo systemctl enable --now eloneal-authority.service eloneal-remote.service
```

Ни `systemd-analyze verify`, ни успешная сборка Go **не доказывают**, что схема разрешений и TLS готовы.

## 10. Диагностика

На уже настроенном сервере:

```bash
systemctl --no-pager status eloneal-remote.service eloneal-authority.service
sudo journalctl -u eloneal-remote.service -n 100 --no-pager
sudo journalctl -u eloneal-authority.service -n 100 --no-pager
sudo ss -lntp
```

Для проверки TLS Relay с доверенного клиента (подставьте реальное имя):

```bash
curl --tlsv1.3 --fail-with-body https://relay.example.com:43871/v1/hello
```

Маршрут `/v1/hello` возвращает информацию о версии и identity. **Не считайте поле `remote_access_enabled` достоверным тестом готовности всех продуктовых потоков**: в текущей реализации hello-ответа оно может оставаться `false` и в продуктовом режиме.

| Сообщение | Что проверить |
| --- | --- |
| `missing ELONEAL_MYSQL_DSN or ELONEAL_SERVER_IDENTITY` | Основной DSN и DNS-identity |
| `TLS configuration invalid` | Файлы сертификата, ключ, срок и SAN DNS-имени |
| `product relay requires the configured firewall perimeter` | Реальное ограничение доступа и флаг режима |
| `explicit private IPv4 listen address required` | Приватный IPv4 на интерфейсе Authority |
| `authority origin port does not match listener` | URL, сохранённый при `init`, и порт `-listen` |
| `certificate registry unavailable` | Миграция `0003` и SQL-права для `quick_device_tls` |
| `product Authority configuration denied` | Отдельная БД, проверенная схема, epoch, grants, записи политики |

Не отключайте проверки TLS/Authority и не заменяйте `https` на `http` ради прохождения запуска.

## 11. Что ещё нужно реализовать для полноценного self-hosting

В следующей продуктовой версии должны появиться:

1. **Установочный SQL для `eloneal_authority`:** точная схема, ограничения и правомерное начальное состояние, подготовка отдельных SQL-аккаунтов.
2. **Администраторский bootstrap политики:** выпуск/привязка deployment, установка epoch и проверенных устройств, документированный способ разрешать/отзывать установки без ручного изменения таблиц.
3. **Согласованное обнаружение Authority:** отдельный DNS/SNI/cert и воспроизводимый выпуск публичного профиля доверия при первом подключении.
4. **Шаблоны защищённого systemd-развёртывания и настройки сетевого периметра**, соответствующие реальным разрешениям пользователя и каталогов.
5. **Проверка установки с нуля владельцем проекта**, а затем отдельный выпуск, где это будет гарантированным поддерживаемым сценарием.

До появления этих частей не следует обещать установку рабочего Relay+Authority с нуля по одним только четырём текущим миграциям. Для действующего сервера обновляйте код и конфигурацию отдельно, без переинициализации CA, ID или записей MySQL.

**Ссылки:** [Windows-клиент](../user-guide/windows.md) · [Сборка Windows](../build/windows.md) · [Self-hosting](../operations/self-hosting.md) · [Политика безопасности](../../SECURITY.md).
