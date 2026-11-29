# Установка сервера EloneAl Remote на Ubuntu

Этот документ предназначен для администратора **собственного** сервера и опирается на реально использованные команды сборки Windows MVP (ноябрь 2026). Он не изменяет существующие установки и не обещает «одной командой» готовый production. В частности, конфигурация доверия Authority и права отдельных SQL-учётных записей зависят от развёртывания.

## 1. Что потребуется

- Ubuntu Server с systemd, доступом sudo и корректно синхронизированным временем (NTP/chrony).
- Собственное доменное имя и сертификат TLS с именем именно этого сервера; в тексте **remote.example.com** — только пример.
- Go, совместимый с версией в server/go.mod, Git, MySQL 8.4 LTS.
- Постоянное хранилище для БД, идентичностей и защищённых материалов Authority.
- Правила firewall: доступ к согласованным публичным endpoint Relay и, если требуется выбранной архитектурой, Authority. Не открывайте MySQL и административные интерфейсы в интернет.

Пример базовой подготовки ОС:

~~~bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl build-essential chrony
go version
git --version
chronyc tracking
~~~

Установите Go требуемой версии и **MySQL 8.4 LTS** из доверенных источников отдельно: пакет mysql-server из стандартного репозитория Ubuntu может устанавливать другую версию.

## 2. Получение исходников и сборка

~~~bash
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote
git switch main
cd server

# Relay (фактическая рабочая точка сборки)
go build -trimpath -ldflags "-X elonealremote/server/internal/httpapi.Version=$(cat ../VERSION)" \
  -o /tmp/er-product-relay ./cmd/er-server

# Authority (фактическая рабочая точка сборки)
go build -trimpath -o /tmp/er-product-authority ./cmd/er-authority-bootstrap
~~~

Имена выходных файлов соответствуют текущему действующему развёртыванию. Само имя бинарника **не включает** продуктовый режим: для Relay требуется настройка ELONEAL_PRODUCT_RELAY=1, для Authority — аргумент -mode product.

После подготовки конфигурации и создания служебных пользователей, но **до запуска** служб:

~~~bash
sudo install -o root -g root -m 0755 /tmp/er-product-relay /usr/local/bin/er-product-relay
sudo install -o root -g root -m 0755 /tmp/er-product-authority /usr/local/bin/er-product-authority
~~~

Не заменяйте бинарники действующего сервера без предусмотренного администратором отката.

## 3. MySQL и данные

Выделите отдельную БД и учётные записи с минимальными правами для Relay, Authority и изменения схемы. БД слушает только внутренний интерфейс; пароли, адреса подключения и секреты хранятся в root-managed EnvironmentFile, а не в Git.

В репозитории находятся последовательные **up**-миграции:

~~~text
server/migrations/mysql/0001_foundation.up.sql
server/migrations/mysql/0002_quick_devices.up.sql
server/migrations/mysql/0003_quick_device_tls.up.sql
~~~

Применять их следует по порядку к **новой подготовленной БД** под отдельной учётной записью для миграций. Перед применением дополнительных SQL-контрактов Authority сверяйте схему с используемым режимом: в репозитории присутствуют специальные SQL-материалы пилота, которые не следует выполнять как универсальные миграции.

**Не запускайте down-миграции на рабочей БД.** Нельзя инициализировать новое хранилище доверия поверх существующего: это может нарушить узнавание зарегистрированных клиентов.

## 4. Authority: изолированная служба

Рекомендуется отдельный пользователь ОС и защищённые каталоги:

~~~bash
sudo useradd --system --home /var/lib/eloneal-authority --shell /usr/sbin/nologin eloneal-authority
sudo install -d -o eloneal-authority -g eloneal-authority -m 0700 /var/lib/eloneal-authority/credentials
sudo install -d -o root -g root -m 0700 /etc/eloneal-authority
~~~

Если пользователь уже существует, команду useradd пропустите.

Для новой установки сначала требуется *однократное* создание защищённого материала доверия с помощью er-product-authority в режиме init и отдельной проверки его публичной части. **Не повторяйте init на уже работающей инсталляции.** Секретные ключи Authority не копируются на компьютеры клиентов и не публикуются в Git.

Рабочий продуктовый запуск Authority имеет форму:

~~~text
/usr/local/bin/er-product-authority -mode product -dir /var/lib/eloneal-authority/credentials -listen <private-or-approved-listen-address>
~~~

Сервису нужны защищённые параметры MySQL, доверия и выбранной политики допуска. Стандартный шаблон deploy/systemd/eloneal-authority.service относится к более раннему пилоту; не устанавливайте его без адаптации на -mode product.

## 5. Relay: изолированная служба

На работающем стенде продуктовый режим Relay включается в окружении systemd:

~~~ini
[Service]
Environment=ELONEAL_PRODUCT_RELAY=1
ExecStart=
ExecStart=/usr/local/bin/er-product-relay
~~~

Это пример **drop-in**, а не полный unit-файл. Он предполагает, что в основном unit уже заданы правильные пользователь, EnvironmentFile, рабочий каталог, TLS/доверие, сеть и доступ к MySQL. Исторический unit deploy/systemd/eloneal-remote.service содержит диагностические описание и исполняемый файл — не используйте его без адаптации.

Для собственной конфигурации оформите защищённые значения в /etc/eloneal-remote/server.env и отдельные root-owned systemd drop-in. Приватные ключи должны быть доступны только необходимому сервису. Веб-сертификат обязан соответствовать выбранному домену сервера; клиенту не нужно вручную устанавливать сторонний корневой сертификат в Windows.

## 6. systemd, сеть и диагностика

Имена действовавших служб, на которые ориентируется инструкция:

~~~text
eloneal-remote.service
eloneal-authority-pilot.service
~~~

В будущей универсальной упаковке имена могут быть унифицированы. После создания **полных** unit-файлов и защищённой конфигурации администратор запускает:

~~~bash
sudo systemctl daemon-reload
sudo systemctl enable --now eloneal-remote.service
sudo systemctl enable --now eloneal-authority-pilot.service

systemctl --no-pager status eloneal-remote.service
systemctl --no-pager status eloneal-authority-pilot.service
sudo journalctl -u eloneal-remote.service -n 80 --no-pager
sudo journalctl -u eloneal-authority-pilot.service -n 80 --no-pager
~~~

Для примеров портов используйте **43871** для Relay и **43872** для Authority, **только если** эти порты выбраны вашим развёртыванием. Уточните реальные интерфейсы прослушивания и необходимую маршрутизацию перед настройкой firewall. Не открывайте Authority наружу без явного требования и защитной политики.

## 7. Клиенты, обновление и резервное копирование

На обоих Windows-узлах в GUI укажите ваш действительный HTTPS-адрес сервера (например, https://remote.example.com:43871), дождитесь получения ID и используйте предусмотренную авторизацию удалённого сеанса. См. [инструкцию пользователя](../user-guide/windows.md).

Перед обновлением сохраняйте отдельную резервную копию MySQL, защищённых конфигураций, ключей Authority и прежних бинарников; проверьте возможность восстановления. Никогда не удаляйте записи устройств ради повторной проверки установки. После замены бинарника перезапускайте только соответствующий сервис.

### Граница готовности этого руководства

Точные **рабочие команды сборки** подтверждены историей развёртывания. Но набор переменных среды, выдача доверия, grant-ы MySQL, режим начальной активации Authority и полные unit-файлы ещё не сведены в единый публичный воспроизводимый установщик. Пока это **инженерное руководство**, а не готовый сценарий развёртывания без участия администратора. Не используйте заглушки в качестве реальных адресов или секретов.
