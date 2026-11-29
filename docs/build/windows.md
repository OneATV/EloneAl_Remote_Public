# Сборка EloneAl Remote для Windows

Инструкция относится к основной ветке main и действующему Windows ↔ Windows MVP.

## Требования

- Windows x64.
- Rust (stable; target x86_64-pc-windows-msvc), Cargo.
- Microsoft Visual Studio Build Tools с компонентами **Desktop development with C++**, MSVC и Windows SDK.
- Node.js с npm.
- Microsoft Edge WebView2 Runtime (обычно уже установлен в современных Windows).
- Git и доступ к зависимостям npm/Cargo при первой сборке.

Проект Desktop использует **Tauri 2, Rust и Vue 3**. В apps/desktop/src-tauri существует отдельный Cargo workspace и собственный Cargo.lock. Не удаляйте lock-файлы ради повторной сборки.

## Получение main

В PowerShell из удобного для вас каталога:

~~~powershell
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote
git switch main
~~~

Для обновления существующей локальной копии:

~~~powershell
git pull --ff-only origin main
~~~

Не создавайте новую ветку только ради обычной сборки.

## Сборка рабочего продуктового EXE

~~~powershell
cd apps/desktop
npm.cmd ci
npm.cmd run build -- --features product-runtime
~~~

Это **фактически применённая команда** для Windows MVP. Использование npm.cmd вместо npm удобно при ограничениях политики PowerShell на npm.ps1.

Результат сборки без инсталлятора:

~~~text
apps/desktop/src-tauri/target/release/eloneal-desktop.exe
~~~

Скрипт npm build выполняет Tauri build **с --no-bundle**; он собирает EXE, но не MSI/NSIS. Для отдельного подписанного установщика потребуются настройки packaging, code signing и выпускной процесс — сейчас их готовность не заявлена.

## Первый запуск

- Запускайте приложение под нужной учётной записью Windows.
- Укажите адрес **своего** сервера, например https://remote.example.com:43871 (только пример; не действующий сервис).
- Для двух ПК требуются две самостоятельные идентичности. Не копируйте защищённую Windows DPAPI identity с одного компьютера на другой.
- Постоянный пароль и возможность подключения без подтверждения включайте только для доверенного устройства.

Сборку и запуск выполняет владелец проекта/администратор. Не требуется запускать лаборатории и специальные исторические стадии ради обычной продуктовой сборки. Текущие ограничения (UAC и административные окна) описаны в [руководстве пользователя](../user-guide/windows.md).
