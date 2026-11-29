# EloneAl Remote Desktop — Windows

Desktop использует Rust, Tauri 2 и Vue 3. На 2026-11-30 реализован работающий Windows ↔ Windows удалённый доступ: экран, мышь/клавиатура, файлы, буфер обмена и постоянный пароль при разрешённой настройке.

**Текущий сборочный процесс:** [docs/build/windows.md](../../docs/build/windows.md). Команда в каталоге apps/desktop:

~~~powershell
npm.cmd ci
npm.cmd run build -- --features product-runtime
~~~

Результат: src-tauri/target/release/eloneal-desktop.exe. Сборка идёт без установочного пакета (скрипт использует --no-bundle).

Для пользователя: [Windows руководство](../../docs/user-guide/windows.md). Для сервера: [Ubuntu руководство](../../docs/installation/server-ubuntu.md).

**Ограничения:** управление повышенными окнами Windows, UAC, экран входа, Windows-служба и штатный установщик ещё не считаются реализованными. Старые документы диагностического Consent Pilot и Stage 7 сохранены отдельно как история разработки, а не как описание текущего Desktop.
