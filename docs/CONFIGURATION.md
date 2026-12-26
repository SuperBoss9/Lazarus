# Конфигурация

English: [en/CONFIGURATION.md](en/CONFIGURATION.md).

```text
Lazarus.exe
config/
  Lazarus-<имя>-<origin8>.json|.enc
  *.bak
  storage-mode.json
  history/
local/
  <machine>/
    settings.json
    rdp-temp/
```

Папка Lazarus синхронизируется. `config/` хранит общий каталог. `local/`
хранит origin, блокировку записи, временные файлы, `known_hosts` и карантин
этого ПК в `local/<machine>/`. Каталог `local/` рекомендуется исключать из
синхронизации, чтобы не гонять лишний трафик. Если папка всё же копируется,
подпапки компьютеров не затирают чужое состояние.
Открытый JSON не содержит паролей. Схема открытого каталога — версия 1.
Старые файлы locality/routes и категории адресов читаются без удаления.
