# TG WS Proxy (Windows)

SOCKS5-прокси для Telegram Desktop. Работает на Windows 10/11.

Версия для Linux https://github.com/SergeyNemo/tg-ws-proxy-console-Linux

## Требования

- Windows 10/11;
- Python 3.10+ (при установке отметьте «Add Python to PATH»).

## Установка

1. Откройте командную строку в папке проекта.
2. Установите зависимости:

```cmd
pip install -r requirements.txt
```

3. Создайте конфиг из шаблона:

```cmd
copy config\config.example.json config\config.json
```

4. Откройте `config\config.json` и задайте `host`, `port`, `username`
   и `password`. Если прокси нужен только на этом компьютере, оставьте
   `"host": "127.0.0.1"`. Чтобы подключаться с телефона или других
   устройств, укажите в `host` IP этого компьютера (например `192.168.0.33`).

## Запуск

Двойной щелчок по `start-proxy.bat`. (  _Так как используется zapret, должен заработать youtube_)

Скрипт:

- запрашивает права администратора (они нужны zapret);
- запускает `zapret\winws-core.bat` в фоне, лог - `logs\zapret.log`;
- запускает прокси, лог - `logs\proxy.log`;
- при закрытии окна или Ctrl+C останавливает и zapret, и прокси.

## Запуск через exe

Собрать exe можно только там, где уже установлен Python:

```cmd
build.bat
```

Получится `dist\windows.exe`. Готовый exe можно перенести на компьютер без
Python — запускать его нужно из папки проекта. Exe работает так же, как
`start-proxy.bat`: сам запросит права администратора и запустит всё нужное.

## Настройка Telegram Desktop

**Настройки → Продвинутые → Тип соединения → SOCKS5**. Хост — `127.0.0.1`
или IP из `config.json`, порт, логин и пароль — те, что заданы в конфиге.

## Если не работает

1. Проверьте, что в `config.json` включены `cfproxy_enabled` и `cfproxy_priority`.
2. Попробуйте `"cfproxy_sni": "apex"`.
3. Перезагрузите компьютер, если недавно менялась сеть.

## Лицензия и авторство

- `tg-ws-proxy` - форк [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy). Лицензия MIT.
- `winws.exe` (движок) - [bol-van/zapret](https://github.com/bol-van/zapret) Лицензия MIT, Copyright (c) 2016-2024 bol-van.
- Скрипты и настройки zapret для Windows - [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) Лицензия MIT.
- Изменения и доработки этого форка - MIT.

Полные тексты лицензий: [LICENSE](LICENSE).
