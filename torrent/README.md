# Ловец торрентов
[English](README.en.md) · [Сторож](../README.md)

Счётчик выключен по умолчанию. Он читает /var/log/remnanode/access.log с числовым email Xray. Учитывает число адресов и портов, частоту событий, метки TORRENT, обращения к трекерам и серверам DHT. Учитывает и признаки игр. Балл не доказывает скачивание. Модуль не анализирует содержимое пакетов и не блокирует пользователей.

## Перед запуском

Нужны работающие probe, Telegram, Shield с обработчиком кнопок, scanlists и маячок ноды. Для имён и кнопок нужен уже настроенный доступ panel_users.json только на чтение. Без него возможен показ номера. Ограничьте доступ к чату, маячку и файлам состояния. В разделе torrent маячка видны счётчики и недельные псевдонимы. На Стороже возможна привязка к аккаунту. В Linux служба проверяет владельца /var/lib/channel-watch/torrent_labels.jsonl, устанавливает права 0600 и отклоняет ссылки. Для автоматической очистки укажите в torrent.json параметр `label_retention_days` от 7 до 3650 дней. По умолчанию 0 сохраняет все метки. Пробный запуск ничего не удаляет. Перед включением очистки сделайте копию файла.

Сначала сохраните закрытую копию заменяемых файлов, настроек, ключей и юнитов. Пример для одной новой ноды, Bash от root из корня релиза на каждой машине. При наличии своих изменений сначала сравните файлы. Замените edge1 во всех командах. Для ключа берётся первое слово имени ноды в нижнем регистре, 1–16 латинских букв или цифр. Оно должно быть уникальным.

## На Стороже


```bash
install -m 755 torrentwatch.py shieldbot.py /opt/channel-watch/
install -m 644 torrent/channel-watch-torrent.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl try-restart channel-watch-shieldbot.service
cd /opt/channel-watch
python3 - <<'PY'
import os, secrets, torrentwatch as tw
from pathlib import Path
os.umask(0o077)
master = Path('/etc/channel-watch/torrent.key')
if not master.exists():
    with master.open('x') as out:
        out.write(secrets.token_hex(32))
key = tw.load_key()
if key is None:
    raise SystemExit('Invalid master key')
label = tw.node_label('edge1')
with Path('/root/edge1.key').open('x') as out:
    out.write(tw.node_key(key, label).hex())
PY
```

Общий ключ хранится только на Стороже (root, 0600). Передайте только /root/edge1.key на выбранную ноду по SSH с заранее проверенным ключом хоста в /root/edge1.key. После установки удалите обе временные копии ключа ноды.

## На ноде

```bash
install -m 755 node_beacon.py /opt/node-beacon/
install -d -m 700 /etc/node-beacon
install -m 600 /root/edge1.key /etc/node-beacon/torrent.key
install -d /etc/systemd/system/node-beacon.service.d
install -m 644 torrent/node-beacon.conf /etc/systemd/system/node-beacon.service.d/80-torrent.conf
systemctl daemon-reload
systemctl start node-beacon.service
systemctl show node-beacon.service -p Result
```

Проверьте Result=success. На Стороже после следующего опроса маячка выполните пробный запуск. Он может запросить имена у панели, но не отправляет сообщение и не сохраняет баллы.

```bash
python3 -B /opt/channel-watch/torrentwatch.py --dry --summary
```

Если нода видна и нет ошибок ключа или журнала, включите таймер на Стороже.

```bash
systemctl enable --now channel-watch-torrent.timer
systemctl list-timers channel-watch-torrent.timer
```

Необязательный файл /etc/channel-watch/torrent.json, пример для полного имени edge1

```json
{"nodes":["edge1"], "summary_hour":11, "min_score":40, "max_rows":8, "skip_ids":[], "skip_users":[], "skip_prefixes":[], "quiet_empty":false}
```

Пустой nodes включает все ноды с разделом torrent. Время московское. Исключения по имени требуют ответа панели. Для надёжного исключения укажите skip_ids. Метки доступны 36 часов. По понедельникам вместе с плановой сводкой отправляется итог за неделю при наличии меток.

## Откат

Остановите таймер командой `systemctl disable --now channel-watch-torrent.timer` и дождитесь завершения службы. На ноде уберите 80-torrent.conf, выполните `systemctl daemon-reload` и переместите /var/lib/node-beacon-torrent в закрытый архив вне этого пути после завершения маячка. Именно наличие каталога включает сбор. Запустите маячок и проверьте отсутствие раздела torrent. Восстановите прежние скрипты, ключи и юниты из копии, уберите добавленные юниты, перечитайте systemd и перезапустите обработчик кнопок. Уже отправленные сообщения и метки сохраняются.
