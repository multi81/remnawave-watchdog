# Проверка адресов нод
[English](README.en.md) · [На главную](../README.md)

Дополнения для Ubuntu с systemd, Python 3.10+ и OpenSSL 3. Команды установки выполняйте от root из корня репозитория. Сначала сохраните копию конфигурации и проверьте доступ через консоль провайдера. В примерах используются условные адреса и домены, замените их своими. В репозитории не храните инвентарь, ключи и журналы.

<a id="dns"></a>
## 1. Контроль DNS
Установите основной сборщик DDoS. Нужны dig, OpenSSH и точные имена из /etc/channel-watch/ddos.json. Для auto проверьте ключ Ed25519 через консоль провайдера. Одинаковая запись для текущего IPv4 должна быть в ddos_known_hosts и shield_known_hosts. Для нестандартного порта используйте [IP]:порт. Одна автоматическая запись на сервер.

```sh
install -d -m 700 /etc/storozh-ip /var/lib/storozh-ip /opt/storozh-ip
install -m 644 address/dnswatch.py /opt/storozh-ip/
install -m 644 address/storozh-ip.{service,timer} /etc/systemd/system/
```

Создайте /etc/storozh-ip/inventory.json. Для автоматического опроса выберите auto до инициализации ключей.

```json
[{"tag":"alpha","name":"Example","domain":"node.example.org","mode":"notify"}]
```

```sh
python3 -I -B /opt/storozh-ip/dnswatch.py init
python3 -I -B /opt/storozh-ip/dnswatch.py audit
systemctl daemon-reload
systemctl enable --now storozh-ip.timer
systemctl start storozh-ip.service
journalctl -u storozh-ip.service -n 10
```

Проверка идёт каждые пять минут через Cloudflare и Google. Доменные имена отправляются этим резолверам. Нужен ровно один публичный IPv4 от каждого. Режим auto требует двух совпадающих замеров с интервалом 150–900 секунд и успешного запроса state с закреплённым ключом. При одновременной смене трёх серверов новые переходы блокируются. Проверяйте /var/lib/storozh-ip/state.json, поле locked. Сбрасывайте блокировку только после сверки инвентаря при остановленном таймере. Уведомления используют штатный Telegram.

Только для auto после успешного аудита подключите чтение маршрутов к штатному сборщику. Настройки Shield и рабочий инвентарь остаются прежними.

```sh
install -D -m 644 address/90-storozh-ip.conf /etc/systemd/system/channel-watch-ddos.service.d/90-storozh-ip.conf
systemctl daemon-reload
```

<a id="proof"></a>
## 2. Обратная проверка mTLS
На принимающем сервере и каждой ноде установите программу и создайте отдельную пару ключей. Код отправляет только одноразовый ответ и локальный IPv4 внутри TLS 1.3. NAT или прокси с подменой источника приведут к отказу. Этот пример рассчитан на прямой IPv4.

```sh
install -d -m 755 /opt/storozh-proof /etc/storozh-proof/peers
install -m 644 address/proof.py /opt/storozh-proof/
python3 -I -B address/identity.py monitor
```

На ноде замените monitor в последней команде на её tag, например alpha. На обеих сторонах создайте /etc/storozh-proof/endpoint.json с адресом принимающего сервера и выбранным свободным портом. Сделайте публичные сертификаты и endpoint.json доступными для чтения службе DynamicUser. Ключ identity.key остаётся у root с правами 0600.

```json
{"address":"192.0.2.10","port":9443}
```

Через доверенный канал обменяйтесь только публичными identity.pem и сверьте отпечатки SHA-256. На сервере положите сертификат ноды в /etc/storozh-proof/peers/alpha.pem. На ноде положите сертификат сервера в /etc/storozh-proof/monitor.pem. Никогда не передавайте закрытые ключи. Замена сертификатов ручная, срок 365 дней.

На принимающем сервере откройте только выбранный TCP-порт согласно вашей политике. Ограничение порта текущими IP требует обновления при переезде. Публичный приёмник может испытывать нагрузку ещё до проверки сертификата.

```sh
install -m 644 address/storozh-proof-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now storozh-proof-server.service
```

На ноде

```sh
install -m 644 address/storozh-proof-client.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start storozh-proof-client.service
systemctl enable --now storozh-proof-client.timer
```

Для отчёта нужны записи auto из раздела 1. На принимающем сервере выполните `python3 -I -B /opt/storozh-proof/proof.py report`. Сверяются закреплённая личность, источник, DNS и адрес опроса. Записи старше 720 секунд получают stale. Если установлен реестр из раздела 3, расхождение с ним даёт review address. Отчёт не изменяет доступ.

<a id="trust"></a>
## 3. Разделение доверенных адресов

Только для актуального Shield из этой версии. Перед началом убедитесь, что в установленном shield-ctl есть проверка split_trust. Выполняйте на одном сервере за раз. Поддерживаются только отдельные IPv4, без подсетей внутри управляемых списков. Системные исключения Shield остаются прежними. Требуется успешная первичная синхронизация. Весь набор allow-sync.txt должен точно совпасть с объединением fixedShield и nodes. Если есть дополнительные записи, сначала выясните их назначение.

```sh
install -d -m 700 /etc/storozh-trust /opt/storozh-trust /var/lib/storozh-trust
install -m 644 address/trust.py /opt/storozh-trust/
install -m 644 address/storozh-trust.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable storozh-trust.service
systemctl enable --now storozh-trust.timer
```

Создайте /etc/storozh-trust/baseline.json. Оставьте постоянными все административные и служебные адреса. Укажите полную карту нод с общедоступными IPv4. Пример показывает структуру данных, документальные IP не пройдут проверку.

```json
{"fixedShield":["192.0.2.10"],"nodes":{"alpha":"198.51.100.15"}}
```

```sh
T=/opt/storozh-trust/trust.py
python3 -I -B "$T" stage
python3 -I -B "$T" status
```

Запишите полученный идентификатор. Откройте второе SSH-соединение. Проверьте доступность метрик, VPN и состояние shield-ctl status. До подтверждения можно немедленно отменить операцию командой undo вместо confirm. Не меняйте конфигурацию параллельно.

```sh
python3 -I -B "$T" confirm TRANSACTION_ID
```

Срок подтверждения 180 секунд, затем локальный таймер восстанавливает копию при следующем запуске. Он проверяет наличие операции каждые пять секунд. При перезагрузке незавершённое разделение отменяется до запуска Shield. Откат относится только к этой операции. Наборы nftables остаются прежними. После разделения allow-sync принимает совпадающий полный список без перезаписи, а изменения отклоняет. Автоматический перенос прав отключён.

<a id="rollback"></a>
## Возврат

- Для возврата подтверждённого разделения используйте `python3 -I -B /opt/storozh-trust/trust.py revert TRANSACTION_ID` до переустановки Shield. Требуется совпадение файлов и контрольных сумм. Копии лежат в /var/lib/storozh-trust/txn-*/. Не останавливайте сам Shield ради отката.
- Чтобы вернуть прежний опрос метрик, отключите storozh-ip.timer, удалите только добавленный 90-storozh-ip.conf и выполните systemctl daemon-reload.
- Для остановки mTLS отключите клиентские таймеры, остановите приёмник и закройте выделенный порт. Не заменяйте другие правила сети.

<a id="tests"></a>
## Тесты

Тесты используют временные файлы и локальный loopback. Нужен openssl. Подключения к рабочим серверам не требуются.

```sh
python3 test_address_dns.py
python3 test_address_tls.py
python3 test_address_trust.py
python3 test_shield_allow_sync.py
```


## Исходящий IPv4

[Контроль адресов панели и бота, проверка связи с нодами](EGRESS.md)
