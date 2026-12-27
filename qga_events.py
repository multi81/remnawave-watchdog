"""Classify QEMU journal messages locally. Transport only event codes and times."""
import datetime as dt
import json
import re
import sys
import time

LABELS = {}
NAMES = {}
MSK = dt.timezone(dt.timedelta(hours=3))


def clock(ts, fmt='%H:%M:%S'):
    return dt.datetime.fromtimestamp(ts, MSK).strftime(fmt)


# Finite wire vocabulary. Never use text from command arguments as a label.
COMMANDS = {
    "shutdown": ("🔵", "Запрос выключения", "Гипервизор запросил выключение. Сверьте с журналом загрузок."),
    "secrets": ("🔴", "Признаки поиска секретов", "Есть признаки обращения к токенам, ключам, паролям или кошелькам. Получение данных не доказано."),
    "secrets_vpn": ("🔴", "Признаки поиска секретов и VPN", "Есть признаки поиска учётных данных и проверки VPN. Утечка не подтверждена."),
    "vpn": ("🟠", "Проверка VPN и REALITY", "Упомянут VPN-процесс и REALITY. Возможна проверка настроек VPN."),
    "vpn_probe": ("🟠", "Признаки поиска VPN", "Команда упоминает VPN-программы и проверку процессов или конфигураций."),
    "net_set": ("🔵", "Назначение IP и смена шлюза", "Команда добавляет адрес и меняет маршрут по умолчанию. Проверьте адрес ноды и DNS."),
    "net_drop": ("🔵", "Удаление адреса с интерфейса", "Команда содержит удаление IPv4. Успех операции по журналу вызовов не установить."),
    "net": ("🔵", "Изменение настроек сети", "Запрошено изменение адреса, маршрута, интерфейса или сетевой конфигурации."),
    "password": ("🟡", "Запрос смены пароля", "Зафиксирован запрос смены пароля. Проверьте, планировалась ли операция."),
    "package": ("🟡", "Работа с системными пакетами", "Обнаружена команда установки, удаления или обновления пакетов."),
    "service": ("🟡", "Обращение к системным службам", "Команда обращается к менеджеру служб. Изменение состояния не подтверждено."),
    "svc_change": ("🟡", "Изменение работы службы", "Есть команда запуска, остановки, перезапуска или изменения автозапуска службы."),
    "write": ("🟡", "Запрос записи файла", "Получен запрос записи файла через QEMU."),
    "file": ("🟡", "Запрос доступа к файлу", "Получен запрос открытия файла через QEMU."),
    "probe_sys": ("🟢", "Проверка ресурсов VPS", "Известная команда чтения загрузки, памяти или состояния дисков."),
    "opaque": ("⚪", "Команда разобрана не полностью", "Неизвестный формат, повреждённое кодирование или превышен лимит разбора. Нужна проверка журнала."),
    "exec": ("⚪", "Неизвестная команда QEMU", "Назначение guest-exec не установлено. Проверьте журнал qemu-ga на VPS."),
}
LABELS.update({kind:icon+" "+title for kind,(icon,title,_) in COMMANDS.items()})

import base64
import binascii

_CMD_BLOCK = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{8,}={0,2}(?![A-Za-z0-9+/_=-])")
def _plain(token):
    raw=base64.b64decode(token + '='*(-len(token)%4),altchars=b'-_',validate=True)
    s=raw.decode('utf8')
    if not s or '\0' in s:raise ValueError('not text')
    return s

def _known(command):
    if re.fullmatch(r'(?:/usr/bin/|/bin/)?(?:df -h|free -[mh]|uptime|lsblk|cat /proc/loadavg)',command[1:-1] if len(command)>1 and command[0]==command[-1]=='"' else command):
        return "probe_sys"
    return None

def _expand(command):
    # Bounded processing of untrusted data. No shell, eval, network or file I/O.
    layers=[command]
    frontier=[command]
    left=98304
    tries=0
    partial=False
    for depth in range(3):
        nxt=[]
        for text in frontier:
            marker=bool(re.search(r'(?i)\b(?:base64|b64decode|frombase64string|encodedcommand)\b|(?:^|\s)-enc\b',text))
            if not marker:continue
            if depth==2:
                partial=True
                continue
            found=False
            for match in _CMD_BLOCK.finditer(text):
                value=match[0]
                if value.lower() in ('frombase64string','encodedcommand','b64decode'):continue
                tries+=1
                if tries>32 or len(value)>left:return layers,True
                left-=len(value)
                try:child=_plain(value)
                except (ValueError,binascii.Error):continue
                found=True
                layers.append(child)
                nxt.append(child)
            if not found:partial=True
        frontier=nxt
    return layers,partial

def _describe(cmd):
    if len(cmd)>65536:
        layers=[cmd[:32768],cmd[-32768:]]
        partial=True
    else:
        try:
            known=_known(cmd)
            if known:return known
        except (ValueError,binascii.Error):
            pass
        layers,partial=_expand(cmd)
    text='\n'.join(layers).lower()
    software=bool(re.search(r'\b(?:sing-box|xray|v2ray|rw-core|tuic|hysteria2?)\b',text))
    vpn=software and ('reality' in text or bool(re.search(r'\b(?:pgrep|ps|pidof|find|grep|config|sni)\b|/proc/',text)))
    if re.search(r'(?:/etc/shadow\b|/\.ssh/|\.ssh/(?:id_|authorized_keys)|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\b(?:wallet(?:\.dat)?|mnemonic|seed[ _-]?phrase|private[ _-]?key|bot[ _-]?token|api[ _-]?(?:token|key)|aws_secret_access_key|cloudflare_api_token|telegram_token|access_token|secret_key)\b|(?:cat|grep|find|cp|tar)\b[^\n]{0,180}(?:\.env\b|\.pem\b|password|token|keyring|/etc/passwd))',text):
        return "secrets_vpn" if vpn else "secrets"
    if vpn:return "vpn" if 'reality' in text else "vpn_probe"
    if re.search(r'\b(?:chpasswd|passwd)\b',text):return "password"
    if re.search(r'\bip\s+(?:-4\s+)?addr(?:ess)?\s+add\b',text) and re.search(r'\bip\s+(?:-4\s+)?route\s+(?:replace|add)\s+default\b',text):return "net_set"
    if re.search(r'\bip\s+(?:-4\s+)?addr(?:ess)?\s+del(?:ete)?\b',text):return "net_drop"
    if re.search(r"\bip\s+(?:-\w+\s+)?(?:addr(?:ess)?|route|link|rule)\s+(?:add|del|replace|flush|set|change)\b|\bnetplan\s+apply\b|\bcloud-init\s+clean\b",text):return "net"
    if re.search(r'\b(?:apt(?:-get)?|yum|dnf|apk|zypper|dpkg)\b[^\n;]{0,90}\b(?:install|add|update|upgrade|remove|purge|dist-upgrade)\b',text):return "package"
    if re.search(r'\b(?:service|systemctl)\b[^\n;]{0,100}\b(?:start|stop|reload|restart|enable|disable|mask)\b',text):return "svc_change"
    if partial:return "opaque"
    if re.search(r'\b(?:systemctl|service)\s+',text):return "service"
    return "exec"

def command_report(events,now):
    # Group only within the current delivery. Never suppress a later incident.
    groups={}
    priority="🔴🟠🟡🔵⚪🟢"
    def weight(kind):return priority.index(COMMANDS[kind][0])
    for ts,node,kind in sorted(events):
        if kind in COMMANDS:groups.setdefault((node,kind),[]).append(ts)
    if not groups:return None
    roles={node for node,kind in groups}
    important=min((kind for node,kind in groups),key=weight)
    label=COMMANDS[important][0]
    name=lambda node:NAMES.get(node,node.upper())
    title=name(next(iter(roles))) if len(roles)==1 else "Сторож"
    if len(groups)==1:topic="Команда через QEMU"
    elif label in ("🔴","🟠"):topic=COMMANDS[important][1]
    else:topic="Команды через QEMU"
    first=min(t for t,_,k in events if k in COMMANDS)
    short=[f"{label} {title} · {topic}",clock(first,"%d.%m.%Y")+" · МСК"]
    details=["Сторож · расшифровка команд",clock(first,"%d.%m.%Y")+" · МСК"]
    short.append("")
    for (node,kind),times in sorted(groups.items(),key=lambda i:(min(2,weight(i[0][1])),i[1][0],i[0])):
        icon,heading,detail=COMMANDS[kind]
        stamp=clock(times[0])
        if len(times)>1:stamp+="–"+clock(times[-1])
        prefix=name(node)+" · " if len(roles)>1 else ""
        count=" ×"+str(len(times)) if len(times)>1 else ""
        short.append(f"{stamp}  {prefix}{icon} {heading}{count}")
        details.extend(["",icon+" "+name(node)+" · "+heading,detail,
                        "Время вызовов — "+", ".join(clock(t,"%d.%m %H:%M:%S") for t in times)])
    if label in ("🔴","🟠"):
        short.extend(["","Сверьте с плановыми работами. Сохраните журнал QEMU для проверки."])
    details.extend(["","Журнал фиксирует вызов, результат выполнения и инициатор могут быть неизвестны."])
    return "\n".join(short),"\n".join(details)


def classify(message):
    if isinstance(message, list) and len(message) <= 131072:
        try:
            message = bytes(message).decode('utf-8', 'replace')
        except (OverflowError, TypeError, ValueError):
            return 'opaque'
    if not isinstance(message, str):
        return None
    match = re.match(r'^(?:info:\s*)?(guest-[a-z-]+) called(?:\s*:\s*|,|$)', message)
    if not match:
        return None
    action = match[1]
    if action == 'guest-exec':
        return _describe(message[match.end():])
    return {'guest-set-user-password': 'password', 'guest-file-write': 'write',
            'guest-file-open': 'file', 'guest-network-set-interfaces': 'net',
            'guest-shutdown': 'shutdown'}.get(action)


def extract(lines):
    for line in lines:
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get('SYSLOG_IDENTIFIER') != 'qemu-ga':
                continue
            kind = classify(row.get('MESSAGE'))
            ts = int(row['__REALTIME_TIMESTAMP']) // 1000000
            if kind and 0 < ts < 1 << 35:
                yield [ts, kind]
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            continue


def render(node, codes, now):
    if not re.fullmatch('[a-z][a-z0-9_-]{0,40}', node):
        raise ValueError('invalid label')
    events = []
    for ts, kind in codes:
        if type(ts) is not int or not now-86400 < ts <= now+30 or kind not in COMMANDS:
            raise ValueError('invalid event')
        events.append((ts, node, kind))
        if len(events) > 25:
            raise ValueError('split the batch')
    return command_report(events, now)


def send(node, codes, history=()):
    """Collector hook. History must come from the same authenticated source."""
    import probe
    import tg_reports as cards
    now = int(time.time())
    pair = render(node, codes, now)
    if not pair:
        return None
    brief, details = pair
    sections = [('Подробнее', details)]
    if history:
        previous = render(node, history, now)
        if previous:
            sections.append(('За сутки', previous[0]))
    result = cards.card(probe, brief, sections, cards.active_bot(now))
    if result is None:
        return probe.tg_send(brief + '\n\n' + details)
    return result


if __name__ == '__main__':
    for event in extract(sys.stdin.buffer):
        print(json.dumps(event))
