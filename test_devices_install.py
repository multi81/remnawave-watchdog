"""Тесты общего установщика слежения за устройствами и кнопок (devices_install.sh): синтаксис, подключение через «.»
только объявляет функции, help и пустой вызов ничего не делают на серверах, разбор параметров, строка ключа
(from=, command=, restrict, метка), безопасное добавление и снятие строки в authorized_keys, пробы отказа безобидны,
token-help без секретов и через stdin, адрес сторожа для from=, подмена имён контейнеров, откат убирает только
поставленное (файлы, ключи, строки ключей; изменённое после установки не трогается), автоматический откат программ
кнопок, если shieldbot не поднялся. ssh и systemctl — заглушки (bash): «серверы» — временные папки, пути в командах
переписываются в них; настоящие серверы, root и systemd не нужны."""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ok = 0


def check(name, cond):
    global ok
    if not cond:
        print("FAIL", name)
        sys.exit(1)
    print("OK  ", name)
    ok += 1


def src_of(name):
    return open(os.path.join(HERE, name), encoding="utf-8", newline="").read()


def p(path):
    return path.replace("\\", "/")


BASH = shutil.which("bash")
SCRIPT = p(os.path.join(HERE, "devices_install.sh"))
SRC = src_of("devices_install.sh")

# заглушка ssh: пишет вызов в журнал; «сервер» — папка $FAKE/hosts/<хост>, абсолютные пути команды переписываются в неё
FAKE_SSH = r'''#!/usr/bin/env bash
host=""; tflag=0
while [ $# -gt 0 ]; do
  case "$1" in
    -i|-p|-o|-l|-F) shift 2 ;;
    -T) tflag=1; shift ;;
    -*) shift ;;
    *) host=$1; shift; break ;;
  esac
done
h=${host#*@}
printf 'ssh %s\n' "$h" >> "$FAKE/ssh.log"
R="$FAKE/hosts/$h"
[ -d "$R" ] || { echo "fake ssh: нет хоста $h" >&2; exit 255; }
# вызов ключом сторожа (ssh -T): на «панели» — принудительная команда, как command= в authorized_keys
if [ "$tflag" = 1 ] && [ -f "$FAKE/forced.$h" ]; then SSH_ORIGINAL_COMMAND="$*" exec bash "$FAKE/forced.$h"; fi
cmd=$(printf '%s' "$*" | sed -E "s#(^|[ \"'=(>])/(etc|opt|root|var|usr/local/sbin)/#\1$R/\2/#g")
exec bash -c "$cmd"
'''
FAKE_SYSTEMCTL = r'''#!/usr/bin/env bash
echo "systemctl $*" >> "$FAKE/systemctl.log"
case "$1" in
  is-active) [ -f "$FAKE/shield_down" ] && exit 3; exit 0 ;;
esac
exit 0
'''
# docker: контейнер «запущен», если есть $FAKE/docker.<имя>; роль watch_ro — если есть $FAKE/watch_ro
FAKE_DOCKER = r'''#!/usr/bin/env bash
case "$1" in
  inspect) [ -f "$FAKE/docker.${!#}" ] && echo true || echo false ;;
  exec) [ -f "$FAKE/watch_ro" ] || exit 2 ;;
esac
'''
# python3: на Windows это заглушка магазина — подставляем тот Python, которым идут тесты
PY = p(sys.executable)
if re.match(r"^[A-Za-z]:/", PY):
    PY = "/" + PY[0].lower() + PY[2:]
FAKE_PY3 = '#!/usr/bin/env bash\nexec "%s" "$@"\n' % PY


class Env:
    def __init__(self):
        self.root = tempfile.mkdtemp()
        self.fake = os.path.join(self.root, "fake")
        self.bin = os.path.join(self.root, "bin")
        for d in (self.fake, self.bin, self.host("rf1.invalid"), self.host("panel.invalid")):
            os.makedirs(d, exist_ok=True)
        for n, t in (("ssh", FAKE_SSH), ("systemctl", FAKE_SYSTEMCTL), ("docker", FAKE_DOCKER), ("python3", FAKE_PY3)):
            self.write(os.path.join(self.bin, n), t)
            os.chmod(os.path.join(self.bin, n), 0o755)   # на Linux PATH пропускает файлы без права запуска

    def host(self, h):
        return os.path.join(self.root, "fake", "hosts", h)

    def f(self, h, path):   # путь на «сервере» → локальный
        return os.path.join(self.host(h), *path.strip("/").split("/"))

    @staticmethod
    def write(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def put(self, h, path, text):
        self.write(self.f(h, path), text)

    def read(self, h, path):
        q = self.f(h, path)
        return open(q, encoding="utf-8", newline="").read() if os.path.exists(q) else None

    def env(self, extra=None):
        e = {k: v for k, v in os.environ.items() if not k.startswith("DEV_")}
        e.update({"FAKE": p(self.fake), "FAKEBIN": p(self.bin), "MSYS_NO_PATHCONV": "1", "DI_WAIT": "0"})
        e.update(extra or {})
        return e

    def bash(self, code, extra=None, stdin=None):
        """bash с заглушками впереди PATH (Git Bash ставит свои папки первыми — поэтому PATH меняется уже внутри)."""
        full = ('FB=$FAKEBIN; if command -v cygpath >/dev/null; then FB=$(cygpath -u "$FB"); fi\n'
                'export PATH="$FB:$PATH"\n' + code)
        r = subprocess.run([BASH, "-c", full], capture_output=True, text=True, encoding="utf-8",
                           env=self.env(extra), input=stdin)
        return r.returncode, r.stdout + r.stderr

    def run(self, *args, extra=None):
        q = " ".join("'%s'" % a.replace("'", "'\\''") for a in args)
        return self.bash("bash '%s' %s" % (SCRIPT, q), extra)

    def ssh_log(self):
        q = os.path.join(self.fake, "ssh.log")
        return open(q, encoding="utf-8").read().splitlines() if os.path.exists(q) else []

    def sc_log(self):
        q = os.path.join(self.fake, "systemctl.log")
        return open(q, encoding="utf-8").read().splitlines() if os.path.exists(q) else []


HOSTS = ["--watch-host", "rf1.invalid", "--panel", "panel.invalid"]
SRCD = "source '%s'\n" % SCRIPT

# ---------- 0. заглушки действительно впереди ----------
env = Env()
rc, out = env.bash('[ "$(command -v ssh)" = "$FB/ssh" ] && [ "$(command -v systemctl)" = "$FB/systemctl" ] && echo FAKES')
check("в окружении тестов ssh и systemctl — заглушки (настоящий ssh не вызывается)", rc == 0 and "FAKES" in out)
rc, out = env.bash("ssh -l root nowhere.invalid true; echo rc=$?")
check("заглушка ssh не ходит наружу: неизвестный хост — код 255", "rc=255" in out and "нет хоста" in out)
os.remove(os.path.join(env.fake, "ssh.log"))

# ---------- 1. синтаксис, концы строк, без личного ----------
r = subprocess.run([BASH, "-n", SCRIPT], capture_output=True, text=True)
check("bash -n devices_install.sh", r.returncode == 0)
check("концы строк LF", "\r" not in SRC)
ips = set(re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", SRC))
check("адресов нет, кроме 1.1.1.1 и примеров 203.0.113.x", all(x == "1.1.1.1" or x.startswith("203.0.113.") for x in ips))
check("установщик не читает файлы с секретами (.env)", not re.search(r"(?<!\w)\.env\b", SRC))
check("метки ключей — @rf1, копии — /root/watchdog-backups/devices-*",
      "TAG_MON=channel-watch-devices@rf1" in SRC and "TAG_ACT=channel-watch-act@rf1" in SRC
      and "BASE=/root/watchdog-backups" in SRC and '"$BASE/devices-$(date' in SRC)
check("секреты не читаются: нет cat токена, .env, guard.env только test -s",
      "cat /etc/watch-act/token" not in SRC and "$TG_ENV" in SRC and not re.search(r"(cat|source|\.)\s+[\"']?\$TG_ENV", SRC))

# ---------- 2. подключение через «.» — только функции ----------
env = Env()
rc, out = env.bash(SRCD + "declare -F | grep -c ' di_\\| r_'")
check("source: функции объявлены, ничего не выполнено, ssh не вызывался",
      rc == 0 and int(out.strip().splitlines()[-1]) >= 20 and env.ssh_log() == [] and env.sc_log() == [])

# ---------- 3. help, пустой вызов, неизвестное — ничего на серверах ----------
env = Env()
rc, out = env.run("help", *HOSTS)
check("help: справка, код 0", rc == 0 and "install-monitor" in out and "rollback" in out)
rc2, out2 = env.run()
check("без аргументов: справка, код 2", rc2 == 2 and "install-buttons" in out2)
rc3, out3 = env.run("frobnicate", *HOSTS)
check("неизвестная команда: код 2", rc3 == 2 and "не знаю команду" in out3)
rc4, out4 = env.run("status", "--bogus")
check("неизвестный параметр: код 2", rc4 == 2 and "не понимаю параметр" in out4)
check("help/пусто/ошибки: ни одного вызова ssh и systemctl", env.ssh_log() == [] and env.sc_log() == [])
for cmd in ("install-monitor", "install-buttons", "status", "rollback", "sync-skip"):
    rc, out = env.run(cmd)
    check("%s без серверов — понятный отказ, без ssh" % cmd, rc == 1 and "--watch-host" in out and env.ssh_log() == [])
rc, out = env.run("status", "--watch-host", "rf1.invalid")
check("без --panel — отказ про панель", rc == 1 and "--panel" in out and env.ssh_log() == [])

# ---------- 4. разбор параметров ----------
DUMP = 'echo "W=$W_HOST:$W_PORT P=$P_HOST:$P_PORT IP=$W_IP H=$HOUR DB=$DB_C APP=$APP_C CMD=$CMD ARG=$ARG KEY=$KEY N=${#SSH_ID[@]}"'


def parse(*args, extra=None):
    q = " ".join("'%s'" % a for a in args)
    return env.bash(SRCD + "set -euo pipefail; di_parse %s; %s" % (q, DUMP), extra)


env = Env()
rc, out = parse("status", "--watch-host", "rf1.example.org:2201", "--panel", "panel.example.org")
check("ХОСТ:ПОРТ и порт по умолчанию 22", rc == 0 and "W=rf1.example.org:2201 P=panel.example.org:22" in out
      and "DB=remnawave-db APP=remnawave" in out and "H=11" in out and "N=0" in out)
rc, out = parse("rollback", "buttons", "--panel-container", "pg-main,api-main", "--summary-hour", "09",
                "--watch-ip", "203.0.113.7", "--watch-host", "local", "--panel", "203.0.113.9:22")
check("команда, слово, контейнеры, час, --watch-ip, local",
      rc == 0 and "CMD=rollback ARG=buttons" in out and "DB=pg-main APP=api-main" in out and "H=9" in out
      and "IP=203.0.113.7" in out and "W=local:22" in out)
rc, out = parse("status", "--panel-container", "pgonly")
check("--panel-container только база — API по умолчанию", rc == 0 and "DB=pgonly APP=remnawave" in out)
rc, out = parse("status", extra={"DEV_WATCH_HOST": "w.example.org:23", "DEV_PANEL": "pp.example.org",
                                 "DEV_SUMMARY_HOUR": "7", "DEV_WATCH_IP": "203.0.113.3"})
check("переменные окружения DEV_*", rc == 0 and "W=w.example.org:23 P=pp.example.org:22" in out and "H=7" in out
      and "IP=203.0.113.3" in out)
keyf = os.path.join(env.root, "admin key")
env.write(keyf, "x")
rc, out = parse("status", "--ssh-key", p(keyf))
check("--ssh-key с пробелом в пути — в массив ssh (-i, IdentitiesOnly)", rc == 0 and "N=4" in out)
for bad, why in ((("--panel", "[2001:db8::1]:22"), "IPv6"), (("--panel", "2001:db8::1"), "IPv6"),
                 (("--panel", "h.example.org:0"), "порт"), (("--panel", "h.example.org:99999"), "порт"),
                 (("--panel", "h;rm -rf /"), "не похоже"), (("--watch-host", "-oProxyCommand=x"), "не похоже"),
                 (("--summary-hour", "24"), "час"), (("--watch-ip", "300.1.1.1"), "IPv4"),
                 (("--panel-container", "db;x"), "недопустимое"), (("--ssh-key", "/nonexistent/key"), "не читается")):
    rc, out = parse("status", *bad)
    check("отказ: %s %s" % bad, rc != 0 and why in out)

# адрес из интернета
rc, out = env.bash(SRCD + 'for a in 203.0.113.5 8.8.8.8 10.1.2.3 172.20.0.1 192.168.1.1 100.64.0.1 127.0.0.1 169.254.1.1 '
                   '0.1.2.3 224.0.0.1 999.1.1.1 abc; do di_public_ip "$a" && echo "$a pub" || echo "$a no"; done')
check("di_public_ip: публичные — да, частные/CGNAT/служебные/кривые — нет",
      "203.0.113.5 pub" in out and "8.8.8.8 pub" in out
      and all("%s no" % a in out for a in ("10.1.2.3", "172.20.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1",
                                           "169.254.1.1", "0.1.2.3", "224.0.0.1", "999.1.1.1", "abc")))

# адрес для from= спрашивается у сторожа
env = Env()
env.write(os.path.join(env.bin, "ip"), '#!/usr/bin/env bash\necho "$FAKE_ROUTE"\n')
os.chmod(os.path.join(env.bin, "ip"), 0o755)
code = SRCD + "set -euo pipefail; di_parse status %s; di_watch_ip; echo IP=$W_IP"
rc, out = env.bash(code % "--watch-host rf1.invalid --panel panel.invalid",
                   {"FAKE_ROUTE": "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.44 uid 0"})
check("from=: src из ip route get на стороже", rc == 0 and "IP=203.0.113.44" in out and "ssh rf1.invalid" in env.ssh_log())
rc, out = env.bash(code % "--watch-host rf1.invalid --panel panel.invalid",
                   {"FAKE_ROUTE": "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0"})
check("from=: частный src (NAT) — стоп, просит --watch-ip", rc != 0 and "--watch-ip" in out)
rc, out = env.bash(code % "--watch-host rf1.invalid --panel panel.invalid --watch-ip 203.0.113.50", {"FAKE_ROUTE": ""})
check("from=: --watch-ip без вопросов", rc == 0 and "IP=203.0.113.50" in out)

# ---------- 5. строка ключа и authorized_keys ----------
env = Env()
rc, out = env.bash(SRCD + "di_key_line 203.0.113.5 /usr/local/sbin/watch-devices AAAAC3NzaC1lZDI1NTE5AAAAIabc channel-watch-devices@rf1")
LINE_RE = r'^from="203\.0\.113\.5",command="/usr/local/sbin/watch-devices",restrict ssh-ed25519 [A-Za-z0-9+/=]+ channel-watch-devices@rf1$'
check("строка ключа: from=адрес rf1, command=, restrict, ключ, метка", re.match(LINE_RE, out.strip()) is not None)
check("в установщике строки ключей обеих частей строятся одной функцией с from=$W_IP",
      SRC.count('di_key_line "$W_IP" /usr/local/sbin/watch-devices ') == 1
      and SRC.count('di_key_line "$W_IP" /usr/local/sbin/watch-devices-act ') == 1)

ak = os.path.join(env.root, "ak", "authorized_keys")
bdir = os.path.join(env.root, "bk")
os.makedirs(bdir)
ALIEN = "ssh-ed25519 AAAAalien1 admin@laptop\nfrom=\"198.51.100.1\" ssh-rsa AAAAalien2 other"   # без \n в конце
env.write(ak, ALIEN)
L1 = 'from="203.0.113.5",command="/usr/local/sbin/watch-devices",restrict ssh-ed25519 AAAAkey1 channel-watch-devices@rf1'


def ak_call(fn, *args):
    q = " ".join("'%s'" % a.replace("'", "'\\''") for a in args)
    return env.bash(SRCD + "B='%s'; %s %s" % (p(bdir), fn, q))


rc, out = ak_call("r_ak_add", p(ak), "mon", "channel-watch-devices@rf1", L1, "AAAAkey1")
text = open(ak, encoding="utf-8").read()
check("добавление: чужие строки как были, перевод строки дописан, наша — последней, ровно +1",
      rc == 0 and text == ALIEN + "\n" + L1 + "\n" and "строк было 2, стало 3" in out
      and os.path.exists(os.path.join(bdir, "mon.ak.before")))
rc, out = ak_call("r_ak_add", p(ak), "mon", "channel-watch-devices@rf1", L1, "AAAAkey1")
check("повтор: точно такая строка уже есть — файл не меняется", rc == 0 and "уже есть" in out
      and open(ak, encoding="utf-8").read() == text)
L2 = L1.replace("AAAAkey1", "AAAAkey2")
rc, out = ak_call("r_ak_add", p(ak), "mon", "channel-watch-devices@rf1", L2, "AAAAkey2")
text2 = open(ak, encoding="utf-8").read()
check("ключ пересоздан: своя прежняя строка (по метке) заменена, чужие на месте",
      rc == 0 and text2 == ALIEN + "\n" + L2 + "\n" and "убрана" in out)
L3 = 'from="203.0.113.5",command="/usr/local/sbin/watch-devices-act",restrict ssh-ed25519 AAAAkey3 channel-watch-act@rf1'
env.write(ak, text2 + "ssh-ed25519 AAAAkey3 no-restrictions\n")
rc, out = ak_call("r_ak_add", p(ak), "act", "channel-watch-act@rf1", L3, "AAAAkey3")
check("строка с тем же ключом без command/from/restrict — убрана, пишется правильная",
      rc == 0 and "no-restrictions" not in open(ak, encoding="utf-8").read() and open(ak, encoding="utf-8").read().endswith(L3 + "\n"))
check("добавленная строка записана в копиях (откат снимет именно её)",
      open(os.path.join(bdir, "act.ak.added"), encoding="utf-8").read() == L3 + "\n")
rc, out = ak_call("r_ak_del", p(ak), "act")
check("снятие: убрана только добавленная строка, копия сделана", rc == 0 and open(ak, encoding="utf-8").read() == text2
      and any(n.startswith("act.ak.before-rollback.") for n in os.listdir(bdir))
      and not os.path.exists(os.path.join(bdir, "act.ak.added")))
rc, out = ak_call("r_ak_del", p(ak), "act")
check("снятие ещё раз: установщик ничего не добавлял — ничего не меняется", rc == 0 and "не добавлял" in out
      and open(ak, encoding="utf-8").read() == text2)
env.write(ak, L1 + "\n")
env.write(os.path.join(bdir, "mon.ak.added"), L1 + "\n")
rc, out = ak_call("r_ak_del", p(ak), "mon")
check("снятие не опустошает файл: только наша строка — отказ, файл как был",
      rc != 0 and "НЕ изменён" in out and open(ak, encoding="utf-8").read() == L1 + "\n")
# точно такая строка была до установки (установщик её не добавлял) — откат её не трогает
bdir2 = os.path.join(env.root, "bk2")
os.makedirs(bdir2)
env.write(ak, ALIEN + "\n" + L1 + "\n")
rc, out = env.bash(SRCD + "B='%s'; r_ak_add '%s' mon channel-watch-devices@rf1 '%s' AAAAkey1; r_ak_del '%s' mon"
                   % (p(bdir2), p(ak), L1, p(ak)))
check("строка была до установки: add ничего не пишет, rollback её оставляет",
      rc == 0 and "уже есть" in out and "не добавлял" in out and open(ak, encoding="utf-8").read() == ALIEN + "\n" + L1 + "\n")
# строка с той же меткой, но с другим from= и другим ключом — другого сторожа: остаётся, с предупреждением
OTHER = L1.replace("203.0.113.5", "198.51.100.77").replace("AAAAkey1", "AAAAkeyOther")
env.write(ak, ALIEN + "\n" + OTHER + "\n")
rc, out = env.bash(SRCD + "B='%s'; r_ak_add '%s' mon channel-watch-devices@rf1 '%s' AAAAkey1; r_ak_del '%s' mon"
                   % (p(bdir2), p(ak), L1, p(ak)))
check("чужой сторож с той же меткой: его строка не заменяется и не снимается откатом, есть предупреждение",
      rc == 0 and "другого сторожа" in out and open(ak, encoding="utf-8").read() == ALIEN + "\n" + OTHER + "\n")

# ---------- 6. пробы отказа безобидны ----------
rc, out = env.bash(SRCD + 'printf "%s\\n" "${MON_BAD[@]}"; echo ---; printf "%s\\n" "${ACT_BAD[@]}"; echo ---; '
                   'printf "%s\\n" "$MON_REFUSE" "$ACT_REFUSE"')
mon_bad, act_bad, refuse = [x.strip().splitlines() for x in out.split("---")]
words = set()
for b in mon_bad + act_bad:
    words.update(re.split(r"[ ;]+", b))
check("пробы отказа: только echo BYPASS и неверные команды исполнителю (ничего не меняют)",
      words <= {"extra", "echo", "BYPASS", "status", "drop", "prune", "1", "5", "7", "x"} and len(act_bad) == 4)
check("prune в пробе — вне грамматики исполнителя (дни 7 < 30), drop — с неверной меткой",
      "prune 5 7" in act_bad and "drop 1 x" in act_bad)
check("ожидаемые отказы совпадают с текстом исполнителей",
      refuse[0] in src_of("panel_devices.sh") and refuse[1] in src_of("panel_devices_act.py"))
check("пробы уходят на rf1 через declare -p, BYPASS в выдаче — стоп",
      "declare -p MON_BAD MON_REFUSE" in SRC and "declare -p ACT_BAD ACT_REFUSE" in SRC
      and SRC.count("*BYPASS*)") == 2)

# ---------- 7. token-help ----------
env = Env()
rc, out = env.run("token-help", "--panel", "panel.example.org:2222", extra={"REMNAWAVE_API_TOKEN": "s3cr3t-value-xyz"})
check("token-help: без ssh, код 0", rc == 0 and env.ssh_log() == [])
check("token-help: значения токена нет, переменная — только именем", "s3cr3t-value-xyz" not in out
      and '"$REMNAWAVE_API_TOKEN"' in out)
lines = [x for x in out.splitlines() if "| ssh" in x]
check("token-help: две команды, токен идёт в ssh через stdin (конвейер), не в аргументах",
      len(lines) == 2 and all(re.match(r"^\s*(tr -d '\\r\\n' < \S+|printf %s \"\$REMNAWAVE_API_TOKEN\") \| ssh -p 2222 root@panel\.example\.org '", x)
                              for x in lines))
check("token-help: на панели umask 077, root, 600, пустой не пишется, печатает только число знаков",
      all(s in lines[0] for s in ("umask 077", "chmod 600 /etc/watch-act/token.new", "chown root:root",
                                  "токен пустой", "${#t}", "mv -f /etc/watch-act/token.new /etc/watch-act/token")))
rc, out = env.run("token-help")
check("token-help без параметров — заглушки адреса и порта", rc == 0 and "root@АДРЕС_ПАНЕЛИ" in out and "-p ПОРТ" in out)
rc, out = env.bash(SRCD + "di_parse token-help --panel p.example.org --ssh-key '%s'; di_token_help" % p(keyf))
check("token-help с --ssh-key — ключ в команде, в кавычках (путь с пробелом)", rc == 0 and ("-i '%s' " % p(keyf)) in out)

# ---------- 8. имена контейнеров ----------
env = Env()
rc, out = env.bash(SRCD + "di_parse status; TMPD=$(mktemp -d); di_sub_containers panel_devices.sh | sha256sum; sha256sum < '%s'"
                   % p(os.path.join(HERE, "panel_devices.sh")))
h = [x.split()[0] for x in out.strip().splitlines()]
check("контейнеры по умолчанию — файл без изменений", rc == 0 and len(h) == 2 and h[0] == h[1])
rc, out = env.bash(SRCD + "di_parse status --panel-container pg1,api1; TMPD=$(mktemp -d); di_sub_containers panel_devices_act.py")
check("свои контейнеры: в исполнителе \"remnawave-db\" → \"pg1\", \"remnawave\" → \"api1\", без порчи",
      rc == 0 and '"remnawave-db"' not in out and '"remnawave"' not in out and '"pg1"' in out and '"api1"' in out
      and "api1-db" not in out)
rc, out = env.bash(SRCD + "di_parse status --panel-container pg1; TMPD=$(mktemp -d); di_sub_containers panel_devices.sh")
check("свои контейнеры: в watch-devices remnawave-db → pg1", rc == 0 and "remnawave-db" not in out and "docker exec pg1 psql" in out)

# ---------- 9. откат убирает только поставленное ----------
env = Env()
W, P = "rf1.invalid", "panel.invalid"
env.put(W, "/opt/channel-watch/shieldbot.py", "old shield\n")
env.put(W, "/opt/channel-watch/probe.py", "probe\n")
env.put(W, "/etc/channel-watch/other.json", "{}\n")
env.put(W, "/etc/systemd/system/channel-watch-shieldbot.service", "[Service]\n")
AK0 = "ssh-ed25519 AAAAalien1 admin@laptop\nssh-ed25519 AAAAalien2 backup\n"
env.put(P, "/root/.ssh/authorized_keys", AK0)
env.put(P, "/usr/local/sbin/other-tool", "#!/bin/sh\n")

INSTALL = SRCD + r'''set -euo pipefail
di_parse status --watch-host rf1.invalid --panel panel.invalid --watch-ip 203.0.113.5
KH=/etc/channel-watch/panel_known_hosts
kb=$(di_make_key mon "$MON_KEY" "$TAG_MON")
kb2=$(di_make_key act "$ACT_KEY" "$TAG_ACT")
printf 'panel.invalid ssh-ed25519 AAAAhost\n' | rf1 "$(di_pre)
r_track mon /etc/channel-watch/panel_known_hosts; cat >> /etc/channel-watch/panel_known_hosts; r_rec mon /etc/channel-watch/panel_known_hosts"
echo dw | rf1 "$(di_pre)
r_put mon \"\$OPT/devicewatch.py\" 755"
echo '{"enabled": true}' | rf1 "$(di_pre)
r_put mon \"\$ETC/devices.json\" 644"
di_timer | rf1 "$(di_pre)
r_put mon \"\$UNITS/channel-watch-devices.timer\" 644"
di_service | rf1 "$(di_pre)
r_put mon \"\$UNITS/channel-watch-devices.service\" 644"
echo drop | rf1 "$(di_pre)
r_mkdir mon \"\$UNITS/channel-watch-devices.service.d\" 755 rmdir
r_put mon \"\$UNITS/channel-watch-devices.service.d/50-sandbox.conf\" 644"
echo '#!/bin/bash' | pnl "$(di_pre)
r_put mon /usr/local/sbin/watch-devices 755 sh"
di_ak_add mon "$TAG_MON" "$(di_key_line "$W_IP" /usr/local/sbin/watch-devices "$kb" "$TAG_MON")" "$kb"
echo 'print(1)' | pnl "$(di_pre)
r_put act /usr/local/sbin/watch-devices-act 755"
echo '{"skip_users": ["svc"], "skip_prefixes": []}' | pnl "$(di_pre)
r_mkdir act /etc/watch-act 700 rmdir
r_put act /etc/watch-act/skip.json 600"
di_ak_add act "$TAG_ACT" "$(di_key_line "$W_IP" /usr/local/sbin/watch-devices-act "$kb2" "$TAG_ACT")" "$kb2"
di_bot_swap ""
'''
rc, out = env.bash(INSTALL)
akt = env.read(P, "/root/.ssh/authorized_keys")
check("поставлено через заглушки: ключи на rf1, строки на панели, программы кнопок, прежний shieldbot в копии",
      rc == 0 and env.read(W, "/etc/channel-watch/panel_devices_ed25519") and env.read(W, "/etc/channel-watch/panel_act_ed25519")
      and akt.startswith(AK0) and akt.count("@rf1") == 2 and 'from="203.0.113.5"' in akt
      and env.read(W, "/opt/channel-watch/shieldbot.py") == src_of("shieldbot.py")
      and env.read(W, "/opt/channel-watch/devicebot.py") == src_of("devicebot.py")
      and any(x.startswith("systemctl restart channel-watch-shieldbot") for x in env.sc_log()))
bk = [d for d in os.listdir(env.f(W, "/root/watchdog-backups")) if d.startswith("devices-")]
check("один каталог копий на сервер, installed.sha256 по частям",
      len(bk) == 1 and all(os.path.exists(env.f(W, "/root/watchdog-backups/%s/%s.installed.sha256" % (bk[0], x)))
                           for x in ("mon", "act", "bot")))
# после установки: «оператор» положил токен, исполнитель завёл состояние, кто-то поправил devices.json
env.put(P, "/etc/watch-act/token", "tok\n")
env.put(P, "/var/lib/watch-act/cap.json", "{}\n")
env.put(W, "/etc/channel-watch/devices.json", '{"enabled": true, "summary_hour": 9}\n')
rc, out = env.run("rollback", *HOSTS)
check("rollback: код 0", rc == 0)
check("rollback панель: строки ключей сняты, чужие как были", env.read(P, "/root/.ssh/authorized_keys") == AK0)
check("rollback панель: исполнители и skip.json убраны, токен оператора и папка с ним оставлены (сказано), чужая программа на месте",
      env.read(P, "/usr/local/sbin/watch-devices") is None and env.read(P, "/usr/local/sbin/watch-devices-act") is None
      and env.read(P, "/etc/watch-act/skip.json") is None and env.read(P, "/etc/watch-act/token") == "tok\n"
      and "token оставлен" in out and env.read(P, "/usr/local/sbin/other-tool") == "#!/bin/sh\n")
check("rollback панель: состояние исполнителя убрано (исполнитель ставил установщик)",
      not os.path.exists(env.f(P, "/var/lib/watch-act")))
check("rollback rf1: прежний shieldbot возвращён, devicebot/devicewatch/юниты/песочница/ключи/known_hosts убраны",
      env.read(W, "/opt/channel-watch/shieldbot.py") == "old shield\n"
      and all(env.read(W, x) is None for x in (
          "/opt/channel-watch/devicebot.py", "/opt/channel-watch/devicewatch.py",
          "/etc/systemd/system/channel-watch-devices.timer", "/etc/systemd/system/channel-watch-devices.service",
          "/etc/channel-watch/panel_devices_ed25519", "/etc/channel-watch/panel_devices_ed25519.pub",
          "/etc/channel-watch/panel_act_ed25519", "/etc/channel-watch/panel_known_hosts"))
      and not os.path.exists(env.f(W, "/etc/systemd/system/channel-watch-devices.service.d")))
check("rollback rf1: devices.json менялся после установки — оставлен, с объяснением",
      env.read(W, "/etc/channel-watch/devices.json") == '{"enabled": true, "summary_hour": 9}\n' and "менялся после установки" in out)
check("rollback rf1: чужое не тронуто (probe.py, other.json, юнит shieldbot)",
      env.read(W, "/opt/channel-watch/probe.py") == "probe\n" and env.read(W, "/etc/channel-watch/other.json") == "{}\n"
      and env.read(W, "/etc/systemd/system/channel-watch-shieldbot.service") == "[Service]\n")
check("rollback: таймер выключен, shieldbot перезапущен",
      "systemctl disable --now channel-watch-devices.timer" in env.sc_log()
      and env.sc_log().count("systemctl restart channel-watch-shieldbot") >= 2)
check("rollback: каталог копий закрыт на обоих серверах",
      os.path.exists(env.f(W, "/root/watchdog-backups/%s/closed" % bk[0]))
      and any(os.path.exists(os.path.join(env.f(P, "/root/watchdog-backups"), d, "closed"))
              for d in os.listdir(env.f(P, "/root/watchdog-backups"))))
snap = env.read(P, "/root/.ssh/authorized_keys")
rc, out = env.run("rollback", *HOSTS)
check("rollback ещё раз: ничего не ломает", rc == 0 and env.read(P, "/root/.ssh/authorized_keys") == snap
      and env.read(W, "/opt/channel-watch/shieldbot.py") == "old shield\n")

# каталог /etc/watch-act с токеном был до установки — остаётся вместе с токеном
env = Env()
env.put(P, "/root/.ssh/authorized_keys", AK0)
env.put(P, "/etc/watch-act/token", "tok\n")
rc, out = env.bash(SRCD + r'''set -euo pipefail
di_parse status --watch-host rf1.invalid --panel panel.invalid
echo '{}' | pnl "$(di_pre)
r_mkdir act /etc/watch-act 700 rmdir
r_put act /etc/watch-act/skip.json 600"
''')
env.put(P, "/var/lib/watch-act/cap.json", "{}\n")
rc, out = env.run("rollback", "buttons", *HOSTS)
check("rollback buttons: токен, положенный оператором до установки, остаётся (и об этом сказано), skip.json убран",
      rc == 0 and env.read(P, "/etc/watch-act/token") == "tok\n" and env.read(P, "/etc/watch-act/skip.json") is None
      and "token оставлен" in out)
check("rollback buttons: исполнитель ставил не установщик — его состояние /var/lib/watch-act не тронуто",
      env.read(P, "/var/lib/watch-act/cap.json") == "{}\n")

# каталог копий: незакрытый — берётся снова (на другой день тоже), закрытый — нет
env = Env()
os.makedirs(env.f(W, "/root/watchdog-backups/devices-20000101-000000"))
rc, out = env.bash(SRCD + "di_parse status --watch-host rf1.invalid --panel panel.invalid; rf1 \"$(di_pre)\necho B=\\$B\"")
check("незакрытый каталог копий прежнего дня берётся снова", rc == 0 and out.strip().endswith("devices-20000101-000000"))
env.put(W, "/root/watchdog-backups/devices-20000101-000000/closed", "")
rc, out = env.bash(SRCD + "di_parse status --watch-host rf1.invalid --panel panel.invalid; rf1 \"$(di_pre)\necho B=\\$B\"")
check("закрытый (всё откачено) — новый каталог", rc == 0 and "devices-20000101-000000" not in out and "devices-" in out)

# ---------- 10. shieldbot не поднялся — программы кнопок обратно сами ----------
env = Env()
env.put(W, "/opt/channel-watch/shieldbot.py", "old shield\n")
env.put(W, "/opt/channel-watch/devicewatch.py", "old dw\n")
env.write(os.path.join(env.fake, "shield_down"), "")
rc, out = env.bash(SRCD + "di_parse status --watch-host rf1.invalid --panel panel.invalid; di_bot_swap ''")
check("shieldbot НЕ поднялся: код 1, прежние shieldbot.py и devicewatch.py вернулись, devicebot.py убран",
      rc == 1 and "НЕ поднялся" in out and env.read(W, "/opt/channel-watch/shieldbot.py") == "old shield\n"
      and env.read(W, "/opt/channel-watch/devicewatch.py") == "old dw\n" and env.read(W, "/opt/channel-watch/devicebot.py") is None)

# ---------- 10а. проверки до установки, настройки сторожа, known_hosts, status, sync-skip ----------
PARSE = SRCD + "di_parse status --watch-host rf1.invalid --panel panel.invalid --watch-ip 203.0.113.5\n"
env = Env()
rc, out = env.bash(PARSE + "di_need_watch mon")
check("сторож пустой: отказ с понятным списком (install.sh, Telegram)",
      rc == 1 and "bash install.sh" in out and "Telegram" in out)
env.put(W, "/opt/channel-watch/probe.py", "probe\n")
env.put(W, "/etc/bridge-watch/guard.env", "X=1\n")
rc, out = env.bash(PARSE + "di_need_watch mon")
check("основной сторож есть: слежение можно, про кнопки щита — подсказка", rc == 0 and "сторож на месте" in out
      and "install_ddos.sh" in out)
rc, out = env.bash(PARSE + "di_need_watch act")
check("кнопки без shieldbot и без слежения: отказ, что поставить сначала",
      rc == 1 and "install_ddos.sh" in out and "install-monitor" in out)
env.put(W, "/etc/systemd/system/channel-watch-shieldbot.service", "[Service]\n")
env.put(W, "/opt/channel-watch/devicewatch.py", "x\n")
env.put(W, "/etc/channel-watch/panel_devices_ed25519", "k\n")
rc, out = env.bash(PARSE + "di_need_watch act")
check("кнопки: shieldbot и слежение на месте — можно", rc == 0 and "сторож на месте" in out)

rc, out = env.bash(PARSE + "di_need_panel mon")
check("панель: контейнера базы нет — отказ с подсказкой про --panel-container", rc == 1 and "--panel-container" in out)
env.write(os.path.join(env.fake, "docker.remnawave-db"), "")
rc, out = env.bash(PARSE + "di_need_panel mon")
check("панель: база есть, роли watch_ro нет — работает, советует panel_ro_role.sql", rc == 0 and "panel_ro_role.sql" in out)
env.write(os.path.join(env.fake, "watch_ro"), "")
rc, out = env.bash(PARSE + "di_need_panel mon")
check("панель: роль watch_ro есть — так и сказано", rc == 0 and "роль watch_ro есть" in out)
rc, out = env.bash(PARSE + "di_need_panel act")
check("кнопки: контейнера API нет — отказ", rc == 1 and "контейнер API remnawave" in out)
env.write(os.path.join(env.fake, "docker.remnawave"), "")
rc, out = env.bash(PARSE + "di_need_panel act")
check("кнопки: python3 и контейнер API есть — можно", rc == 0)

CONF = PARSE + 'di_panel_conf; echo "NEED=$NEED_HOST KH=$KH"'
rc, out = env.bash(CONF)
check("настроек панели нет — devices.json получит адрес, known_hosts по умолчанию",
      rc == 0 and "NEED=need" in out and out.strip().endswith("/etc/channel-watch/panel_known_hosts"))
env.put(W, "/etc/channel-watch/panel_users.json", '{"host": "panel.invalid", "known_hosts": "/etc/channel-watch/kh2"}')
rc, out = env.bash(CONF)
check("адрес из panel_users.json, свой known_hosts оттуда же", rc == 0 and "NEED=have" in out and out.strip().endswith("/etc/channel-watch/kh2"))
env.put(W, "/etc/channel-watch/panel_users.json", '{"host": "panel.invalid", "port": 2222}')
rc, out = env.bash(CONF)
check("panel_users.json: порт 2222, а указан 22 — стоп с подсказкой --panel ХОСТ:2222", rc == 1 and "panel.invalid:2222" in out)
rc, out = env.bash(CONF.replace("--panel panel.invalid", "--panel panel.invalid:2222"))
check("тот же порт в --panel — годится", rc == 0 and "NEED=have" in out)
env.put(W, "/etc/channel-watch/devices.json", '{"host": "panel.invalid"}')
rc, out = env.bash(CONF.replace("--panel panel.invalid", "--panel panel.invalid:2222"))
check("devices.json без порта поверх panel_users.json — порт из panel_users.json (как у devicewatch)", rc == 0 and "NEED=have" in out)
env.put(W, "/etc/channel-watch/devices.json", '{"host": "panel.invalid", "port": 22}')
rc, out = env.bash(CONF.replace("--panel panel.invalid", "--panel panel.invalid:2222"))
check("devices.json с портом 22 поверх — 2222 в --panel не годится", rc == 1 and "panel.invalid:22 " in out)
os.remove(env.f(W, "/etc/channel-watch/devices.json"))
env.put(W, "/etc/channel-watch/panel_users.json", '{"host": "other.invalid"}')
rc, out = env.bash(CONF)
check("сторож настроен на другую панель — стоп с объяснением", rc == 1 and "other.invalid" in out and "panel.invalid" in out)
os.remove(env.f(W, "/etc/channel-watch/panel_users.json"))
env.put(W, "/etc/channel-watch/devices.json", '{"enabled": true}')
rc, out = env.bash(CONF)
check("devices.json без адреса и без panel_users.json — стоп, что дописать", rc == 1 and '"host"' in out)
os.remove(env.f(W, "/etc/channel-watch/devices.json"))

# Synthetic SSH wire-format fixture, no real host key.
import base64
mock_host_key = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes(range(32))).decode()
env.put(P, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 " + mock_host_key + " root@panel\n")
KHC = PARSE + "KH=/etc/channel-watch/panel_known_hosts; di_known_hosts"
rc, out = env.bash(KHC)
kh = env.read(W, "/etc/channel-watch/panel_known_hosts")
check("known_hosts: ключ сервера панели записан (имя, тип, ключ — без комментария)",
      rc == 0 and kh == "panel.invalid ssh-ed25519 " + mock_host_key + "\n")
rc, out = env.bash(KHC)
check("known_hosts: повтор — уже есть, файл не меняется", rc == 0 and "уже есть" in out
      and env.read(W, "/etc/channel-watch/panel_known_hosts") == kh)

rc, out = env.bash(PARSE + "di_status")
check("status проходит через оба сервера, токен — НЕТ", rc == 0 and "== панель" in out and "токен: НЕТ" in out)
env.put(P, "/etc/watch-act/token", "very-secret-token\n")
rc, out = env.bash(PARSE + "di_status")
check("status: токен есть — значение не печатается", rc == 0 and "токен: есть" in out and "very-secret-token" not in out)

env.put(W, "/opt/channel-watch/devicewatch.py", src_of("devicewatch.py"))
rc, out = env.bash(PARSE + "di_sync_skip")
sk = env.read(P, "/etc/watch-act/skip.json")
check("sync-skip: свои со сторожа (devicewatch.cfg) — на панель, проверка списка, файл 600",
      rc == 0 and sk and '"skip_users"' in sk and "свои: пользователей" in out)

# ---------- 10б. проверка ключей с rf1: принудительная команда на «панели» ----------
VER = PARSE + "KH=/etc/channel-watch/panel_known_hosts; %s"
MON_OK = ('if [ -n "$SSH_ORIGINAL_COMMAND" ]; then echo \'{"error": "no arguments accepted"}\'; exit 1; fi\n'
          'echo \'{"over": [1], "nohwid": [], "other": [], "ts": 1}\'\n')
env.write(os.path.join(env.fake, "forced.panel.invalid"), MON_OK)
rc, out = env.bash(VER % "di_verify_mon")
check("проверка слежения: числа напечатаны, обе чужие команды — отказ",
      rc == 0 and "превышение: 1" in out and out.count("отказ — верно") == 2)
env.write(os.path.join(env.fake, "forced.panel.invalid"),
          'if [ "$SSH_ORIGINAL_COMMAND" = extra ]; then echo \'{"error": "no arguments accepted"}\'; exit 1; fi\n'
          'if [ -n "$SSH_ORIGINAL_COMMAND" ]; then eval "$SSH_ORIGINAL_COMMAND"; exit; fi\n'
          'echo \'{"over": [], "nohwid": [], "other": []}\'\n')
rc, out = env.bash(VER % "di_verify_mon")
check("проверка слежения: команда выполнилась в обход — стоп", rc == 1 and "в обход" in out)
env.write(os.path.join(env.fake, "forced.panel.invalid"),
          'if [ -n "$SSH_ORIGINAL_COMMAND" ]; then echo nope; exit 1; fi\necho \'{"over": [], "nohwid": []}\'\n')
rc, out = env.bash(VER % "di_verify_mon")
check("проверка слежения: нет точного отказа — стоп", rc == 1 and "НЕТ отказа" in out)
env.write(os.path.join(env.fake, "forced.panel.invalid"), "exit 255\n")
rc, out = env.bash(VER % "di_verify_mon")
check("проверка слежения: ключ не пускают — подсказка про from= и --watch-ip", rc == 1 and "from=" in out and "--watch-ip" in out)
ACT_OK = ('case "$SSH_ORIGINAL_COMMAND" in\n'
          '  status) echo \'{"ok": true, "api": true, "db": true, "devices_api": true, "skip": true, "cap": 10, "used_today": 0}\' ;;\n'
          '  *) echo \'{"ok": false, "error": "команда не разрешена"}\'; exit 1 ;;\nesac\n')
env.write(os.path.join(env.fake, "forced.panel.invalid"), ACT_OK)
rc, out = env.bash(VER % "di_verify_act")
check("проверка кнопок: status да, четыре чужие команды — отказ", rc == 0 and "API да" in out and out.count("отказ — верно") == 4)
env.write(os.path.join(env.fake, "forced.panel.invalid"), ACT_OK.replace('"ok": true', '"ok": false').replace('"api": true', '"api": false'))
rc, out = env.bash(VER % "di_verify_act")
check("проверка кнопок: status не прошёл (нет API) — стоп", rc == 1 and "status не прошёл" in out)
env.write(os.path.join(env.fake, "forced.panel.invalid"),
          ACT_OK.replace("  *) echo", '  "status;echo BYPASS") echo BYPASS ;;\n  *) echo'))
rc, out = env.bash(VER % "di_verify_act")
check("проверка кнопок: «status;echo BYPASS» прошла в обход — стоп", rc == 1 and "в обход" in out)

# ---------- 10в. install-monitor и install-buttons целиком через заглушки ----------
env = Env()
env.write(os.path.join(env.bin, "ip"), '#!/usr/bin/env bash\necho "1.1.1.1 via 203.0.113.1 dev eth0 src 203.0.113.44 uid 0"\n')
os.chmod(os.path.join(env.bin, "ip"), 0o755)
for n in ("docker.remnawave-db", "docker.remnawave", "watch_ro"):
    env.write(os.path.join(env.fake, n), "")
env.put(W, "/opt/channel-watch/probe.py", "def log(*a):\n    pass\n")
env.put(W, "/opt/channel-watch/shieldbot.py", "old shield\n")
env.put(W, "/etc/bridge-watch/guard.env", "X=1\n")
env.put(W, "/etc/systemd/system/channel-watch-shieldbot.service", "[Service]\n")
env.put(P, "/root/.ssh/authorized_keys", "ssh-ed25519 AAAAalien admin\n")
env.put(P, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOxWhostkey root@panel\n")
env.write(os.path.join(env.fake, "forced.panel.invalid"),
          'case "$SSH_ORIGINAL_COMMAND" in\n'
          '  "") echo \'{"over": [], "nohwid": [], "other": []}\' ;;\n'
          '  *) echo \'{"error": "no arguments accepted"}\'; exit 1 ;;\nesac\n')
rc, out = env.run("install-monitor", *HOSTS)
akm = env.read(P, "/root/.ssh/authorized_keys")
# пробный проход devicewatch здесь не собирается (он читает настоящий /etc/channel-watch) — установка обязана встать
check("install-monitor целиком: проверки, ключ, known_hosts, строка с from=адрес маршрута, файлы, пробы отказа",
      all(s in out for s in ("сторож на месте", "203.0.113.44", "строка добавлена", "devices.json записан",
                             "превышение: 0", "«extra»: отказ — верно", "«echo BYPASS»: отказ — верно"))
      and re.search(r'^from="203\.0\.113\.44",command="[^"]*/usr/local/sbin/watch-devices",restrict ssh-ed25519 \S+ '
                    r'channel-watch-devices@rf1$', akm, re.M) and akm.startswith("ssh-ed25519 AAAAalien admin\n"))
check("install-monitor: devices.json с адресом панели и часом сводки",
      '"host": "panel.invalid", "port": 22' in (env.read(W, "/etc/channel-watch/devices.json") or "")
      and '"summary_hour": 11' in env.read(W, "/etc/channel-watch/devices.json"))
check("install-monitor: пробная сводка не собралась — таймер НЕ включён, код 1",
      rc == 1 and "пробная сводка не собралась" in out and not any("enable" in x for x in env.sc_log()))
rc, out = env.run("install-buttons", *HOSTS)
akb = env.read(P, "/root/.ssh/authorized_keys")
check("install-buttons без токена: исполнитель и строка на панели, затем стоп (код 3) с token-help, rf1 не тронут",
      rc == 3 and "свои: пользователей" in out and "ТОКЕН API ПАНЕЛИ" in out
      and re.search(r'command="[^"]*/usr/local/sbin/watch-devices-act",restrict ssh-ed25519 \S+ channel-watch-act@rf1$', akb, re.M)
      and env.read(W, "/opt/channel-watch/shieldbot.py") == "old shield\n" and env.read(W, "/opt/channel-watch/devicebot.py") is None
      and not any("restart" in x for x in env.sc_log()))
rc, out = env.run("rollback", *HOSTS)
check("и всё это откатывается: строки ключей сняты, чужая на месте, ключи и файлы убраны",
      rc == 0 and env.read(P, "/root/.ssh/authorized_keys") == "ssh-ed25519 AAAAalien admin\n"
      and env.read(W, "/etc/channel-watch/panel_devices_ed25519") is None and env.read(W, "/etc/channel-watch/panel_act_ed25519") is None
      and env.read(P, "/usr/local/sbin/watch-devices-act") is None and env.read(W, "/opt/channel-watch/devicewatch.py") is None
      and env.read(W, "/opt/channel-watch/shieldbot.py") == "old shield\n")

# ---------- 11. остальное по тексту ----------
check("install-buttons без токена останавливается до замены файлов на rf1 (код 3) и печатает token-help",
      SRC.index('test -s /etc/watch-act/token') < SRC.index("exit 3") < SRC.index("if ! di_bot_swap"))
check("install-monitor: таймер включается только после проверки ключа, отказов и пробной сводки",
      SRC.index("MON_BAD MON_REFUSE") < SRC.index("devicewatch.py --dry --summary") < SRC.index("enable --now channel-watch-devices.timer"))
check("предварительные проверки: основной сторож, Telegram, shieldbot для кнопок, watch_ro, python3 на панели",
      all(s in SRC for s in ("bash install.sh", "install_ddos.sh", "panel_ro_role.sql", "нет python3", "$TG_ENV")))
check("rollback: сначала кнопки (сначала панель — снять доступ), потом слежение",
      SRC.index('r_ak_del \\"\\$AK\\" act') < SRC.index("r_undo bot\nsystemctl daemon-reload\n[ -f")
      < SRC.index('r_ak_del \\"\\$AK\\" mon'))
check("ssh со сторожа на панель только по IPv4 (-4): проверка ключей, devicewatch, devicebot",
      "S=(ssh -4 -T" in SRC and '["ssh", "-4", "-T"' in src_of("devicewatch.py") and '["ssh", "-4", "-T"' in src_of("devicebot.py"))
check("в умолчаниях devicewatch только общие служебные имена",
      '"skip_users": ["watchdog", "hwid-canary"]' in src_of("devicewatch.py"))
check("devicebot.py отсылает к devices_install.sh status", "devices_install.sh status" in src_of("devicebot.py")
      and "update_devices" not in src_of("devicebot.py"))

print("\nвсего проверок: %d — все прошли" % ok)
