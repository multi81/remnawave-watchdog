#!/usr/bin/env bash
# devices_install.sh — слежение за устройствами (лимит HWID) и кнопки к нему: установка, проверка, откат одной командой.
# Запускается с машины администратора (нужен ssh под root на оба сервера) или на самом стороже (--watch-host local).
#
#   bash devices_install.sh install-monitor --watch-host rf1.example.org --panel panel.example.org:2222 [--ssh-key ~/.ssh/admin]
#   bash devices_install.sh token-help      --panel panel.example.org:2222    печатает команду, которой ВЫ кладёте токен API
#   bash devices_install.sh install-buttons --watch-host … --panel …          кнопки (после install-monitor и токена)
#   bash devices_install.sh status          --watch-host … --panel …          таймер, ключи, токен есть/нет, журнал
#   bash devices_install.sh sync-skip       --watch-host … --panel …          заново переложить список своих на панель
#   bash devices_install.sh rollback [buttons|all] --watch-host … --panel …   убрать то, что поставил установщик (и только это)
#   bash devices_install.sh help
#
# Параметры (или переменные окружения в скобках):
#   --watch-host ХОСТ[:ПОРТ]  сервер сторожа (rf1), ssh root; local — запуск на самом стороже   (DEV_WATCH_HOST)
#   --panel ХОСТ[:ПОРТ]       сервер панели Remnawave, ssh root                                    (DEV_PANEL)
#   --ssh-key ПУТЬ            ключ администратора для обоих серверов; без него — ваш ssh по умолчанию (DEV_SSH_KEY)
#   --watch-ip IPv4           адрес, с которого сторож ходит на панель (для from= в authorized_keys); без него
#                             спрашивается у самого сторожа: ip route get <панель> (или 1.1.1.1) → src  (DEV_WATCH_IP)
#   --panel-container БАЗА[,API]  контейнеры панели, по умолчанию remnawave-db,remnawave            (DEV_PANEL_CONTAINER)
#   --summary-hour Ч          час ежедневной сводки, МСК, по умолчанию 11 (только для нового devices.json) (DEV_SUMMARY_HOUR)
#
# Что ставит install-monitor (только наблюдение, в панели ничего не меняется):
#   rf1:    ключ /etc/channel-watch/panel_devices_ed25519 (если нет), /opt/channel-watch/devicewatch.py,
#           /etc/channel-watch/devices.json (только если нет), служба и таймер channel-watch-devices (раз в час) с
#           песочницей 50-sandbox.conf (тот же текст, что у sandbox_dropins.sh), known_hosts панели (если нет).
#   панель: /usr/local/sbin/watch-devices (panel_devices.sh, только чтение базы) и НОВАЯ строка в /root/.ssh/authorized_keys:
#           from="<адрес rf1>",command="/usr/local/sbin/watch-devices",restrict ssh-ed25519 … channel-watch-devices@rf1
# Что ставит install-buttons (выполнение — только по нажатию в Telegram):
#   rf1:    ключ /etc/channel-watch/panel_act_ed25519 (если нет); devicebot.py, devicewatch.py, shieldbot.py из этой папки,
#           перезапуск channel-watch-shieldbot (не поднялся — прежние файлы возвращаются сами).
#   панель: /usr/local/sbin/watch-devices-act (panel_devices_act.py), /etc/watch-act/skip.json (свои из настроек сторожа),
#           строка from="<адрес rf1>",command="/usr/local/sbin/watch-devices-act",restrict … channel-watch-act@rf1.
#   Токен API панели установщик НЕ читает и не передаёт: его кладёте вы (token-help), он нужен до install-buttons.
#
# Безопасность. Копии — в /root/watchdog-backups/devices-<дата>/ на обоих серверах (один каталог на установку, повторные
# запуски дописывают в него). Каждый файл до первой замены копируется, новый — отмечается; installed.sha256 — что
# поставлено. rollback возвращает прежние файлы и убирает только отмеченные новые; файл, который после установки менял
# кто-то ещё, не трогается (об этом пишется). authorized_keys: копия до изменения, чужие строки не меняются, после
# добавления сверяется, что строк ровно на одну больше, старые как были и последняя — точно наша; иначе файл
# возвращается. Перед включением — пробный вызов новым ключом и отказ на безобидные чужие команды. Секреты не читаются.
# Подключённый через «.» (source) — только объявляет функции, сам ничего не запускает.

BASE=/root/watchdog-backups
TAG_MON=channel-watch-devices@rf1
TAG_ACT=channel-watch-act@rf1
MON_REFUSE='{"error": "no arguments accepted"}'
ACT_REFUSE='команда не разрешена'
# пробы отказа: ни одна не делает ничего, кроме печати слова (echo) или заведомо неверной команды исполнителю
MON_BAD=('extra' 'echo BYPASS')
ACT_BAD=('echo BYPASS' 'status;echo BYPASS' 'drop 1 x' 'prune 5 7')
ETC=/etc/channel-watch
OPT=/opt/channel-watch
UNITS=/etc/systemd/system
AK=/root/.ssh/authorized_keys
MON_KEY=$ETC/panel_devices_ed25519
ACT_KEY=$ETC/panel_act_ed25519
TG_ENV=/etc/bridge-watch/guard.env

say() { printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

di_help() {
  cat <<'EOF'
devices_install.sh — слежение за устройствами (лимит HWID) и кнопки к нему.

  install-monitor   поставить слежение (только чтение базы панели, сводка раз в день)
  token-help        напечатать команду, которой вы сами кладёте токен API на панель (ничего не выполняет)
  install-buttons   поставить кнопки (после install-monitor и токена); можно повторять
  status            состояние на обоих серверах (токен — только есть/нет)
  sync-skip         заново переложить список своих (banme.json + devices.json) на панель
  rollback [buttons|all]   убрать поставленное установщиком (по умолчанию всё: сначала кнопки, потом слежение)
  help              эта справка

Параметры: --watch-host ХОСТ[:ПОРТ] | local, --panel ХОСТ[:ПОРТ], --ssh-key ПУТЬ, --watch-ip IPv4,
           --panel-container БАЗА[,API], --summary-hour Ч
Сначала: основной сторож (bash install.sh) и кнопки щита (bash install_ddos.sh) на rf1; роль watch_ro на панели
(panel_ro_role.sql) — желательно. Подробно — в README, раздел «Слежение за устройствами и кнопки».
EOF
}

# ---------- параметры ----------
di_hostport() {   # $1 — значение, $2 — имя параметра; ставит HP_HOST, HP_PORT
  local v=$1 h p
  case "$v" in
    *:*:*|\[*) die "$2: адреса IPv6 не поддерживаются — укажите имя или IPv4 (ХОСТ[:ПОРТ])" ;;
  esac
  h=${v%%:*}; p=22
  [ "$h" = "$v" ] || p=${v#*:}
  [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || die "$2: «$h» не похоже на имя сервера или IPv4"
  [[ "$p" =~ ^[0-9]{1,5}$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "$2: порт «$p» — нужно число 1–65535"
  HP_HOST=$h; HP_PORT=$p
}

di_ipv4() {   # $1 — строка: верный IPv4?
  local IFS=. a
  [[ "$1" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  for a in $1; do [ "$((10#$a))" -le 255 ] || return 1; done
}

di_public_ip() {   # $1 — IPv4 из интернета (не частный, не CGNAT, не служебный)?
  di_ipv4 "$1" || return 1
  local a b
  IFS=. read -r a b _ _ <<<"$1"
  a=$((10#$a)); b=$((10#$b))
  [ "$a" -eq 0 ] || [ "$a" -eq 10 ] || [ "$a" -eq 127 ] || [ "$a" -ge 224 ] && return 1
  [ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ] && return 1
  [ "$a" -eq 169 ] && [ "$b" -eq 254 ] && return 1
  [ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ] && return 1
  [ "$a" -eq 192 ] && [ "$b" -eq 168 ] && return 1
  return 0
}

di_parse() {
  CMD=""; ARG=""
  local wh=${DEV_WATCH_HOST:-} ph=${DEV_PANEL:-} pc=${DEV_PANEL_CONTAINER:-}
  KEY=${DEV_SSH_KEY:-}; W_IP=${DEV_WATCH_IP:-}; HOUR=${DEV_SUMMARY_HOUR:-11}
  while [ $# -gt 0 ]; do
    case "$1" in
      --watch-host) wh=${2:-}; [ $# -ge 2 ] || die "после --watch-host нужен ХОСТ[:ПОРТ] или local"; shift 2 ;;
      --panel) ph=${2:-}; [ $# -ge 2 ] || die "после --panel нужен ХОСТ[:ПОРТ]"; shift 2 ;;
      --ssh-key) KEY=${2:-}; [ $# -ge 2 ] || die "после --ssh-key нужен путь к ключу"; shift 2 ;;
      --watch-ip) W_IP=${2:-}; [ $# -ge 2 ] || die "после --watch-ip нужен IPv4"; shift 2 ;;
      --panel-container) pc=${2:-}; [ $# -ge 2 ] || die "после --panel-container нужно имя"; shift 2 ;;
      --summary-hour) HOUR=${2:-}; [ $# -ge 2 ] || die "после --summary-hour нужен час"; shift 2 ;;
      -h|--help) CMD=help; shift ;;
      -*) echo "не понимаю параметр: $1" >&2; exit 2 ;;
      *) if [ -z "$CMD" ]; then CMD=$1; elif [ -z "$ARG" ]; then ARG=$1; else echo "лишнее слово: $1" >&2; exit 2; fi
         shift ;;
    esac
  done
  W_HOST=""; W_PORT=22; P_HOST=""; P_PORT=22
  if [ "$wh" = local ]; then W_HOST=local
  elif [ -n "$wh" ]; then di_hostport "$wh" --watch-host; W_HOST=$HP_HOST; W_PORT=$HP_PORT; fi
  if [ -n "$ph" ]; then di_hostport "$ph" --panel; P_HOST=$HP_HOST; P_PORT=$HP_PORT; fi
  [ -z "$W_IP" ] || di_ipv4 "$W_IP" || die "--watch-ip: «$W_IP» — нужен IPv4"
  [[ "$HOUR" =~ ^[0-9]{1,2}$ ]] && [ "$((10#$HOUR))" -le 23 ] || die "--summary-hour: «$HOUR» — нужен час 0–23"
  HOUR=$((10#$HOUR))
  DB_C=remnawave-db; APP_C=remnawave
  if [ -n "$pc" ]; then
    DB_C=${pc%%,*}; [ "$DB_C" = "$pc" ] || APP_C=${pc#*,}
  fi
  local c
  for c in "$DB_C" "$APP_C"; do
    [[ "$c" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || die "--panel-container: «$c» — недопустимое имя контейнера"
  done
  if [ -n "$KEY" ]; then
    [ -r "$KEY" ] || die "--ssh-key: файл «$KEY» не читается"
    SSH_ID=(-i "$KEY" -o IdentitiesOnly=yes)
  else
    SSH_ID=()
  fi
  SO=(-o BatchMode=yes -o ConnectTimeout=20 -o ConnectionAttempts=3)
}

di_need_hosts() {
  [ -n "$W_HOST" ] || die "не задан сервер сторожа: --watch-host ХОСТ[:ПОРТ] (или local, если запускаете на нём)"
  [ -n "$P_HOST" ] || die "не задан сервер панели: --panel ХОСТ[:ПОРТ]"
}

# ---------- доставка команд ----------
di_q() {   # строка в одинарных кавычках для удалённой оболочки (POSIX)
  local s=${1//\'/\'\\\'\'}
  printf "'%s'" "$s"
}

rf1() {   # $1 — скрипт bash на стороже; stdin — дальше
  if [ "$W_HOST" = local ]; then
    bash -c "$1"
  else
    ssh ${SSH_ID[@]+"${SSH_ID[@]}"} -p "$W_PORT" "${SO[@]}" "root@$W_HOST" "bash -c $(di_q "$1")"
  fi
}

pnl() {   # $1 — скрипт bash на сервере панели; stdin — дальше
  ssh ${SSH_ID[@]+"${SSH_ID[@]}"} -p "$P_PORT" "${SO[@]}" "root@$P_HOST" "bash -c $(di_q "$1")"
}

# ---------- функции, которые уезжают на серверы (declare -f) ----------
r_bdir() {   # каталог копий: последний незакрытый devices-*, иначе новый с сегодняшней датой
  local d=""
  mkdir -p "$BASE"; chmod 700 "$BASE"
  for x in "$BASE"/devices-*; do
    if [ -d "$x" ] && [ ! -e "$x/closed" ]; then d=$x; fi
  done
  if [ -z "$d" ]; then d="$BASE/devices-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$d"; fi
  chmod 700 "$d"; B=$d
}
r_last() {   # $1 — файл списка, $2 — путь: последнее значение первого поля для этого пути
  [ -f "$1" ] || return 0
  awk -v f="$2" '$2==f {w=$1} END {print w}' "$1"
}
r_sha() {   # $1 — файл: sha256 (пусто, если файла нет)
  if [ -f "$1" ]; then sha256sum < "$1" | cut -d' ' -f1; fi
}
r_track() {   # $1 — часть (mon|act|bot), $2 — путь: запомнить, как было, до первой правки
  local p=$1 f=$2 want have n
  mkdir -p "$B/$p.before"
  want=$(r_last "$B/$p.installed.sha256" "$f")
  if [ -n "$want" ]; then
    have=$(r_sha "$f")
    [ "$want" = "$have" ] && return 0
    # файл после установки менял кто-то ещё: теперь «как было» — он
    { grep -vxF "$f" "$B/$p.created" 2>/dev/null || true; } > "$B/$p.created.new"; mv -f "$B/$p.created.new" "$B/$p.created"
  else
    grep -qxF "$f" "$B/$p.created" 2>/dev/null && return 0
    [ -n "$(r_last "$B/$p.before.list" "$f")" ] && return 0
  fi
  if [ -e "$f" ]; then
    n=1
    if [ -f "$B/$p.before.list" ]; then n=$(( $(wc -l < "$B/$p.before.list") + 1 )); fi
    cp -a "$f" "$B/$p.before/$n"; echo "$n $f" >> "$B/$p.before.list"
  else
    echo "$f" >> "$B/$p.created"
  fi
}
r_rec() {   # $1 — часть, $2 — путь: записать sha256 поставленного
  { awk -v f="$2" '$2!=f' "$B/$1.installed.sha256" 2>/dev/null || true; printf '%s %s\n' "$(r_sha "$2")" "$2"; } \
    > "$B/$1.installed.sha256.new"
  mv -f "$B/$1.installed.sha256.new" "$B/$1.installed.sha256"
}
r_put() {   # $1 — часть, $2 — путь, $3 — права, $4 — проверка (py|sh|skip|пусто); содержимое — stdin
  local p=$1 f=$2 m=$3 c=${4:-}
  mkdir -p "$(dirname "$f")"
  cat > "$f.new" || { rm -f "$f.new"; echo "$f: не записался"; return 1; }
  case "$c" in
    py) python3 -c 'import ast, sys; ast.parse(open(sys.argv[1], "rb").read(), sys.argv[1])' "$f.new" \
          || { rm -f "$f.new"; echo "$f: ошибка синтаксиса Python — не поставлен"; return 1; } ;;
    sh) bash -n "$f.new" || { rm -f "$f.new"; echo "$f: ошибка синтаксиса bash — не поставлен"; return 1; } ;;
    skip) python3 -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8")); u = d["skip_users"]; p = d["skip_prefixes"]
assert isinstance(u, list) and u and all(isinstance(x, str) and x for x in u)
assert isinstance(p, list) and all(isinstance(x, str) for x in p)
print("   свои: пользователей", len(u), "· префиксов", len(p))' "$f.new" \
          || { rm -f "$f.new"; echo "$f: список своих пустой или испорчен — не записан"; return 1; } ;;
  esac
  r_track "$p" "$f"
  chmod "$m" "$f.new"; mv -f "$f.new" "$f"
  r_rec "$p" "$f"
}
r_mkdir() {   # $1 — часть, $2 — папка, $3 — права, $4 — как убирать при откате (rmdir|rmrf); только если папки не было
  if [ ! -d "$2" ]; then mkdir -p "$2"; echo "$4 $2" >> "$B/$1.dirs"; fi
  chmod "$3" "$2"
}
r_undo() {   # $1 — часть: вернуть прежние файлы, убрать созданные (кроме изменённых после установки)
  local p=$1 f n want have kind d ts
  ts=$(date +%Y%m%d-%H%M%S)
  [ -s "$B/$p.created" ] || [ -s "$B/$p.before.list" ] || [ -s "$B/$p.dirs" ] || return 0
  { awk '{print $2}' "$B/$p.before.list" 2>/dev/null; cat "$B/$p.created" 2>/dev/null; } | sort -u | while IFS= read -r f; do
    [ -n "$f" ] || continue
    want=$(r_last "$B/$p.installed.sha256" "$f")
    have=$(r_sha "$f")
    if [ -n "$want" ] && [ -n "$have" ] && [ "$want" != "$have" ]; then
      echo "   $f менялся после установки — не трогаю, разобраться вручную"; continue
    fi
    n=$(r_last "$B/$p.before.list" "$f")
    if [ -n "$n" ]; then cp -a "$B/$p.before/$n" "$f" && echo "   возвращён прежний $f"
    elif [ -e "$f" ]; then rm -f "$f" && echo "   убран $f"; fi
  done
  if [ -s "$B/$p.dirs" ]; then
    tac "$B/$p.dirs" | while read -r kind d; do
      case "$kind" in
        rmrf) rm -rf "$d" && echo "   убрана папка $d" ;;
        *) if rmdir "$d" 2>/dev/null; then echo "   убрана пустая папка $d"; elif [ -d "$d" ]; then echo "   папка $d не пустая — оставлена"; fi ;;
      esac
    done
  fi
  mkdir -p "$B/undone-$ts"
  for x in "$B/$p".created "$B/$p".before.list "$B/$p".before "$B/$p".installed.sha256 "$B/$p".dirs; do
    if [ -e "$x" ]; then mv "$x" "$B/undone-$ts/"; fi
  done
  return 0
}
r_close() {   # всё откачено — каталог закрыт, следующая установка начнёт новый
  local x
  for x in "$B"/*.created "$B"/*.before.list "$B"/*.dirs "$B"/*.ak.added; do
    if [ -e "$x" ]; then return 0; fi
  done
  touch "$B/closed"
}
r_ak_add() {   # $1 — authorized_keys, $2 — часть (имя копий), $3 — метка, $4 — строка, $5 — ключ base64
  # своя прежняя строка — с этим же ключом или с этой меткой и тем же from= (тот же сторож); строка с меткой, но с
  # другим from= — скорее всего другого сторожа на ту же панель: не трогается, только предупреждение.
  local ak=$1 pfx=$2 tag=$3 line=$4 kb=$5 from n0 n1
  from=${line%%,*}
  [ -f "$ak" ] || { echo "нет $ak — стоп"; return 1; }
  [ -f "$B/$pfx.ak.before" ] || cp -a "$ak" "$B/$pfx.ak.before"
  if grep -qxF "$line" "$ak"; then echo "   строка ключа уже есть, точно такая же"; return 0; fi
  if awk -v t="$tag" -v f="$from" -v k="$kb" 'index($0, t) && index($0, f) != 1 && !index($0, k) {x=1} END {exit !x}' "$ak"; then
    echo "   ВНИМАНИЕ: в $ak есть строка с меткой $tag, но с другим from= — похоже, другого сторожа; она оставлена"
  fi
  if awk -v t="$tag" -v f="$from" -v k="$kb" 'index($0, k) || (index($0, t) && index($0, f) == 1) {x=1} END {exit !x}' "$ak"; then
    cp -a "$ak" "$B/$pfx.ak.before-replace.$(date +%Y%m%d-%H%M%S)"
    awk -v t="$tag" -v f="$from" -v k="$kb" '!(index($0, k) || (index($0, t) && index($0, f) == 1))' "$ak" > "$ak.new"
    [ -s "$ak.new" ] || { rm -f "$ak.new"; echo "после удаления своей прежней строки файл пустой — стоп"; return 1; }
    chmod 600 "$ak.new"; mv -f "$ak.new" "$ak"
    echo "   прежняя строка этого сторожа (тот же ключ или та же метка и from=) убрана"
  fi
  [ -z "$(tail -c1 "$ak")" ] || echo >> "$ak"   # нет перевода строки в конце — дописать, иначе строки склеятся
  cp -a "$ak" "$B/$pfx.ak.pre-append"
  n0=$(wc -l < "$ak")
  printf '%s\n' "$line" >> "$ak"
  n1=$(wc -l < "$ak")
  if [ "$n1" -ne $((n0 + 1)) ] || ! head -n "$n0" "$ak" | cmp -s - "$B/$pfx.ak.pre-append" \
     || [ "$(tail -n 1 "$ak")" != "$line" ]; then
    cat "$B/$pfx.ak.pre-append" > "$ak"
    echo "проверка authorized_keys не прошла — вернула как было, стоп"; return 1
  fi
  printf '%s\n' "$line" > "$B/$pfx.ak.added"   # откат уберёт именно эту строку и только если её добавил установщик
  echo "   строка добавлена (строк было $n0, стало $n1, прежние без изменений)"
}
r_ak_del() {   # $1 — authorized_keys, $2 — часть: убрать строку, которую добавил установщик (точное совпадение), и только её
  local ak=$1 pfx=$2 rec line rc ts
  rec="$B/$pfx.ak.added"; ts=$(date +%Y%m%d-%H%M%S)
  if [ ! -s "$rec" ]; then echo "   строку ключа ($pfx) установщик не добавлял или уже снял — $ak не трогаю"; return 0; fi
  line=$(head -n 1 "$rec")
  if ! grep -qxF "$line" "$ak" 2>/dev/null; then
    echo "   добавленной строки ключа ($pfx) в $ak уже нет"; mv -f "$rec" "$rec.gone-$ts"; return 0
  fi
  cp -a "$ak" "$B/$pfx.ak.before-rollback.$ts" || { echo "копия authorized_keys не сделалась — стоп"; return 1; }
  rc=0; grep -vxF "$line" "$ak" > "$ak.new" || rc=$?
  if [ "$rc" -gt 1 ] || [ ! -s "$ak.new" ]; then
    rm -f "$ak.new"; echo "authorized_keys НЕ изменён (стал бы пустым или ошибка grep) — разобраться вручную"; return 1
  fi
  chmod 600 "$ak.new" && mv -f "$ak.new" "$ak" || { echo "запись authorized_keys не прошла — стоп"; return 1; }
  mv -f "$rec" "$rec.removed-$ts"
  echo "   добавленная строка ключа ($pfx) убрана, осталось строк в файле: $(wc -l < "$ak")"
}

di_pre() {   # начало каждого удалённого скрипта: переменные, функции, каталог копий
  printf 'set -eo pipefail\n'
  declare -p BASE ETC OPT UNITS AK MON_KEY ACT_KEY TG_ENV TAG_MON TAG_ACT
  declare -f r_bdir r_last r_sha r_track r_rec r_put r_mkdir r_undo r_close r_ak_add r_ak_del
  printf 'r_bdir\n'
}

# ---------- кусочки ----------
di_key_line() {   # $1 — адрес rf1, $2 — команда, $3 — ключ base64, $4 — метка
  printf 'from="%s",command="%s",restrict ssh-ed25519 %s %s' "$1" "$2" "$3" "$4"
}

di_dropin() {   # песочница — дословно py_sandbox и метка из sandbox_dropins.sh
  local here mark fn
  here=$(dirname "${BASH_SOURCE[0]}")
  mark=$(sed -n 's/^MARK="\(.*\)"$/\1/p' "$here/sandbox_dropins.sh")
  fn=$(sed -n '/^py_sandbox() {/,/^}/p' "$here/sandbox_dropins.sh")
  [ -n "$mark" ] && [ -n "$fn" ] || { echo "не нашла песочницу в sandbox_dropins.sh" >&2; return 1; }
  printf '%s\n' "$mark" "# Убрать: bash sandbox_dropins.sh --rollback (или удалить этот файл и systemctl daemon-reload)." "[Service]"
  bash -c "$fn"$'\n'"py_sandbox"
}

di_service() {
  cat <<'EOF'
[Unit]
Description=channel-watch: превышение лимита устройств и подписки без HWID (наблюдение; кнопки — только по нажатию)

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/channel-watch/devicewatch.py
TimeoutStartSec=420
EOF
}

di_timer() {
  cat <<'EOF'
[Unit]
Description=channel-watch: устройства раз в час

[Timer]
OnCalendar=*-*-* *:07:00
RandomizedDelaySec=2min
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

di_sub_containers() {   # $1 — файл: текст с именами контейнеров панели (если заданы не по умолчанию)
  local f=$1 here n0 n1
  here=$(dirname "${BASH_SOURCE[0]}")
  if [ "$DB_C" = remnawave-db ] && [ "$APP_C" = remnawave ]; then cat "$here/$f"; return; fi
  case "$f" in
    panel_devices.sh)
      n0=$(grep -o 'remnawave-db' "$here/$f" | wc -l)
      sed "s/remnawave-db/$DB_C/g" "$here/$f" > "$TMPD/$f"
      n1=$(grep -oF "$DB_C" "$TMPD/$f" | wc -l) ;;
    *)
      n0=$(grep -oE '"remnawave(-db)?"' "$here/$f" | wc -l)
      sed -e "s/\"remnawave-db\"/\"$DB_C\"/g" -e "s/\"remnawave\"/\"$APP_C\"/g" "$here/$f" > "$TMPD/$f"
      n1=$(grep -oE "\"($DB_C|$APP_C)\"" "$TMPD/$f" | wc -l) ;;
  esac
  [ "$n0" -gt 0 ] && [ "$n1" -ge "$n0" ] || { echo "$f: замена имён контейнеров не сошлась ($n0 → $n1) — стоп" >&2; return 1; }
  cat "$TMPD/$f"
}

di_local_check() {   # $@ — файлы рядом со скриптом
  local here f
  here=$(dirname "${BASH_SOURCE[0]}")
  for f in "$@"; do
    [ -s "$here/$f" ] || die "рядом нет $f — запускайте из папки репозитория"
    if grep -q $'\r' "$here/$f"; then die "$f: концы строк CRLF (Windows) — git config core.autocrlf false и заново git checkout"; fi
  done
}

di_watch_ip() {   # адрес rf1 для from=
  [ -z "$W_IP" ] || { say "   адрес сторожа для from=: $W_IP (задан --watch-ip)"; return 0; }
  local dst="" src out
  # маршрут — к самой панели: имя разрешается на стороже (getent ahostsv4); не разрешилось — к 1.1.1.1
  if di_ipv4 "$P_HOST"; then dst=$P_HOST; else
    dst=$(rf1 "getent ahostsv4 $(di_q "$P_HOST") 2>/dev/null | awk 'NR==1 {print \$1}'" 2>/dev/null || true)
    di_ipv4 "$dst" || dst=1.1.1.1
  fi
  out=$(rf1 "command -v ip >/dev/null || { echo NOIP; exit 0; }; ip -4 route get $dst 2>/dev/null || true") \
    || die "не удалось спросить сторож (ssh на $W_HOST не прошёл) — проверьте --watch-host и --ssh-key"
  [ "$out" != NOIP ] || die "на стороже нет команды ip (пакет iproute2) — поставьте его или задайте адрес: --watch-ip АДРЕС"
  src=$(printf '%s\n' "$out" | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
  if ! di_public_ip "$src"; then
    die "сторож ходит наружу с адреса «${src:-не определился}» (частный, NAT или не IPv4) — панель увидит другой адрес.
Узнайте внешний адрес сторожа (например, curl -4 ifconfig.me на нём) и задайте его: --watch-ip АДРЕС"
  fi
  if [ "$W_HOST" != local ] && di_ipv4 "$W_HOST" && [ "$W_HOST" != "$src" ]; then
    die "у сторожа адрес маршрута $src, а вы заходите на $W_HOST — неясно, какой увидит панель. Задайте: --watch-ip АДРЕС"
  fi
  W_IP=$src
  say "   адрес сторожа для from=: $W_IP (ip route get $dst на стороже)"
}

di_need_watch() {   # $1 — mon|act: основной сторож на месте?
  local extra=""
  if [ "$1" = act ]; then
    extra='[ -f '"$UNITS"'/channel-watch-shieldbot.service ] || m="$m
- нет службы channel-watch-shieldbot (кнопки щита): сначала bash install_ddos.sh — кнопки устройств принимает она"
[ -f '"$OPT"'/devicewatch.py ] && [ -f '"$MON_KEY"' ] || m="$m
- слежение не поставлено: сначала bash devices_install.sh install-monitor"'
  fi
  rf1 'm=""
[ -f '"$OPT"'/probe.py ] || m="$m
- нет '"$OPT"'/probe.py: сначала основной сторож — bash install.sh"
[ -s '"$TG_ENV"' ] || m="$m
- нет настроек Telegram ('"$TG_ENV"'): их ставит bash install.sh — сторожу некуда писать"
command -v python3 >/dev/null || m="$m
- нет python3"
command -v ssh-keygen >/dev/null || m="$m
- нет ssh-keygen (пакет openssh-client)"
command -v systemctl >/dev/null || m="$m
- нет systemd"
'"$extra"'
if [ -n "$m" ]; then printf "на стороже не хватает:%s\n" "$m"; exit 1; fi
[ -f '"$UNITS"'/channel-watch-shieldbot.service ] || echo "   (кнопок щита нет — слежение работает и без них, кнопки устройств потом потребуют bash install_ddos.sh)"
echo "   сторож на месте"'
}

di_need_panel() {   # $1 — mon|act
  pnl "$(declare -p DB_C APP_C)
m=\"\"
command -v docker >/dev/null || m=\"\$m
- нет docker\"
[ \"\$(docker inspect -f '{{.State.Running}}' \"\$DB_C\" 2>/dev/null)\" = true ] || m=\"\$m
- контейнер базы \$DB_C не запущен или называется иначе (--panel-container БАЗА,API)\"
if [ '$1' = act ]; then
  command -v python3 >/dev/null || m=\"\$m
- нет python3 (исполнитель кнопок написан на Python): apt install python3\"
  [ \"\$(docker inspect -f '{{.State.Running}}' \"\$APP_C\" 2>/dev/null)\" = true ] || m=\"\$m
- контейнер API \$APP_C не запущен или называется иначе (--panel-container БАЗА,API)\"
fi
if [ -n \"\$m\" ]; then printf 'на сервере панели не хватает:%s\n' \"\$m\"; exit 1; fi
if timeout 10 docker exec \"\$DB_C\" psql -U watch_ro -d postgres -At -v ON_ERROR_STOP=1 \\
     -c 'select 1 from users, hwid_user_devices, user_subscription_request_history limit 0' >/dev/null 2>&1; then
  echo '   роль watch_ro есть — база читается только на чтение отдельной ролью'
else
  echo '   роли watch_ro нет — чтение пойдёт под postgres (транзакция только на чтение). Лучше применить panel_ro_role.sql'
fi"
}

di_panel_conf() {   # где сторож берёт адрес панели и known_hosts; ставит KH и NEED_HOST
  local out
  out=$(rf1 "$(declare -p ETC P_HOST P_PORT)
python3 - \"\$ETC\" \"\$P_HOST\" \"\$P_PORT\" <<'PY'
import json, os, sys
etc, want, want_port = sys.argv[1], sys.argv[2], sys.argv[3]
def load(n):
    try:
        d = json.load(open(os.path.join(etc, n), encoding='utf-8'))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}
pu, dv = load('panel_users.json'), load('devices.json')
# так же, как devicewatch.cfg(): panel_users.json, поверх — devices.json; порт по умолчанию 22
host, port = '', 22
if pu.get('host'):
    host, port = pu['host'], pu.get('port', 22)
host = dv.get('host', host) or ''
port = dv.get('port', port)
kh = dv.get('known_hosts') or pu.get('known_hosts') or etc + '/panel_known_hosts'
if host and host != want:
    print('ERR сторож уже настроен на панель %s (devices.json или panel_users.json), а вы указали %s' % (host, want))
    sys.exit(0)
if host and str(port) != want_port:
    print('ERR сторож ходит на панель %s по ssh-порту %s (devices.json или panel_users.json), а вы указали порт %s: '
          'укажите --panel %s:%s или поправьте \"port\" в devices.json' % (host, port, want_port, host, port))
    sys.exit(0)
if not host and os.path.exists(os.path.join(etc, 'devices.json')):
    print('ERR в /etc/channel-watch/devices.json нет адреса панели и panel_users.json его не даёт: '
          'допишите в devices.json \"host\" и \"port\" или уберите файл')
    sys.exit(0)
print('OK %s %s' % ('have' if host else 'need', kh))
PY") || die "не прочитались настройки сторожа (ssh на $W_HOST или python3 там не отработал)"
  case "$out" in
    ERR*) die "${out#ERR }" ;;
    OK\ *) set -- $out; NEED_HOST=$2; KH=$3 ;;
    *) die "не прочитались настройки сторожа: $out" ;;
  esac
  # абсолютный путь без пробелов и кавычек (буква диска — только у тестов на Windows)
  [[ "$KH" =~ ^([A-Za-z]:)?/[A-Za-z0-9_./-]+$ ]] || die "странный путь known_hosts: $KH"
}

di_known_hosts() {   # ключ сервера панели в known_hosts сторожа (берётся по ssh-соединению установщика с панелью)
  local hn hk
  if [ "$P_PORT" = 22 ]; then hn=$P_HOST; else hn="[$P_HOST]:$P_PORT"; fi
  if rf1 "ssh-keygen -F $(di_q "$hn") -f $(di_q "$KH") >/dev/null 2>&1"; then say "   ключ сервера панели в $KH уже есть"; return 0; fi
  hk=$(pnl "cat /etc/ssh/ssh_host_ed25519_key.pub" | awk '{print $1" "$2}') \
    || die "не прочитался ключ сервера панели (ssh на $P_HOST не прошёл или нет /etc/ssh/ssh_host_ed25519_key.pub)"
  [[ "$hk" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+$ ]] || die "не прочитался ключ сервера панели (/etc/ssh/ssh_host_ed25519_key.pub)"
  say "   ключ сервера панели, отпечаток: $(printf '%s\n' "$hk" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')"
  say "   он взят по ssh установщика. Если ваш ssh не сверяет ключи строго (accept-new, no или сервер панели новый для"
  say "   него), сравните отпечаток с консолью панели: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
  printf '%s %s\n' "$hn" "$hk" | rf1 "$(di_pre)
f=$(di_q "$KH")
r_track mon \"\$f\"
cat >> \"\$f\"; chmod 644 \"\$f\"
r_rec mon \"\$f\"
echo '   записан в '\"\$f\""
}

di_make_key() {   # $1 — часть, $2 — путь ключа, $3 — метка; печатает ключ base64
  local pub
  rf1 "$(di_pre)
k=$(di_q "$2")
if [ ! -f \"\$k\" ]; then
  mkdir -p \"\$(dirname \"\$k\")\"
  r_track $1 \"\$k\"; r_track $1 \"\$k.pub\"
  ssh-keygen -q -t ed25519 -N '' -C $(di_q "$3") -f \"\$k\"
  r_rec $1 \"\$k\"; r_rec $1 \"\$k.pub\"
fi
chmod 600 \"\$k\"" >&2 || return 1
  pub=$(rf1 "cat $(di_q "$2.pub")")
  [[ "$pub" =~ ^ssh-ed25519\ ([A-Za-z0-9+/=]+)(\ .*)?$ ]] || { echo "странный открытый ключ $2.pub на стороже — стоп" >&2; return 1; }
  printf '%s' "${BASH_REMATCH[1]}"
}

di_ak_add() {   # $1 — часть, $2 — метка, $3 — строка, $4 — ключ base64
  pnl "$(di_pre)
r_ak_add \"\$AK\" $1 $(di_q "$2") $(di_q "$3") $(di_q "$4")"
}

di_ssh_from_rf1() {   # $1 — ключ на стороже: команда ssh к панели в виде массива S (для удалённого скрипта)
  printf 'S=(ssh -4 -T -i %s -p %s -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s root@%s)\n' \
    "$(di_q "$1")" "$P_PORT" "$(di_q "$KH")" "$P_HOST"
}

di_verify_mon() {   # с rf1 новым ключом: watch-devices отвечает, чужие слова получают точный отказ
  rf1 "set -o pipefail
$(di_ssh_from_rf1 "$MON_KEY")
$(declare -p MON_BAD MON_REFUSE W_IP)
t0=\$(date +%s%N)
out=\$(\"\${S[@]}\" </dev/null) || { echo \"вызов новым ключом не прошёл. Чаще всего — from=: панель видит сторож не с адреса \$W_IP (задайте верный --watch-ip и повторите install-monitor); ещё — known_hosts или контейнер базы\"; exit 1; }
printf '%s' \"\$out\" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(\"   превышение:\", len(d[\"over\"]), \"· без HWID:\", len(d[\"nohwid\"]), \"· прочих программ:\", len(d.get(\"other\") or []))' \\
  || { echo 'watch-devices ответил не JSON со списками — смотреть на панели: /usr/local/sbin/watch-devices'; exit 1; }
echo \"   вызов занял \$(( (\$(date +%s%N) - t0) / 1000000 )) мс\"
for bad in \"\${MON_BAD[@]}\"; do
  o=\$(\"\${S[@]}\" \"\$bad\" </dev/null || true)
  case \"\$o\" in
    *BYPASS*) echo \"   «\$bad»: команда ВЫПОЛНИЛАСЬ в обход watch-devices — стоп\"; exit 1 ;;
  esac
  if [ \"\$o\" = \"\$MON_REFUSE\" ]; then echo \"   «\$bad»: отказ — верно\"; else echo \"   «\$bad»: НЕТ отказа — стоп\"; exit 1; fi
done"
}

di_verify_act() {   # с rf1 ключом кнопок: status проходит, безобидные чужие команды получают отказ
  rf1 "set -o pipefail
$(di_ssh_from_rf1 "$ACT_KEY")
$(declare -p ACT_BAD ACT_REFUSE W_IP)
st=\$(\"\${S[@]}\" status </dev/null || true)
[ -n \"\$st\" ] || { echo \"вызов новым ключом не ответил. Чаще всего — from=: панель видит сторож не с адреса \$W_IP (задайте --watch-ip)\"; exit 1; }
printf '%s' \"\$st\" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read().strip().splitlines()[-1]); y=lambda v: \"да\" if v else (\"не проверен\" if v is None else \"НЕТ\"); print(\"   status: API\", y(d.get(\"api\")), \"· база\", y(d.get(\"db\")), \"· список устройств\", y(d.get(\"devices_api\")), \"· свои\", y(d.get(\"skip\")), \"· предел\", d.get(\"cap\"), \"· сегодня\", d.get(\"used_today\"), d.get(\"error\") or \"\"); sys.exit(0 if d.get(\"ok\") else 1)' \\
  || { echo '   status не прошёл — проверить токен, базу, контейнер API и skip.json'; exit 1; }
for bad in \"\${ACT_BAD[@]}\"; do
  o=\$(\"\${S[@]}\" \"\$bad\" </dev/null || true)
  case \"\$o\" in
    *BYPASS*) echo \"   «\$bad»: команда ВЫПОЛНИЛАСЬ в обход исполнителя — стоп\"; exit 1 ;;
    *\"\$ACT_REFUSE\"*) echo \"   «\$bad»: отказ — верно\" ;;
    *) echo \"   «\$bad»: НЕТ отказа — стоп\"; exit 1 ;;
  esac
done"
}

# ---------- install-monitor ----------
di_install_monitor() {
  say "== проверки до установки"
  di_local_check devicewatch.py panel_devices.sh sandbox_dropins.sh
  bash -n "$(dirname "${BASH_SOURCE[0]}")/panel_devices.sh" || die "panel_devices.sh: ошибка синтаксиса"
  local drop pnl_sh kb line
  drop=$(di_dropin) || exit 1
  pnl_sh=$(di_sub_containers panel_devices.sh) || exit 1
  di_need_watch mon || exit 1
  di_need_panel mon || exit 1
  di_watch_ip
  di_panel_conf

  say "== rf1: ключ (отдельный, умеет только watch-devices)"
  kb=$(di_make_key mon "$MON_KEY" "$TAG_MON") || exit 1
  di_known_hosts || exit 1
  line=$(di_key_line "$W_IP" /usr/local/sbin/watch-devices "$kb" "$TAG_MON")

  say "== панель: watch-devices (только чтение базы) и строка ключа"
  printf '%s\n' "$pnl_sh" | pnl "$(di_pre)
r_put mon /usr/local/sbin/watch-devices 755 sh" || exit 1
  di_ak_add mon "$TAG_MON" "$line" "$kb" || exit 1

  say "== rf1: devicewatch.py, настройки, служба, таймер, песочница"
  rf1 "$(di_pre)
r_put mon \"\$OPT/devicewatch.py\" 755 py" < "$(dirname "${BASH_SOURCE[0]}")/devicewatch.py" || exit 1
  local dj
  if [ "$NEED_HOST" = need ]; then
    dj=$(printf '{"enabled": true, "summary_hour": %d, "alert_new_over": false, "host": "%s", "port": %d, "known_hosts": "%s"}' \
         "$HOUR" "$P_HOST" "$P_PORT" "$KH")
  else
    dj=$(printf '{"enabled": true, "summary_hour": %d, "alert_new_over": false}' "$HOUR")
  fi
  printf '%s\n' "$dj" | rf1 "$(di_pre)
if [ -f \"\$ETC/devices.json\" ]; then cat >/dev/null; echo '   devices.json уже есть — не трогаю (час сводки в нём прежний)'
else r_put mon \"\$ETC/devices.json\" 644; echo '   devices.json записан'; fi" || exit 1
  di_service | rf1 "$(di_pre)
r_put mon \"\$UNITS/channel-watch-devices.service\" 644" || exit 1
  di_timer | rf1 "$(di_pre)
r_put mon \"\$UNITS/channel-watch-devices.timer\" 644" || exit 1
  printf '%s\n' "$drop" | rf1 "$(di_pre)
r_mkdir mon \"\$UNITS/channel-watch-devices.service.d\" 755 rmdir
r_put mon \"\$UNITS/channel-watch-devices.service.d/50-sandbox.conf\" 644" || exit 1

  say "== проверка: вызов новым ключом (печатаются только числа) и отказ на чужие слова"
  di_verify_mon || { say "установка остановлена до включения таймера; убрать поставленное: bash devices_install.sh rollback …"; exit 1; }

  say "== пробный проход без отправки, затем таймер"
  rf1 "set -eo pipefail; systemctl daemon-reload; cd $(di_q "$OPT")
out=\$(timeout 150 python3 devicewatch.py --dry --summary)
printf '%s\n' \"\$out\" | grep -q 'Сторож · устройства: сводка' || { echo 'пробная сводка не собралась — стоп'; exit 1; }
echo \"   строк в сводке: \$(printf '%s\n' \"\$out\" | grep -c '^•' || true)\"
systemctl enable --now channel-watch-devices.timer >/dev/null 2>&1
systemctl list-timers channel-watch-devices.timer --no-pager | head -n 3" \
    || { say "таймер не включён; убрать поставленное: bash devices_install.sh rollback …"; exit 1; }
  say "готово: сводка раз в день с ${HOUR}:00 МСК (если devices.json новый). Дальше, по желанию: token-help, затем install-buttons"
}

# ---------- кнопки ----------
di_sync_skip() {   # свои — те же, что пропускает сторож (banme.json + devices.json); через stdin
  rf1 "cd $(di_q "$OPT") && python3 -c 'import json, devicewatch; c = devicewatch.cfg(); print(json.dumps({k: c[k] for k in (\"skip_users\", \"skip_prefixes\")}, ensure_ascii=False))'" \
    | pnl "$(di_pre)
r_mkdir act /etc/watch-act 700 rmdir
r_put act /etc/watch-act/skip.json 600 skip" || { say "skip.json не записан — стоп"; return 1; }
}

di_token_help() {
  local key="" port="${P_PORT:-22}" host="${P_HOST:-АДРЕС_ПАНЕЛИ}" remote
  [ -z "${KEY:-}" ] || key="-i $(di_q "$KEY") "
  [ -n "${P_HOST:-}" ] || port="ПОРТ"
  remote='umask 077; mkdir -p /etc/watch-act; chmod 700 /etc/watch-act; t=$(tr -d "\r\n"); [ -n "$t" ] || { echo "токен пустой — не записан"; exit 1; }; printf %s "$t" > /etc/watch-act/token.new && chown root:root /etc/watch-act/token.new && chmod 600 /etc/watch-act/token.new && mv -f /etc/watch-act/token.new /etc/watch-act/token && echo "записан, знаков: ${#t}"'
  cat <<EOF
ТОКЕН API ПАНЕЛИ — кладёте вы, один раз (установщик его не читает и не передаёт).
Токен API создаётся в веб-интерфейсе панели Remnawave. Он идёт по ssh через stdin: на экран, в историю команд
и в список процессов не попадает. На панели — /etc/watch-act/token, root, права 600.

Токен лежит у вас в файле (одна строка, только токен; путь — ваш):
  tr -d '\r\n' < ~/.secrets/remnawave_api_token | ssh ${key}-p $port root@$host '$remote'

Или в переменной окружения, заданной заранее (не в этой же строке):
  printf %s "\$REMNAWAVE_API_TOKEN" | ssh ${key}-p $port root@$host '$remote'

Потом: bash devices_install.sh install-buttons … (если install-buttons уже остановился на токене — просто повторить).
Токен даёт полную власть над панелью: кладите его только на сервер панели, не в чат и не в репозиторий.
EOF
}

di_bot_swap() {   # программы кнопок на rf1 и перезапуск shieldbot; не поднялся — прежние файлы обратно ($1 — проверка, по умолчанию py)
  local here f chk=${1-py} wait=${DI_WAIT:-5}
  [[ "$wait" =~ ^[0-9]{1,3}$ ]] || wait=5
  case "$chk" in py|"") ;; *) chk=py ;; esac
  here=$(dirname "${BASH_SOURCE[0]}")
  for f in devicebot.py devicewatch.py shieldbot.py; do
    if ! rf1 "$(di_pre)
r_put bot \"\$OPT/$f\" 755 $chk" < "$here/$f"; then
      rf1 "$(di_pre)
r_undo bot" || true
      return 1
    fi
  done
  rf1 "$(di_pre)
set +e
systemctl daemon-reload
systemctl restart channel-watch-shieldbot; sleep $wait
if systemctl is-active --quiet channel-watch-shieldbot; then echo '   shieldbot: работает'; exit 0; fi
echo '   shieldbot НЕ поднялся — возвращаю прежние файлы'
r_undo bot
systemctl daemon-reload; systemctl restart channel-watch-shieldbot; sleep $wait
if systemctl is-active --quiet channel-watch-shieldbot; then echo '   прежний shieldbot снова работает'
else echo '   и прежний shieldbot НЕ поднялся — смотреть journalctl -u channel-watch-shieldbot'; fi
exit 1"
}

di_install_buttons() {
  say "== проверки до установки"
  di_local_check devicewatch.py devicebot.py shieldbot.py panel_devices_act.py
  local act_py kb line
  act_py=$(di_sub_containers panel_devices_act.py) || exit 1
  di_need_watch act || exit 1
  di_need_panel act || exit 1
  di_watch_ip
  di_panel_conf
  rf1 "test -s $(di_q "$KH")" || die "на стороже нет $KH (ставит install-monitor) — сначала install-monitor"

  say "== rf1: ключ (отдельный, умеет только watch-devices-act)"
  kb=$(di_make_key act "$ACT_KEY" "$TAG_ACT") || exit 1
  line=$(di_key_line "$W_IP" /usr/local/sbin/watch-devices-act "$kb" "$TAG_ACT")

  say "== панель: исполнитель, свои (skip.json), строка ключа"
  printf '%s\n' "$act_py" | pnl "$(di_pre)
r_put act /usr/local/sbin/watch-devices-act 755 py" || exit 1
  di_sync_skip || exit 1
  di_ak_add act "$TAG_ACT" "$line" "$kb" || exit 1

  say "== токен API на панели (только есть/нет, значение не читается)"
  if ! pnl "test -s /etc/watch-act/token && chown root:root /etc/watch-act/token && chmod 600 /etc/watch-act/token"; then
    say "на панели нет /etc/watch-act/token — без него исполнитель не работает; программы на стороже не заменены"
    say "(на стороже создан только ключ кнопок $ACT_KEY, его уберёт rollback buttons)."
    di_token_help
    say "установка остановлена; положите токен и снова install-buttons"
    exit 3
  fi

  say "== проверка: status новым ключом и отказы на безобидные чужие команды"
  di_verify_act || { say "файлы на стороже не заменены; убрать поставленное на панели: bash devices_install.sh rollback buttons …"; exit 1; }

  say "== rf1: devicebot.py, devicewatch.py, shieldbot.py; перезапуск кнопок щита"
  if ! di_bot_swap; then
    say "файлы на стороже вернулись сами; на панели исполнитель и строка ключа остались (без кнопок их никто не вызывает)."
    say "убрать и их: bash devices_install.sh rollback buttons …"
    exit 1
  fi
  say "готово: кнопки появятся в рабочие часы при следующем проходе таймера channel-watch-devices."
  say "до первого настоящего «Отключить» проверьте смену ключей на тестовой подписке: клиенты переподключаются до 5 часов."
}

# ---------- status, rollback ----------
di_status() {
  say "== rf1"
  rf1 "systemctl list-timers channel-watch-devices.timer --no-pager 2>/dev/null | head -n 3
echo \"служба: \$(systemctl show -p Result --value channel-watch-devices.service 2>/dev/null) · кнопки щита: \$(systemctl is-active channel-watch-shieldbot 2>/dev/null)\"
ls -l $(di_q "$MON_KEY") $(di_q "$ACT_KEY") $(di_q "$OPT/devicebot.py") 2>&1 | sed 's/^/  /'
journalctl -u channel-watch-devices.service -n 5 --no-pager -o cat 2>/dev/null
grep -E 'devices:|shield: устройства' /var/log/channel-watch.log 2>/dev/null | tail -n 5
python3 -c 'import json; s=json.load(open(\"/var/lib/channel-watch/devices_state.json\")); c=s.get(\"cur\") or {}; print(\"сводка:\", s.get(\"summary_day\"), \"· сбоев подряд:\", s.get(\"fetch_fail\"), \"· превышение:\", len(c.get(\"over\") or {}), \"· без HWID:\", len(c.get(\"nohwid\") or {}))' 2>/dev/null || echo 'состояния ещё нет'
ls -1d $(di_q "$BASE")/devices-* 2>/dev/null | tail -n 1 | sed 's/^/копии: /'" || true
  say "== панель"
  pnl "echo \"строк ключа: слежение \$(grep -c $(di_q "$TAG_MON") /root/.ssh/authorized_keys) · кнопки \$(grep -c $(di_q "$TAG_ACT") /root/.ssh/authorized_keys)\"
ls -l /usr/local/sbin/watch-devices /usr/local/sbin/watch-devices-act 2>&1 | sed 's/^/  /'
if [ -s /etc/watch-act/token ]; then echo \"токен: есть (\$(stat -c '%a %U' /etc/watch-act/token))\"; else echo 'токен: НЕТ'; fi
tail -n 10 /var/log/watch-devices-act.log 2>/dev/null || echo 'журнал действий пуст'" || true
}

di_rollback() {
  local part=${1:-all} rc=0
  case "$part" in all|buttons) ;; *) die "rollback: «$part» — можно buttons или all" ;; esac
  say "== кнопки: панель (сначала снять доступ ключа)"
  pnl "$(di_pre)
set +e
r_ak_del \"\$AK\" act || exit 1
mine=''; grep -qxF /usr/local/sbin/watch-devices-act \"\$B/act.created\" 2>/dev/null && mine=1
r_undo act
# состояние исполнителя (предел за день) — только если сам исполнитель ставил установщик и сейчас он убран
if [ -n \"\$mine\" ] && [ ! -e /usr/local/sbin/watch-devices-act ] && [ -d /var/lib/watch-act ]; then
  rm -rf /var/lib/watch-act && echo '   убрано состояние исполнителя /var/lib/watch-act'
fi
[ ! -e /etc/watch-act/token ] || echo '   /etc/watch-act/token оставлен — его клали вы, не установщик; убрать: rm /etc/watch-act/token'
echo '   журнал /var/log/watch-devices-act.log оставлен'" || { rc=1; say "панель: откат кнопок НЕ прошёл — повторить rollback"; }
  say "== кнопки: rf1"
  rf1 "$(di_pre)
set +e
r_undo bot
systemctl daemon-reload
[ -f \"\$UNITS/channel-watch-shieldbot.service\" ] && systemctl restart channel-watch-shieldbot
r_undo act" || rc=1
  if [ "$part" = all ]; then
    say "== слежение: панель"
    pnl "$(di_pre)
set +e
r_ak_del \"\$AK\" mon || exit 1
r_undo mon
r_close" || { rc=1; say "панель: откат слежения НЕ прошёл — повторить rollback"; }
    say "== слежение: rf1"
    rf1 "$(di_pre)
set +e
if [ -f \"\$B/mon.installed.sha256\" ] && grep -q 'channel-watch-devices.timer' \"\$B/mon.installed.sha256\"; then
  systemctl disable --now channel-watch-devices.timer >/dev/null 2>&1
fi
mine=''; grep -qxF \"\$OPT/devicewatch.py\" \"\$B/mon.created\" 2>/dev/null && mine=1
r_undo mon
systemctl daemon-reload
if [ -n \"\$mine\" ] && [ ! -f \"\$OPT/devicewatch.py\" ]; then rm -f /var/lib/channel-watch/devices_state.json; fi
r_close" || rc=1
  fi
  [ "$rc" -eq 0 ] && say "откат закончен (копии — в $BASE/devices-*/ на обоих серверах)"
  return "$rc"
}

di_main() {
  set -euo pipefail
  di_parse "$@"
  TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
  case "$CMD" in
    help) di_help ;;
    "") di_help; exit 2 ;;
    token-help) di_token_help ;;
    install-monitor) di_need_hosts; di_install_monitor ;;
    install-buttons) di_need_hosts; di_install_buttons ;;
    status) di_need_hosts; di_status ;;
    sync-skip) di_need_hosts; di_panel_conf; di_sync_skip ;;
    rollback) di_need_hosts; di_rollback "$ARG" ;;
    *) echo "не знаю команду: $CMD" >&2; di_help >&2; exit 2 ;;
  esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  di_main "$@"
fi
