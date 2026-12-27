#!/usr/bin/env bash
# LinBox — портативный режим: скачивание в указанный каталог, зависимости построчно,
# настройка и запуск через bun из этого каталога (всё самодостаточно в одной папке).
#
#   curl -fsSL https://raw.githubusercontent.com/kitsuneProtect/LinBox/main/scripts/portable.sh | bash -s -- ~/linbox-portable
#
# Из клона: bash scripts/portable.sh [DIR] [опции]
#
# Опции:
#   DIR                каталог установки (по умолчанию $PWD/linbox-portable)
#   --with-vm          поставить зависимости MicroVM (QEMU/KVM)
#   --no-deps          не ставить системные пакеты
#   --local            скопировать из локального клона (где лежит сам скрипт), без git clone
#   --skip-typecheck   пропустить bun run typecheck
#   --repo URL         URL git-репозитория (по умолчанию github.com/kitsuneProtect/LinBox)
#
# После установки каталог самодостаточен:
#   cd DIR && ./linbox                 # TUI (данные в DIR/data)
#   cd DIR && ./linbox list            # CLI
#   cd DIR && bun run tui              # то же напрямую через bun
#   cd DIR && bun run packages/cli/src/index.ts list
set -euo pipefail

REPO_URL="https://github.com/kitsuneProtect/LinBox.git"
DIR=""
WITH_VM=0
NO_DEPS=0
LOCAL=0
SKIP_TC=0

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==> !\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m==> ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() { grep '^#' "$0" | tail -n +2 | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --with-vm) WITH_VM=1; shift ;;
    --no-deps) NO_DEPS=1; shift ;;
    --local) LOCAL=1; shift ;;
    --skip-typecheck) SKIP_TC=1; shift ;;
    --repo) REPO_URL="${2:?--repo требует url}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --*) die "неизвестный флаг: $1 (см. --help)" ;;
    *) DIR="$1"; shift ;;
  esac
done
DIR="${DIR:-$PWD/linbox-portable}"

SCRIPT_PATH="${BASH_SOURCE[0]:-}"
REPO_LOCAL=""
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
  [ -f "$SCRIPT_DIR/../package.json" ] && REPO_LOCAL="$(cd "$SCRIPT_DIR/.." && pwd)"
fi
if [ "$LOCAL" -eq 1 ] && [ -z "$REPO_LOCAL" ]; then
  die "--local: скрипт запущен не из клона репозитория (запуск по pipe). Уберите --local или запустите из клона"
fi

PM=""
for c in pacman apt-get dnf zypper apk; do
  command -v "$c" >/dev/null 2>&1 && { PM="$c"; break; }
done

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi

# --- зависимости построчно: каждый пакет отдельной командой, сбой не прерывает ---
deps_install() {
  [ -n "$PM" ] || { warn "пакетный менеджер не найден — ставьте зависимости вручную, список ниже"; return 1; }
  if [ -z "$SUDO" ] && [ "$(id -u)" -ne 0 ]; then
    warn "нет sudo и это не root — пропускаю системные пакеты (список ниже)"; return 1
  fi
  local BASE VM OPT
  case "$PM" in
    pacman)
      BASE=(bubblewrap passt nftables util-linux tar gcc libdbus fuse3 openssl zstd e2fsprogs git pkgconf wl-clipboard)
      VM=(qemu-base)
      OPT=(wlroots0.20 wayland-protocols libxkbcommon) ;;
    apt-get)
      BASE=(bubblewrap passt nftables util-linux tar gcc libdbus-1-dev libfuse3-dev libssl-dev zstd e2fsprogs git pkg-config wl-clipboard)
      VM=(qemu-system-x86)
      OPT=(wayland-protocols libxkbcommon-dev libwayland-dev) ;;
    dnf)
      BASE=(bubblewrap passt nftables util-linux tar gcc dbus-devel fuse3-devel openssl-devel zstd e2fsprogs git pkgconf-pkg-config wl-clipboard)
      VM=(qemu-kvm)
      OPT=(wayland-protocols-devel libxkbcommon-devel) ;;
    zypper)
      BASE=(bubblewrap passt nftables util-linux tar gcc libdbus-1-devel fuse3-devel libopenssl-devel zstd e2fsprogs git pkg-config wl-clipboard)
      VM=(qemu-x86)
      OPT=(wayland-protocols-devel libxkbcommon-devel) ;;
    apk)
      BASE=(bubblewrap passt nftables util-linux tar gcc dbus-dev fuse3-dev openssl-dev zstd e2fsprogs git pkgconfig wl-clipboard)
      VM=(qemu-system-x86_64)
      OPT=() ;;
  esac
  if [ "$PM" = "apt-get" ]; then
    log "1/4 зависимости: apt-get update"; $SUDO apt-get update || warn "apt-get update не удался (продолжаю)"
  fi
  local LIST=("${BASE[@]}")
  [ "$WITH_VM" -eq 1 ] && LIST+=("${VM[@]}")
  local p
  for p in "${LIST[@]}"; do
    log "зависимости: $p"
    case "$PM" in
      pacman)  $SUDO pacman -S --needed --noconfirm "$p" || warn "$p не поставился (продолжаю)" ;;
      apt-get) DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "$p" || warn "$p не поставился (продолжаю)" ;;
      dnf)     $SUDO dnf install -y "$p" || warn "$p не поставился (продолжаю)" ;;
      zypper)  $SUDO zypper -n install -y "$p" || warn "$p не поставился (продолжаю)" ;;
      apk)     $SUDO apk add "$p" || warn "$p не поставился (продолжаю)" ;;
    esac
  done
  if [ "${#OPT[@]}" -gt 0 ]; then
    for p in "${OPT[@]}"; do
      log "зависимости (best-effort): $p"
      case "$PM" in
        pacman)  $SUDO pacman -S --needed --noconfirm "$p" || warn "$p не поставился (nested Wayland недоступен)" ;;
        apt-get) DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "$p" || warn "$p не поставился (nested Wayland недоступен)" ;;
        dnf)     $SUDO dnf install -y "$p" || warn "$p не поставился (nested Wayland недоступен)" ;;
        zypper)  $SUDO zypper -n install -y "$p" || warn "$p не поставился (nested Wayland недоступен)" ;;
        apk)     $SUDO apk add "$p" || warn "$p не поставился (nested Wayland недоступен)" ;;
      esac
    done
  fi
}

check_critical() {
  local b missing=0
  for b in bwrap pasta nft tar gcc; do
    if ! command -v "$b" >/dev/null 2>&1; then
      warn "не найден: $b ($([ "$b" = pasta ] && echo 'managed-сеть' || ([ "$b" = nft ] && echo 'firewall' || ([ "$b" = bwrap ] && echo 'Namespace-бэкенд' || echo 'сборка helperов'))))"
      missing=1
    fi
  done
  [ "$missing" -eq 0 ] || warn "недостающие пакеты — установите их и перезапустите команды"
}

ensure_bun() {
  if command -v bun >/dev/null 2>&1; then
    log "bun: $(bun --version)"
    return
  fi
  log "2/4 зависимости: установка Bun"
  curl -fsSL https://bun.sh/install | bash
  export PATH="$HOME/.bun/bin:$PATH"
  command -v bun >/dev/null 2>&1 || die "bun не найден после установки"
}

repo_fetch() {
  if [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    die "каталог $DIR не пуст — укажите другой или удалите его"
  fi
  if [ "$LOCAL" -eq 1 ]; then
    log "3/4 репозиторий: копирование $REPO_LOCAL → $DIR"
    mkdir -p "$DIR"
    if [ -d "$REPO_LOCAL/.git" ] && command -v git >/dev/null 2>&1; then
      git -C "$REPO_LOCAL" archive HEAD | tar -x -C "$DIR"
    else
      tar -C "$REPO_LOCAL" -cf - \
        --exclude='./.git' --exclude='node_modules' --exclude='./docs/PLAN.md' \
        . | tar -x -C "$DIR"
    fi
  else
    command -v git >/dev/null 2>&1 || die "git не найден — поставьте git или запустите из клона с --local"
    log "3/4 репозиторий: git clone $REPO_URL → $DIR"
    git clone --depth 1 "$REPO_URL" "$DIR"
  fi
}

setup_project() {
  log "4/4 настройка: bun install"
  ( cd "$DIR" && bun install )
  if [ "$SKIP_TC" -eq 1 ]; then
    warn "typecheck пропущен (--skip-typecheck)"
  else
    log "bun run typecheck"
    ( cd "$DIR" && bun run typecheck ) || warn "typecheck сообщил ошибки (установка продолжается)"
  fi
  mkdir -p "$DIR/data"
}

write_shim() {
  cat > "$DIR/linbox" <<EOF
#!/usr/bin/env bash
# LinBox portable shim (сгенерирован scripts/portable.sh)
# Данные боксов: SANDBOX_HOME=$DIR/data (переопределение: LINBOX_DATA=/path ./linbox ...)
set -euo pipefail
export SANDBOX_HOME="\${LINBOX_DATA:-$DIR/data}"
export PATH="\$HOME/.bun/bin:\$PATH"
cd "$DIR"
if [ "\$#" -eq 0 ]; then
  exec bun run tui
fi
exec bun run packages/cli/src/index.ts "\$@"
EOF
  chmod 755 "$DIR/linbox"
}

log "LinBox portable → $DIR"
if [ "$NO_DEPS" -eq 1 ]; then
  warn "--no-deps: системные пакеты пропущены"
else
  deps_install || true
  check_critical
fi
ensure_bun
repo_fetch
setup_project
write_shim

echo
log "готово: всё лежит в $DIR (config/data/run — в $DIR/data)"
echo "  cd $DIR && ./linbox                # TUI"
echo "  cd $DIR && ./linbox list           # CLI"
echo "  cd $DIR && bun run tui             # то же напрямую через bun"
echo "  cd $DIR && bun run packages/cli/src/index.ts list"
echo "  перенос: достаточно скопировать каталог целиком (bun должен быть установлен)"
