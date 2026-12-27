#!/usr/bin/env bash
# LinBox — установка одной строкой: системные зависимости + Bun + репозиторий + команда `linbox`.
#
#   curl -fsSL https://raw.githubusercontent.com/kitsuneProtect/LinBox/main/scripts/install.sh | bash
#
# Из клона: bash scripts/install.sh [опции]
#
# Опции:
#   --dir DIR          каталог установки (по умолчанию ~/.local/share/linbox)
#   --bin-dir DIR      куда положить команду linbox (по умолчанию ~/.local/bin)
#   --data DIR         SANDBOX_HOME для linbox (данные боксов; по умолчанию — стандартные пути)
#   --with-vm          поставить зависимости MicroVM (QEMU/KVM)
#   --no-deps          не ставить системные пакеты
#   --skip-typecheck   пропустить bun run typecheck
#   --repo URL         URL git-репозитория (по умолчанию github.com/kitsuneProtect/LinBox)
set -euo pipefail

REPO_URL="https://github.com/kitsuneProtect/LinBox.git"
INSTALL_DIR=""
BIN_DIR="$HOME/.local/bin"
DATA_DIR=""
WITH_VM=0
NO_DEPS=0
SKIP_TC=0

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==> !\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m==> ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() { grep '^#' "$0" | tail -n +2 | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) INSTALL_DIR="${2:?--dir требует путь}"; shift 2 ;;
    --bin-dir) BIN_DIR="${2:?--bin-dir требует путь}"; shift 2 ;;
    --data) DATA_DIR="${2:?--data требует путь}"; shift 2 ;;
    --with-vm) WITH_VM=1; shift ;;
    --no-deps) NO_DEPS=1; shift ;;
    --skip-typecheck) SKIP_TC=1; shift ;;
    --repo) REPO_URL="${2:?--repo требует url}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "неизвестный флаг: $1 (см. --help)" ;;
  esac
done
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/share/linbox}"

# локальная копия репозитория (если скрипт запущен из клона, а не по pipe)
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
REPO_LOCAL=""
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
  [ -f "$SCRIPT_DIR/../package.json" ] && REPO_LOCAL="$(cd "$SCRIPT_DIR/.." && pwd)"
fi

# --- пакетный менеджер ---
PM=""
for c in pacman apt-get dnf zypper apk; do
  command -v "$c" >/dev/null 2>&1 && { PM="$c"; break; }
done

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi

install_one() { # один пакет = одна команда (построчно; сбой не прерывает установку)
  case "$PM" in
    pacman)  $SUDO pacman -S --needed --noconfirm "$1" ;;
    apt-get) DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "$1" ;;
    dnf)     $SUDO dnf install -y "$1" ;;
    zypper)  $SUDO zypper -n install -y "$1" ;;
    apk)     $SUDO apk add "$1" ;;
  esac
}

deps_install() {
  [ -n "$PM" ] || { warn "пакетный менеджер не найден — поставьте зависимости вручную (README «Ручная установка»)"; return 1; }
  if [ -z "$SUDO" ] && [ "$(id -u)" -ne 0 ]; then
    warn "нет sudo и это не root — системные пакеты пропускаются"; return 1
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
    log "apt-get update"; $SUDO apt-get update || warn "apt-get update не удался (продолжаю)"
  fi
  local LIST=("${BASE[@]}")
  [ "$WITH_VM" -eq 1 ] && LIST+=("${VM[@]}")
  local p
  for p in "${LIST[@]}"; do
    log "install: $p"
    install_one "$p" || warn "не удалось поставить $p (продолжаю)"
  done
  if [ "${#OPT[@]}" -gt 0 ]; then
    for p in "${OPT[@]}"; do
      log "install (best-effort): $p"
      install_one "$p" || warn "опциональный $p не поставился (nested Wayland будет недоступен)"
    done
  fi
}

ensure_bun() {
  if command -v bun >/dev/null 2>&1; then
    log "bun: $(bun --version)"
    return
  fi
  log "установка Bun"
  curl -fsSL https://bun.sh/install | bash
  export PATH="$HOME/.bun/bin:$PATH"
  command -v bun >/dev/null 2>&1 || die "bun не найден после установки"
}

repo_fetch() {
  if [ -n "$REPO_LOCAL" ]; then
    log "копирование локальной копии: $REPO_LOCAL → $INSTALL_DIR"
    mkdir -p "$INSTALL_DIR"
    if [ -d "$REPO_LOCAL/.git" ] && command -v git >/dev/null 2>&1; then
      git -C "$REPO_LOCAL" archive HEAD | tar -x -C "$INSTALL_DIR"
    else
      tar -C "$REPO_LOCAL" -cf - \
        --exclude='./.git' --exclude='node_modules' --exclude='./docs/PLAN.md' \
        . | tar -x -C "$INSTALL_DIR"
    fi
  else
    command -v git >/dev/null 2>&1 || die "git не найден — поставьте git или запустите из клона: bash scripts/install.sh --dir ..."
    if [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
      die "каталог $INSTALL_DIR не пуст — укажите другой --dir или удалите его"
    fi
    log "git clone: $REPO_URL → $INSTALL_DIR"
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  fi
}

setup_project() {
  log "bun install"
  ( cd "$INSTALL_DIR" && bun install )
  if [ "$SKIP_TC" -eq 1 ]; then
    warn "typecheck пропущен (--skip-typecheck)"
  else
    log "bun run typecheck"
    ( cd "$INSTALL_DIR" && bun run typecheck ) || warn "typecheck сообщил ошибки (установка продолжается)"
  fi
}

write_launcher() {
  mkdir -p "$BIN_DIR"
  local out="$BIN_DIR/linbox"
  log "команда linbox → $out"
  cat > "$out" <<EOF
#!/usr/bin/env bash
# LinBox launcher (сгенерирован scripts/install.sh; перегенерация — повторный запуск install.sh)
set -euo pipefail
LINBOX_ROOT="$INSTALL_DIR"
export PATH="\$HOME/.bun/bin:\$PATH"
if [ -n "\${LINBOX_DATA:-}" ]; then
  export SANDBOX_HOME="\$LINBOX_DATA"
elif [ -n "$DATA_DIR" ]; then
  export SANDBOX_HOME="$DATA_DIR"
fi
cd "\$LINBOX_ROOT"
if [ "\$#" -eq 0 ]; then
  exec bun run tui
fi
exec bun run packages/cli/src/index.ts "\$@"
EOF
  chmod 755 "$out"
  case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) warn "$BIN_DIR не в PATH — добавьте: export PATH=\"$BIN_DIR:\$PATH\"" ;;
  esac
}

log "LinBox install → $INSTALL_DIR"
if [ "$NO_DEPS" -eq 1 ]; then
  warn "--no-deps: системные пакеты пропущены"
else
  deps_install || true
fi
ensure_bun
repo_fetch
setup_project
write_launcher

echo
log "готово"
echo "  linbox                     # TUI"
echo "  linbox list                # CLI (любая команда CLI)"
if [ -n "$DATA_DIR" ]; then
  echo "  (данные боксов: SANDBOX_HOME=$DATA_DIR)"
fi
echo "  удаление: rm -rf $INSTALL_DIR $BIN_DIR/linbox"
