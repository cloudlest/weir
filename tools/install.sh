#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
DESTDIR="${DESTDIR:-}"
OPTIMIZE="${OPTIMIZE:-ReleaseSafe}"
BUILD=1

for arg in "$@"; do
    case "$arg" in
        --no-build) BUILD=0 ;;
        --help|-h)
            echo "Usage: sudo $0 [--no-build]"
            echo "Environment: PREFIX=/usr/local DESTDIR= OPTIMIZE=ReleaseSafe"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$DESTDIR" && $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo $0" >&2
    exit 1
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "$BUILD" -eq 1 ]]; then
    if [[ -n "${SUDO_USER:-}" && $EUID -eq 0 ]]; then
        su -s /bin/sh "$SUDO_USER" -c "cd '$root' && zig build -Doptimize='$OPTIMIZE'"
    else
        (cd "$root" && zig build -Doptimize="$OPTIMIZE")
    fi
fi

for name in weir weir-daemon weir-gui; do
    install -Dm755 "$root/zig-out/bin/$name" "$DESTDIR$PREFIX/bin/$name"
done

install -Dm644 "$root/packaging/weir.desktop" "$DESTDIR$PREFIX/share/applications/weir.desktop"
install -Dm644 "$root/packaging/weir.svg" "$DESTDIR$PREFIX/share/icons/hicolor/scalable/apps/weir.svg"
install -Dm644 "$root/packaging/weir.png" "$DESTDIR$PREFIX/share/icons/hicolor/128x128/apps/weir.png"

if [[ -n "$DESTDIR" ]]; then
    install -Dm644 "$root/packaging/weir.service" "$DESTDIR/usr/lib/systemd/system/weir.service"
    sed -i "s|^ExecStart=.*|ExecStart=$PREFIX/bin/weir-daemon|" "$DESTDIR/usr/lib/systemd/system/weir.service"
    install -Dm644 "$root/packaging/weir.sysusers" "$DESTDIR/usr/lib/sysusers.d/weir.conf"
    exit 0
fi

groupadd -rf weir
if [[ -n "${SUDO_USER:-}" ]] && ! id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx weir; then
    usermod -aG weir "$SUDO_USER"
fi

install -Dm644 "$root/packaging/weir.service" /etc/systemd/system/weir.service
sed -i "s|^ExecStart=.*|ExecStart=$PREFIX/bin/weir-daemon|" /etc/systemd/system/weir.service

systemctl daemon-reload
if systemctl is-active --quiet weir.service; then
    systemctl restart weir.service
else
    systemctl enable --now weir.service
fi

if [[ ! -e "$PREFIX/share/icons/hicolor/index.theme" && -f /usr/share/icons/hicolor/index.theme ]]; then
    install -Dm644 /usr/share/icons/hicolor/index.theme "$PREFIX/share/icons/hicolor/index.theme"
fi
sed -i "s|^Icon=.*|Icon=$PREFIX/share/icons/hicolor/scalable/apps/weir.svg|" "$PREFIX/share/applications/weir.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "$PREFIX/share/applications" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "$PREFIX/share/icons/hicolor" || true
fi
