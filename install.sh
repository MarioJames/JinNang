#!/usr/bin/env bash
set -euo pipefail

# Download a published binary; no compiler, root access, or vault changes needed.
main() {
    local repo='https://github.com/MarioJames/JinNang'
    local version="${JINNANG_VERSION:-latest}"
    local install_dir="${JINNANG_INSTALL_DIR:-$HOME/.local/bin}"
    local arch asset gui_asset latest_url base data_home
    local gui=0 uninstall_gui=0

    fail() { printf 'jinnang install: %s\n' "$*" >&2; exit 1; }
    usage() {
        printf '%s\n' \
            'Usage: bash install.sh [--gui] [--uninstall-gui]' \
            '' \
            'Install the jinnang CLI. With --gui, also install jinnang-gui and' \
            'register its desktop menu entry and icon. Without --gui, only the' \
            'jinnang CLI is installed.' \
            '' \
            'Options:' \
            '  --gui            Also install jinnang-gui (or set JINNANG_GUI=1)' \
            '  --uninstall-gui  Remove jinnang-gui and its desktop entry and icon;' \
            '                   the jinnang CLI and vault data are kept' \
            '  -h, --help       Show this help and exit' \
            '' \
            'Environment:' \
            '  JINNANG_VERSION       Release tag to install (default: latest)' \
            '  JINNANG_INSTALL_DIR   Install directory (default: ~/.local/bin)' \
            '  JINNANG_GUI=1         Same as --gui'
    }

    if [[ "${JINNANG_GUI:-}" == 1 ]]; then
        gui=1
    fi
    while (($#)); do
        case "$1" in
            --gui) gui=1 ;;
            --uninstall-gui) uninstall_gui=1 ;;
            --help|-h) usage; return 0 ;;
            *) fail "unknown argument: $1" ;;
        esac
        shift
    done
    if ((gui && uninstall_gui)); then
        fail '--gui and --uninstall-gui cannot be combined'
    fi
    if ((uninstall_gui)); then
        [[ "$install_dir" == /* ]] || fail 'JINNANG_INSTALL_DIR must be an absolute path'
        [[ ! -d "$install_dir/jinnang-gui" ]] || fail "$install_dir/jinnang-gui is a directory"
        if [[ -x "$install_dir/jinnang-gui" ]]; then
            "$install_dir/jinnang-gui" --uninstall
        else
            if [[ -n "${XDG_DATA_HOME:-}" ]]; then
                data_home="$XDG_DATA_HOME"
            elif [[ -n "${HOME:-}" ]]; then
                data_home="$HOME/.local/share"
            else
                fail 'set HOME or XDG_DATA_HOME to remove the desktop entry manually'
            fi
            rm -f -- "$data_home/applications/jinnang.desktop" \
                "$data_home/icons/hicolor/256x256/apps/jinnang.png"
        fi
        rm -f -- "$install_dir/jinnang-gui"
        printf 'Uninstalled %s/jinnang-gui\n' "$install_dir"
        return 0
    fi

    [[ "$(uname -s)" == Linux ]] || fail 'only Linux is supported'
    case "$(uname -m)" in
        x86_64) arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *) fail 'supported architectures: x86_64, aarch64' ;;
    esac
    for tool in curl tar sha256sum awk mktemp mkdir cp chmod mv rm; do
        command -v "$tool" >/dev/null || fail "required command not found: $tool"
    done
    [[ "$install_dir" == /* ]] || fail 'JINNANG_INSTALL_DIR must be an absolute path'
    [[ ! -d "$install_dir/jinnang" ]] || fail "$install_dir/jinnang is a directory"
    [[ ! -d "$install_dir/jinnang-gui" ]] || fail "$install_dir/jinnang-gui is a directory"

    if [[ "$version" == latest ]]; then
        # Resolve once so an intervening release cannot mix checksums and binaries.
        latest_url=$(curl --fail --silent --show-error --location --head \
            --output /dev/null --write-out '%{url_effective}' "$repo/releases/latest")
        case "$latest_url" in
            "$repo/releases/tag/"*) version=${latest_url#"$repo/releases/tag/"} ;;
            *) fail 'could not resolve the latest release' ;;
        esac
    fi
    [[ "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || fail 'invalid release tag'
    base="$repo/releases/download/$version"
    asset="jinnang-$arch-unknown-linux-musl.tar.gz"
    gui_asset="jinnang-gui-$arch-unknown-linux-gnu.tar.gz"

    # Global variables let the EXIT trap clean up after any download/check failure.
    tmp_dir=$(mktemp -d)
    staged=''
    staged_gui=''
    trap 'rm -rf -- "$tmp_dir"; if [[ -n "$staged" ]]; then rm -f -- "$staged"; fi; if [[ -n "$staged_gui" ]]; then rm -f -- "$staged_gui"; fi' EXIT
    curl --fail --silent --show-error --location "$base/SHA256SUMS" --output "$tmp_dir/SHA256SUMS"
    curl --fail --silent --show-error --location "$base/$asset" --output "$tmp_dir/$asset"
    if ((gui)); then
        curl --fail --silent --show-error --location "$base/$gui_asset" --output "$tmp_dir/$gui_asset"
    fi
    awk -v file="$asset" '$2 == file { print }' "$tmp_dir/SHA256SUMS" > "$tmp_dir/checksum"
    [[ $(awk 'END { print NR }' "$tmp_dir/checksum") == 1 ]] || fail 'missing or duplicate checksum'
    (cd "$tmp_dir" && sha256sum --check --status checksum) || fail 'SHA-256 verification failed'
    if ((gui)); then
        awk -v file="$gui_asset" '$2 == file { print }' "$tmp_dir/SHA256SUMS" > "$tmp_dir/checksum-gui"
        [[ $(awk 'END { print NR }' "$tmp_dir/checksum-gui") == 1 ]] || fail 'missing or duplicate checksum'
        (cd "$tmp_dir" && sha256sum --check --status checksum-gui) || fail 'SHA-256 verification failed'
    fi
    tar -xzf "$tmp_dir/$asset" -C "$tmp_dir" jinnang
    [[ -f "$tmp_dir/jinnang" && ! -L "$tmp_dir/jinnang" ]] || fail 'archive must contain a regular jinnang binary'
    if ((gui)); then
        tar -xzf "$tmp_dir/$gui_asset" -C "$tmp_dir" jinnang-gui
        [[ -f "$tmp_dir/jinnang-gui" && ! -L "$tmp_dir/jinnang-gui" ]] || fail 'archive must contain a regular jinnang-gui binary'
    fi

    mkdir -p -- "$install_dir"
    staged=$(mktemp "$install_dir/.jinnang.XXXXXXXX")
    cp -- "$tmp_dir/jinnang" "$staged"
    chmod 755 "$staged"
    "$staged" --version
    if ((gui)); then
        staged_gui=$(mktemp "$install_dir/.jinnang-gui.XXXXXXXX")
        cp -- "$tmp_dir/jinnang-gui" "$staged_gui"
        chmod 755 "$staged_gui"
        if ! "$staged_gui" --version; then
            fail 'jinnang-gui --version failed; it may require the GTK 3 and WebKitGTK 4.1 runtime libraries'
        fi
    fi
    mv -fT -- "$staged" "$install_dir/jinnang"
    staged=''
    if ((gui)); then
        mv -fT -- "$staged_gui" "$install_dir/jinnang-gui"
        staged_gui=''
        "$install_dir/jinnang-gui" --install
    fi
    printf 'Installed %s to %s/jinnang\n' "$version" "$install_dir"
    if ((gui)); then
        printf 'Installed %s to %s/jinnang-gui\n' "$version" "$install_dir"
    fi
    case ":$PATH:" in
        *":$install_dir:"*) ;;
        *) printf "Add this to your shell profile, then reopen your terminal:\n  export PATH=%q:\"\$PATH\"\n" "$install_dir" ;;
    esac
}

main "$@"
