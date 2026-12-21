//! Exercise the real installer and binary, replacing only the download transport.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

struct Fixture {
    tmp: TempDir,
    asset: String,
    gui_asset: String,
}

impl Fixture {
    fn new() -> Self {
        let f = Self {
            tmp: tempfile::tempdir().unwrap(),
            asset: format!(
                "jinnang-{}-unknown-linux-musl.tar.gz",
                std::env::consts::ARCH
            ),
            gui_asset: format!(
                "jinnang-gui-{}-unknown-linux-gnu.tar.gz",
                std::env::consts::ARCH
            ),
        };
        for dir in ["home", "tmp", "transport", "package"] {
            fs::create_dir(f.path(dir)).unwrap();
        }
        fs::copy(env!("CARGO_BIN_EXE_jinnang"), f.path("package/jinnang")).unwrap();
        executable(
            &f.path("package/jinnang-gui"),
            r#"#!/usr/bin/env bash
set -euo pipefail
data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
desktop="$data_home/applications/jinnang.desktop"
icon="$data_home/icons/hicolor/256x256/apps/jinnang.png"
case "${1:-}" in
    --version)
        if [[ "${FAKE_GUI_FAIL_VERSION:-0}" == 1 ]]; then
            printf '%s\n' 'jinnang-gui: error while loading shared libraries' >&2
            exit 127
        fi
        printf 'jinnang-gui 0.1.0\n'
        ;;
    --install)
        mkdir -p -- "$data_home/applications" "$data_home/icons/hicolor/256x256/apps"
        printf '[Desktop Entry]\nName=Jinnang\nExec=jinnang-gui\nType=Application\nIcon=jinnang\n' > "$desktop"
        printf 'fake icon\n' > "$icon"
        ;;
    --uninstall)
        rm -f -- "$desktop" "$icon"
        ;;
    *)
        printf 'unknown argument: %s\n' "${1:-}" >&2
        exit 2
        ;;
esac
"#,
        );
        f.pack();
        executable(
            &f.path("transport/curl"),
            r#"#!/usr/bin/env bash
set -euo pipefail
out=''
url=''
while (($#)); do
    case "$1" in
        --output) out=$2; shift 2 ;;
        --write-out) shift 2 ;;
        --fail|--silent|--show-error|--location|--head) shift ;;
        https://*) url=$1; shift ;;
        *) exit 2 ;;
    esac
done
printf '%s\n' "$url" >> "$FIXTURE/requests"
[[ ${FAIL_DOWNLOAD:-0} != 1 ]] || exit 22
case "$url" in
    https://github.com/MarioJames/JinNang/releases/latest)
        printf '%s' 'https://github.com/MarioJames/JinNang/releases/tag/main-test' ;;
    https://github.com/MarioJames/JinNang/releases/download/main-test/SHA256SUMS)
        cp "$FIXTURE/SHA256SUMS" "$out" ;;
    "https://github.com/MarioJames/JinNang/releases/download/main-test/$ASSET")
        cp "$FIXTURE/$ASSET" "$out" ;;
    "https://github.com/MarioJames/JinNang/releases/download/main-test/$GUI_ASSET")
        cp "$FIXTURE/$GUI_ASSET" "$out" ;;
    *) exit 22 ;;
esac
"#,
        );
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn pack(&self) {
        let tar = Command::new("tar")
            .arg("-czf")
            .arg(self.path(&self.asset))
            .arg("-C")
            .arg(self.path("package"))
            .arg("jinnang")
            .output()
            .unwrap();
        assert!(tar.status.success(), "{tar:?}");
        let tar = Command::new("tar")
            .arg("-czf")
            .arg(self.path(&self.gui_asset))
            .arg("-C")
            .arg(self.path("package"))
            .arg("jinnang-gui")
            .output()
            .unwrap();
        assert!(tar.status.success(), "{tar:?}");
        let sum = Command::new("sha256sum")
            .arg(&self.asset)
            .arg(&self.gui_asset)
            .current_dir(self.tmp.path())
            .output()
            .unwrap();
        assert!(sum.status.success(), "{sum:?}");
        fs::write(self.path("SHA256SUMS"), sum.stdout).unwrap();
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new("bash");
        c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh"))
            .env_clear()
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("tmp"))
            .env("FIXTURE", self.tmp.path())
            .env("ASSET", &self.asset)
            .env("GUI_ASSET", &self.gui_asset)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("transport").display()),
            );
        c
    }

    fn assert_clean(&self, install_dir: &Path) {
        assert_eq!(fs::read_dir(self.path("tmp")).unwrap().count(), 0);
        for entry in fs::read_dir(install_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".jinnang.") && !name.starts_with(".jinnang-gui."),
                "temporary file left behind: {name}"
            );
        }
    }
}

fn executable(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn success(out: Output) -> String {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn installs_latest_binary_and_upgrades_in_place_without_touching_the_vault() {
    let f = Fixture::new();
    let vault = f.path("home/.local/share/jinnang/vault");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("sentinel"), b"keep vault data").unwrap();
    let bin = f.path("home/.local/bin/jinnang");
    let text = success(f.cmd().output().unwrap());
    assert!(text.contains("Installed main-test"), "{text}");
    assert!(text.contains("export PATH="), "{text}");
    let expected = fs::read(env!("CARGO_BIN_EXE_jinnang")).unwrap();
    assert_eq!(fs::read(&bin).unwrap(), expected);
    assert!(success(Command::new(&bin).arg("--version").output().unwrap()).starts_with("jinnang "));
    fs::write(&bin, b"old version").unwrap();
    success(f.cmd().output().unwrap());
    assert_eq!(fs::read(&bin).unwrap(), expected);
    assert_eq!(
        fs::read(vault.join("sentinel")).unwrap(),
        b"keep vault data"
    );
    f.assert_clean(bin.parent().unwrap());
}

#[test]
fn installs_a_pinned_release_to_a_custom_directory_with_spaces() {
    let f = Fixture::new();
    let dir = f.path("custom bin");
    success(
        f.cmd()
            .env("JINNANG_VERSION", "main-test")
            .env("JINNANG_INSTALL_DIR", &dir)
            .output()
            .unwrap(),
    );
    assert_eq!(
        fs::read(dir.join("jinnang")).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_jinnang")).unwrap()
    );
    let requests = fs::read_to_string(f.path("requests")).unwrap();
    assert!(!requests.contains("/releases/latest"), "{requests}");
    f.assert_clean(&dir);
}

#[test]
fn failed_download_bad_checksum_and_unusable_binary_preserve_old_install() {
    for failure in ["download", "checksum", "missing checksum", "binary"] {
        let f = Fixture::new();
        let dir = f.path("bin");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("jinnang"), b"old binary").unwrap();
        let mut c = f.cmd();
        c.env("JINNANG_INSTALL_DIR", &dir)
            .env("JINNANG_VERSION", "main-test");
        match failure {
            "download" => {
                c.env("FAIL_DOWNLOAD", "1");
            }
            "checksum" => {
                fs::write(f.path(&f.asset), b"corrupt download").unwrap();
            }
            "missing checksum" => {
                fs::write(f.path("SHA256SUMS"), b"").unwrap();
            }
            "binary" => {
                executable(&f.path("package/jinnang"), "#!/bin/sh\nexit 1\n");
                f.pack();
            }
            _ => unreachable!(),
        }
        let out = c.output().unwrap();
        assert!(!out.status.success(), "{failure}: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        if failure == "checksum" {
            assert!(err.contains("SHA-256 verification failed"), "{err}");
        } else if failure == "missing checksum" {
            assert!(err.contains("missing or duplicate checksum"), "{err}");
        }
        assert_eq!(
            fs::read(dir.join("jinnang")).unwrap(),
            b"old binary",
            "{failure}"
        );
        f.assert_clean(&dir);
    }
}

#[test]
fn rejects_unsupported_platform_and_invalid_tags_before_downloading() {
    let f = Fixture::new();
    executable(&f.path("transport/uname"), "#!/bin/sh\nprintf Darwin\n");
    let out = f.cmd().output().unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("only Linux"));
    fs::remove_file(f.path("transport/uname")).unwrap();
    let out = f.cmd().env("JINNANG_VERSION", "../bad").output().unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid release tag"));
    assert!(!f.path("requests").exists());
}

#[test]
fn installs_gui_binary_and_registers_desktop_entry() {
    let f = Fixture::new();
    let vault = f.path("home/.local/share/jinnang/vault");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("sentinel"), b"keep vault data").unwrap();
    let dir = f.path("home/.local/bin");
    success(f.cmd().arg("--gui").output().unwrap());
    let cli = dir.join("jinnang");
    let gui = dir.join("jinnang-gui");
    assert_eq!(
        fs::read(&cli).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_jinnang")).unwrap()
    );
    assert!(gui.is_file());
    assert_ne!(
        fs::metadata(&gui).unwrap().permissions().mode() & 0o111,
        0,
        "jinnang-gui must be executable"
    );
    assert!(
        success(Command::new(&gui).arg("--version").output().unwrap()).starts_with("jinnang-gui ")
    );
    let desktop = f.path("home/.local/share/applications/jinnang.desktop");
    let icon = f.path("home/.local/share/icons/hicolor/256x256/apps/jinnang.png");
    let desktop_text = fs::read_to_string(&desktop).unwrap();
    assert!(desktop_text.contains("[Desktop Entry]"), "{desktop_text}");
    assert!(icon.is_file());
    assert_eq!(
        fs::read(vault.join("sentinel")).unwrap(),
        b"keep vault data"
    );
    f.assert_clean(&dir);
}

#[test]
fn gui_install_failure_preserves_existing_gui_and_skips_desktop_entry() {
    for failure in ["checksum", "version"] {
        let f = Fixture::new();
        let dir = f.path("bin");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("jinnang"), b"old binary").unwrap();
        fs::write(dir.join("jinnang-gui"), b"old gui").unwrap();
        let mut c = f.cmd();
        c.arg("--gui")
            .env("JINNANG_INSTALL_DIR", &dir)
            .env("JINNANG_VERSION", "main-test");
        match failure {
            "checksum" => {
                fs::write(f.path(&f.gui_asset), b"corrupt download").unwrap();
            }
            "version" => {
                c.env("FAKE_GUI_FAIL_VERSION", "1");
            }
            _ => unreachable!(),
        }
        let out = c.output().unwrap();
        assert!(!out.status.success(), "{failure}: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        if failure == "checksum" {
            assert!(err.contains("SHA-256 verification failed"), "{err}");
        } else {
            assert!(err.contains("GTK 3"), "{err}");
            assert!(err.contains("WebKitGTK 4.1"), "{err}");
        }
        assert_eq!(
            fs::read(dir.join("jinnang-gui")).unwrap(),
            b"old gui",
            "{failure}"
        );
        assert_eq!(
            fs::read(dir.join("jinnang")).unwrap(),
            b"old binary",
            "{failure}"
        );
        assert!(
            !f.path("home/.local/share/applications/jinnang.desktop")
                .exists()
        );
        assert!(
            !f.path("home/.local/share/icons/hicolor/256x256/apps/jinnang.png")
                .exists()
        );
        f.assert_clean(&dir);
    }
}

#[test]
fn uninstall_gui_removes_gui_and_desktop_entry_without_touching_cli_or_vault() {
    let f = Fixture::new();
    let vault = f.path("home/.local/share/jinnang/vault");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("sentinel"), b"keep vault data").unwrap();
    let dir = f.path("home/.local/bin");
    success(f.cmd().arg("--gui").output().unwrap());
    let cli = dir.join("jinnang");
    let gui = dir.join("jinnang-gui");
    let desktop = f.path("home/.local/share/applications/jinnang.desktop");
    let icon = f.path("home/.local/share/icons/hicolor/256x256/apps/jinnang.png");
    assert!(gui.is_file() && desktop.is_file() && icon.is_file());
    success(f.cmd().arg("--uninstall-gui").output().unwrap());
    assert!(!gui.exists());
    assert!(!desktop.exists());
    assert!(!icon.exists());
    assert_eq!(
        fs::read(&cli).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_jinnang")).unwrap()
    );
    assert_eq!(
        fs::read(vault.join("sentinel")).unwrap(),
        b"keep vault data"
    );

    // A non-executable leftover cannot run --uninstall, so the installer
    // must remove the desktop entry and icon itself.
    fs::write(&gui, b"not executable").unwrap();
    fs::create_dir_all(desktop.parent().unwrap()).unwrap();
    fs::create_dir_all(icon.parent().unwrap()).unwrap();
    fs::write(&desktop, b"stale desktop entry").unwrap();
    fs::write(&icon, b"stale icon").unwrap();
    success(f.cmd().arg("--uninstall-gui").output().unwrap());
    assert!(!gui.exists());
    assert!(!desktop.exists());
    assert!(!icon.exists());
    assert!(cli.is_file());
    assert_eq!(
        fs::read(vault.join("sentinel")).unwrap(),
        b"keep vault data"
    );
    f.assert_clean(&dir);
}
