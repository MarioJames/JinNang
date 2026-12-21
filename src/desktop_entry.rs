//! Linux desktop menu entry (.desktop) and icon installer for `jinnang-gui`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use uuid::Uuid;

pub const ICON_256: &[u8] = include_bytes!("../docs/assets/brand/jinnang-icon-256.png");

const DESKTOP_REL_PATH: &str = "applications/jinnang.desktop";
const ICON_REL_PATH: &str = "icons/hicolor/256x256/apps/jinnang.png";
const HICOLOR_REL_DIR: &str = "icons/hicolor";
const APPS_REL_DIR: &str = "applications";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPaths {
    pub desktop_file: PathBuf,
    pub icon_file: PathBuf,
}

pub fn default_data_home() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("XDG_DATA_HOME")
        && !p.is_empty()
    {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".local/share"))
}

/// Escape a literal executable path for use inside double quotes of a `.desktop` `Exec` key.
///
/// The FreeDesktop Desktop Entry spec applies two layers of escaping:
/// 1. `Exec` double-quote escaping prefixes `\`, `"`, `$`, and `` ` `` with `\`.
/// 2. `.desktop` string-value escaping doubles every `\` so `GKeyFile` preserves layer 1.
///
/// Literal `%` is escaped as `%%` so field-code expansion leaves it intact.
fn escape_exec_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\\\\\"),
            '"' | '$' | '`' => {
                out.push_str("\\\\");
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_desktop_entry(bin_path: &Path) -> Result<String> {
    ensure!(
        bin_path.is_absolute(),
        "executable path must be absolute: {}",
        bin_path.display()
    );
    let raw = bin_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("executable path must be valid UTF-8"))?;
    ensure!(
        !raw.contains(['\n', '\r', '\0']),
        "executable path must not contain newlines or NUL bytes"
    );
    let exec = escape_exec_arg(raw);
    Ok(format!(
        "[Desktop Entry]\n\
Type=Application\n\
Name=Jinnang 锦囊\n\
Comment=面向 AI Agent 的本地凭证库\n\
Exec=\"{exec}\"\n\
Icon=jinnang\n\
StartupWMClass=jinnang-gui\n\
Terminal=false\n\
Categories=Utility;Security;\n\
Keywords=vault;secret;password;credential;jinnang;锦囊;\n"
    ))
}

fn installed_paths(data_home: &Path) -> InstalledPaths {
    InstalledPaths {
        desktop_file: data_home.join(DESKTOP_REL_PATH),
        icon_file: data_home.join(ICON_REL_PATH),
    }
}

/// Write to a same-directory temp file, force mode `0o644` (overriding umask),
/// fsync, rename into place, and fsync the parent directory.
fn write_atomic_public(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp-{}", Uuid::new_v4().simple()));

    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .with_context(|| format!("cannot set permissions on {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot sync {}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result?;

    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("cannot sync {}", parent.display()))?;
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
}

fn refresh_caches(data_home: &Path) {
    let hicolor_dir = data_home.join(HICOLOR_REL_DIR);
    if hicolor_dir.join("icon-theme.cache").exists() {
        let _ = Command::new("gtk-update-icon-cache")
            .args(["-f", "-t", "-q"])
            .arg(&hicolor_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let apps_dir = data_home.join(APPS_REL_DIR);
    if apps_dir.is_dir() {
        let _ = Command::new("update-desktop-database")
            .arg("-q")
            .arg(&apps_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn install(bin_path: &Path, data_home: &Path) -> Result<InstalledPaths> {
    let content = render_desktop_entry(bin_path)?;
    let paths = installed_paths(data_home);
    write_atomic_public(&paths.icon_file, ICON_256)?;
    write_atomic_public(&paths.desktop_file, content.as_bytes())?;
    refresh_caches(data_home);
    Ok(paths)
}

pub fn uninstall(data_home: &Path) -> Result<InstalledPaths> {
    let paths = installed_paths(data_home);
    remove_if_exists(&paths.desktop_file)?;
    remove_if_exists(&paths.icon_file)?;
    refresh_caches(data_home);
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn has_temp_files(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")
        })
    }

    #[test]
    fn render_plain_path_contains_all_required_fields() {
        let entry = render_desktop_entry(Path::new("/usr/local/bin/jinnang-gui")).unwrap();
        let expected = "\
[Desktop Entry]
Type=Application
Name=Jinnang 锦囊
Comment=面向 AI Agent 的本地凭证库
Exec=\"/usr/local/bin/jinnang-gui\"
Icon=jinnang
StartupWMClass=jinnang-gui
Terminal=false
Categories=Utility;Security;
Keywords=vault;secret;password;credential;jinnang;锦囊;
";
        assert_eq!(entry, expected);
    }

    #[test]
    fn render_escapes_spaces_and_special_characters() {
        let path = Path::new("/opt/My Apps/a\\b\"c$d`e%f/jinnang-gui");
        let entry = render_desktop_entry(path).unwrap();
        assert!(
            entry.contains("Exec=\"/opt/My Apps/a\\\\\\\\b\\\\\"c\\\\$d\\\\`e%%f/jinnang-gui\"\n"),
            "unexpected Exec line in:\n{entry}"
        );
    }

    #[test]
    fn render_rejects_relative_newline_and_nul_paths() {
        assert!(render_desktop_entry(Path::new("jinnang-gui")).is_err());
        assert!(render_desktop_entry(Path::new("./bin/jinnang-gui")).is_err());
        assert!(render_desktop_entry(Path::new("/opt/bin/jinnang\n-gui")).is_err());
        assert!(render_desktop_entry(Path::new("/opt/bin/jinnang\r-gui")).is_err());
        assert!(render_desktop_entry(Path::new("/opt/bin/jinnang\0-gui")).is_err());
    }

    #[test]
    fn install_writes_expected_files_permissions_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let data_home = tmp.path().join("share");
        let first_bin = Path::new("/opt/v1/jinnang-gui");
        let second_bin = Path::new("/opt/My Apps/v2/jinnang-gui");

        let paths = install(first_bin, &data_home).unwrap();
        assert_eq!(
            paths.desktop_file,
            data_home.join("applications/jinnang.desktop")
        );
        assert_eq!(
            paths.icon_file,
            data_home.join("icons/hicolor/256x256/apps/jinnang.png")
        );
        assert_eq!(fs::read(&paths.icon_file).unwrap(), ICON_256);
        assert_eq!(
            fs::read_to_string(&paths.desktop_file).unwrap(),
            render_desktop_entry(first_bin).unwrap()
        );
        assert_eq!(file_mode(&paths.icon_file), 0o644);
        assert_eq!(file_mode(&paths.desktop_file), 0o644);
        assert!(!has_temp_files(paths.icon_file.parent().unwrap()));
        assert!(!has_temp_files(paths.desktop_file.parent().unwrap()));

        let paths2 = install(second_bin, &data_home).unwrap();
        assert_eq!(paths2, paths);
        assert_eq!(
            fs::read_to_string(&paths2.desktop_file).unwrap(),
            render_desktop_entry(second_bin).unwrap()
        );
        assert_eq!(file_mode(&paths2.icon_file), 0o644);
        assert_eq!(file_mode(&paths2.desktop_file), 0o644);
        assert!(!has_temp_files(paths2.icon_file.parent().unwrap()));
        assert!(!has_temp_files(paths2.desktop_file.parent().unwrap()));
    }

    #[test]
    fn install_rejects_invalid_path_without_creating_files() {
        let tmp = tempfile::tempdir().unwrap();
        let data_home = tmp.path().join("share");
        assert!(install(Path::new("relative/jinnang-gui"), &data_home).is_err());
        assert!(!data_home.exists());
    }

    #[test]
    fn uninstall_removes_files_is_idempotent_and_preserves_vault() {
        let tmp = tempfile::tempdir().unwrap();
        let data_home = tmp.path().join("share");
        let vault_marker = data_home.join("jinnang/vault/manifest.json");
        fs::create_dir_all(vault_marker.parent().unwrap()).unwrap();
        fs::write(&vault_marker, b"{}").unwrap();

        let paths = install(Path::new("/usr/local/bin/jinnang-gui"), &data_home).unwrap();
        assert!(paths.desktop_file.exists());
        assert!(paths.icon_file.exists());

        let removed = uninstall(&data_home).unwrap();
        assert_eq!(removed, paths);
        assert!(!paths.desktop_file.exists());
        assert!(!paths.icon_file.exists());
        assert!(vault_marker.exists());

        let removed_again = uninstall(&data_home).unwrap();
        assert_eq!(removed_again, paths);
        assert!(vault_marker.exists());
    }

    #[test]
    fn desktop_file_validate_accepts_generated_entries_if_available() {
        let has_validator = Command::new("desktop-file-validate")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        if !has_validator {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        for (name, bin_path) in [
            ("plain", Path::new("/usr/local/bin/jinnang-gui")),
            (
                "special",
                Path::new("/opt/My Apps/a\\b\"c$d`e%f/jinnang-gui"),
            ),
        ] {
            let data_home = tmp.path().join(name);
            let paths = install(bin_path, &data_home).unwrap();
            let output = Command::new("desktop-file-validate")
                .arg(&paths.desktop_file)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "desktop-file-validate failed for {name}:\n{}\nstdout: {}\nstderr: {}",
                fs::read_to_string(&paths.desktop_file).unwrap(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
