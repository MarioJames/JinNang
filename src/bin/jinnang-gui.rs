//! Standalone Linux desktop application binary (`jinnang-gui`).

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use jinnang::desktop_entry;

#[derive(Parser)]
#[command(name = "jinnang-gui", version)]
struct Cli {
    /// Vault directory [env: JINNANG_VAULT] [default: $XDG_DATA_HOME/jinnang/vault]
    #[arg(long)]
    vault: Option<PathBuf>,
    /// Register the desktop menu entry and icon for jinnang-gui
    #[arg(long, conflicts_with = "uninstall")]
    install: bool,
    /// Absolute executable path written into Exec= when using --install
    #[arg(long, requires = "install", value_name = "PATH")]
    bin: Option<PathBuf>,
    /// Remove the desktop menu entry and icon (keeps vault data)
    #[arg(long, conflicts_with = "install")]
    uninstall: bool,
}

fn main() -> ExitCode {
    jinnang::harden_process();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("jinnang-gui: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    if cli.install {
        let bin_path = match cli.bin {
            Some(p) => p,
            None => {
                std::env::current_exe().context("cannot determine jinnang-gui executable path")?
            }
        };
        let data_home = desktop_entry::default_data_home()?;
        let paths = desktop_entry::install(&bin_path, &data_home)?;
        println!("installed desktop entry: {}", paths.desktop_file.display());
        println!("installed icon: {}", paths.icon_file.display());
        return Ok(());
    }
    if cli.uninstall {
        let data_home = desktop_entry::default_data_home()?;
        let paths = desktop_entry::uninstall(&data_home)?;
        println!("removed desktop entry: {}", paths.desktop_file.display());
        println!("removed icon: {}", paths.icon_file.display());
        return Ok(());
    }
    let dir = jinnang::vault_dir(&cli.vault)?;
    jinnang::desktop::open(&dir)?;
    Ok(())
}
