//! A program that restarts itself to read all its configuration again.

use anyhow::Result;

/// Restarts this program with the same command. On Unix it keeps its process
/// number; on Windows the first one stays, and waits for the one replacing it.
pub fn relancer() -> Result<()> {
    let args = std::env::args_os().skip(1);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let programme = std::env::current_exe()?;
        // A binary replaced by an update keeps this suffix.
        let texte = programme.to_string_lossy();
        let programme = texte.trim_end_matches(" (deleted)");
        Err(std::process::Command::new(programme)
            .args(args)
            .exec()
            .into())
    }
    #[cfg(not(unix))]
    {
        const ENCORE: i32 = 86;
        const VARIABLE: &str = "URBEX_RELANCE";
        if std::env::var_os(VARIABLE).is_some() {
            std::process::exit(ENCORE);
        }
        let args: Vec<_> = args.collect();
        loop {
            let etat = std::process::Command::new(std::env::current_exe()?)
                .args(&args)
                .env(VARIABLE, "1")
                .status()?;
            match etat.code() {
                Some(ENCORE) => continue,
                code => std::process::exit(code.unwrap_or(1)),
            }
        }
    }
}
