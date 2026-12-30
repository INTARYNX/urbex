//! Un programme qui se relance lui-meme pour relire toute sa configuration.

use anyhow::Result;

/// Relance ce programme avec la meme commande. Sous Unix il garde son numero de
/// processus ; sous Windows le premier reste, et attend celui qui le remplace.
pub fn relancer() -> Result<()> {
    let args = std::env::args_os().skip(1);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let programme = std::env::current_exe()?;
        // Un binaire remplace par une mise a jour garde ce suffixe.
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
