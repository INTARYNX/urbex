//! urbex-mcp: MCP (Model Context Protocol) server for the Urbex engine.
//!
//! The server speaks JSON-RPC 2.0 on stdio, one request per line. stdout is
//! reserved for the protocol: every diagnostic message goes to stderr.
//!
//! It exposes Urbex's local indexes to an MCP client as tools: UPL search,
//! inventory of the indexes, information about the server.

mod engine;
mod protocol;
mod server;
mod tools;

#[cfg(test)]
mod testutil;

use anyhow::{bail, Context, Result};
use engine::Engine;
use std::path::PathBuf;

/// Command line options.
#[derive(Debug, Clone)]
struct Options {
    /// Directory of the indexes (root $SPLUNK_DB).
    data: PathBuf,
    /// Configuration directory ($SPLUNK_HOME/etc).
    etc: PathBuf,
    /// Transport asked: only "stdio" is really supported.
    transport: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            data: PathBuf::from("./data"),
            etc: PathBuf::from("./etc"),
            transport: "stdio".to_string(),
        }
    }
}

/// Usage of the program.
fn usage() -> String {
    "Usage : urbex-mcp [OPTIONS]\n\n\
     Serveur MCP pour le moteur Urbex (JSON-RPC 2.0 sur stdio).\n\n\
     Options :\n  \
       --data <CHEMIN>        Repertoire des index (defaut : ./data)\n  \
       --etc <CHEMIN>         Repertoire de configuration (defaut : ./etc)\n  \
       --transport <NOM>      Transport utilise (seul « stdio » est supporte)\n  \
       -h, --help             Afficher cette aide\n  \
       -V, --version          Afficher la version"
        .to_string()
}

/// Parses the command line.
///
/// Options are read directly from the arguments: the server thus adds no dependency
/// on a command line interface.
fn analyser_options(args: &[String]) -> Result<Options> {
    let mut options = Options::default();
    let mut i = 0;
    while i < args.len() {
        let argument = args[i].as_str();
        // Both forms are accepted: "--data path" and "--data=path".
        let (nom, valeur) = match argument.split_once('=') {
            Some((nom, valeur)) => (nom, Some(valeur.to_string())),
            None => (argument, None),
        };
        match nom {
            "--data" | "--etc" | "--transport" => {
                let valeur = match valeur {
                    Some(valeur) => valeur,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .with_context(|| format!("option {nom} sans valeur"))?
                    }
                };
                match nom {
                    "--data" => options.data = PathBuf::from(valeur),
                    "--etc" => options.etc = PathBuf::from(valeur),
                    _ => options.transport = valeur,
                }
            }
            "-h" | "--help" => {
                println!("{}", usage());
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("urbex-mcp {}", urbex_core::VERSION);
                std::process::exit(0);
            }
            autre => bail!("option inconnue : {autre} (essayez --help)"),
        }
        i += 1;
    }
    Ok(options)
}

fn main() -> Result<()> {
    urbex_core::time::adopter_le_fuseau_du_systeme();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = analyser_options(&args)?;
    let engine = Engine::open(&options.data, &options.etc)?;
    if options.transport != "stdio" {
        // The value is accepted but only stdio is implemented: say so on stderr, without
        // interrupting the server.
        eprintln!(
            "avertissement : transport « {} » non supporte, le serveur utilise stdio",
            options.transport
        );
    }
    eprintln!(
        "urbex-mcp {} demarre (transport {}) - {} index(s) ouvert(s)",
        urbex_core::VERSION,
        options.transport,
        engine.nombre_index()
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    server::servir(stdin.lock(), stdout.lock(), &engine)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn les_valeurs_par_defaut_sont_utiles() {
        let options = analyser_options(&[]).expect("options par defaut");
        assert_eq!(options.data, PathBuf::from("./data"));
        assert_eq!(options.etc, PathBuf::from("./etc"));
        assert_eq!(options.transport, "stdio");
    }

    #[test]
    fn les_options_se_lisent_avec_ou_sans_signe_egal() {
        let options =
            analyser_options(&args(&["--data", "/tmp/d", "--etc=/tmp/e"])).expect("options lues");
        assert_eq!(options.data, PathBuf::from("/tmp/d"));
        assert_eq!(options.etc, PathBuf::from("/tmp/e"));

        let options = analyser_options(&args(&["--transport", "stdio"])).expect("options lues");
        assert_eq!(options.transport, "stdio");
    }

    #[test]
    fn une_option_inconnue_est_refusee() {
        let erreur = analyser_options(&args(&["--inconnue"])).expect_err("option inconnue");
        assert!(erreur.to_string().contains("--inconnue"));
    }

    #[test]
    fn une_option_sans_valeur_est_refusee() {
        let erreur = analyser_options(&args(&["--data"])).expect_err("option sans valeur");
        assert!(erreur.to_string().contains("--data"));
    }
}
