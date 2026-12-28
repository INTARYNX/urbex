//! Entrees `[script://]` : un programme lance a intervalles, dont la sortie
//! est indexee.
//!
//! Le programme doit se trouver dans un des repertoires que Splunk permet, et
//! il est lance directement : aucun shell ne lit la ligne de commande.

use super::{developper, sourcetype_du_nom, Arret, Commun, Flux, Sortie, Stanza};
use crate::cron::{parse_cron, Cron};
use crate::ingest::Analyse;
use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq)]
enum Cadence {
    /// Debut a debut ; zero relance sans attendre.
    Secondes(Duration),
    Cron(Cron),
    /// `-1` : une fois au demarrage.
    Unique,
}

#[derive(Debug, Clone)]
pub struct Script {
    pub commun: Commun,
    programme: PathBuf,
    args: Vec<String>,
    cadence: Cadence,
    home: PathBuf,
}

/// Decoupe des arguments ; les guillemets protegent les espaces, rien d'autre
/// n'est interprete.
pub(crate) fn decouper(ligne: &str) -> Vec<String> {
    let (mut out, mut mot, mut dedans, mut guillemet) = (Vec::new(), String::new(), false, None);
    for c in ligne.chars() {
        match (guillemet, c) {
            (Some(g), _) if g == c => guillemet = None,
            (None, '"' | '\'') => (guillemet, dedans) = (Some(c), true),
            (None, ' ' | '\t') => {
                if std::mem::take(&mut dedans) {
                    out.push(std::mem::take(&mut mot));
                }
            }
            _ => {
                mot.push(c);
                dedans = true;
            }
        }
    }
    if dedans {
        out.push(mot);
    }
    out
}

/// Le programme a lancer, ou l'interprete Python devant un `.py`.
pub fn lanceur(programme: &Path) -> Command {
    // Windows note un chemin reel `\\?\C:\...`, que tous ne lisent pas.
    let texte = programme.to_string_lossy();
    let programme = PathBuf::from(texte.strip_prefix(r"\\?\").unwrap_or(&texte));
    if programme.extension().is_some_and(|e| e == "py") {
        let mut c = Command::new(if cfg!(windows) { "python" } else { "python3" });
        c.arg(programme);
        return c;
    }
    Command::new(programme)
}

/// Le chemin reel du programme, s'il est dans un repertoire permis.
pub fn permis(programme: &Path, etc: &Path, home: &Path) -> Result<PathBuf> {
    let reel = programme
        .canonicalize()
        .with_context(|| format!("{}", programme.display()))?;
    let dans = |dir: PathBuf| dir.canonicalize().is_ok_and(|d| reel.starts_with(d));
    // etc/apps/<app>/bin : les liens sont deja resolus, `..` compris.
    let app = etc.join("apps").canonicalize().is_ok_and(|apps| {
        reel.strip_prefix(apps).is_ok_and(|r| {
            r.components()
                .nth(1)
                .is_some_and(|c| c.as_os_str() == "bin")
        })
    });
    if !(app || dans(home.join("bin/scripts")) || dans(etc.join("system/bin"))) {
        bail!(
            "{} : hors de bin/scripts, etc/system/bin et etc/apps/<app>/bin",
            programme.display()
        );
    }
    if !reel.is_file() {
        bail!("{} n'est pas un fichier", programme.display());
    }
    Ok(reel)
}

impl Script {
    pub(super) fn lire(
        s: &Stanza,
        mut commun: Commun,
        commande: &str,
        etc: &Path,
        app: Option<&Path>,
    ) -> Result<Script> {
        s.verifier(&[
            "interval",
            "start_by_shell",
            "send_index_as_argument_for_path",
            "python.version",
            "python.required",
            "queueSize",
            "persistentQueueSize",
        ]);
        commun.file = s.file("exec", commande)?;
        let ici = || format!("inputs.conf [{}]", s.nom);
        if s.vrai("start_by_shell", false) {
            tracing::warn!("{} : start_by_shell est refuse", ici());
        }
        let home = etc.parent().filter(|p| !p.as_os_str().is_empty());
        let home = home.unwrap_or(Path::new(".")).to_path_buf();
        let chemin = |texte: &str| match texte.strip_prefix(['.']) {
            // `./bin/x` part de l'application qui declare l'entree.
            Some(r) if r.starts_with(['/', '\\']) => {
                etc.join(app.unwrap_or(Path::new("system"))).join(&r[1..])
            }
            _ => developper(texte, &home),
        };
        // Un chemin peut contenir des espaces sans etre suivi d'arguments.
        let (programme, mut args) = if chemin(commande).is_file() {
            (chemin(commande), Vec::new())
        } else {
            let mut mots = decouper(commande);
            if mots.is_empty() {
                bail!("{} : commande vide", ici());
            }
            (chemin(&mots.remove(0)), mots)
        };
        let programme = permis(&programme, etc, &home).with_context(ici)?;
        if programme.extension().is_some_and(|e| e == "path") {
            bail!("{} : les fichiers .path ne sont pas suivis", ici());
        }
        if let Some(i) = &commun.index {
            if s.vrai("send_index_as_argument_for_path", true) {
                args.extend(["-index".to_string(), i.clone()]);
            }
        }
        let cadence = match s.v("interval") {
            None => Cadence::Secondes(Duration::from_secs(60)),
            Some(v) => match v.parse::<f64>() {
                Ok(-1.0) => Cadence::Unique,
                Ok(n) => Cadence::Secondes(
                    Duration::try_from_secs_f64(n)
                        .map_err(|_| anyhow!("{} : interval = {v}", ici()))?,
                ),
                Err(_) => Cadence::Cron(parse_cron(v).with_context(ici)?),
            },
        };
        Ok(Script {
            commun,
            programme,
            args,
            cadence,
            home,
        })
    }

    fn commande(&self) -> Command {
        let mut c = lanceur(&self.programme);
        c.args(&self.args)
            .env("SPLUNK_HOME", &self.home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    pub(super) fn suivre(&self, sortie: &dyn Sortie, analyse: &Analyse, arret: &Arret) {
        loop {
            if let Cadence::Cron(c) = &self.cadence {
                // Au debut de chaque minute.
                let maintenant = crate::time::now_millis();
                let reste = 60_000 - maintenant.rem_euclid(60_000);
                if !arret.dormir(Duration::from_millis(reste as u64)) {
                    return;
                }
                if !c.matches(maintenant + reste) {
                    continue;
                }
            }
            let debut = Instant::now();
            if let Err(e) = self.executer(sortie, analyse, arret) {
                tracing::error!("script {} : {e:#}", self.programme.display());
            }
            let suite = match &self.cadence {
                Cadence::Unique => false,
                Cadence::Cron(_) => !arret.demande(),
                Cadence::Secondes(d) => {
                    // Un script qui finit aussitot ne tourne pas en boucle.
                    let d = (*d).max(Duration::from_secs(1));
                    arret.dormir(d.saturating_sub(debut.elapsed()))
                }
            };
            if !suite {
                return;
            }
        }
    }

    fn executer(&self, sortie: &dyn Sortie, analyse: &Analyse, arret: &Arret) -> Result<()> {
        let mut enfant = Enfant(self.commande().spawn().context("lancement")?);
        let nom = self.programme.display().to_string();
        let mut stdout = enfant.0.stdout.take().context("sortie")?;
        let stderr = enfant.0.stderr.take().context("erreurs")?;
        // Une sortie d'erreur pleine bloquerait le script.
        std::thread::spawn(move || {
            for l in BufReader::new(stderr.take(1 << 20)).lines() {
                match l {
                    Ok(l) => tracing::warn!("script {nom} : {l}"),
                    Err(_) => return,
                }
            }
        });
        // Peu de morceaux d'avance : le script attend une sortie lente.
        let (tx, rx) = sync_channel::<Vec<u8>>(4);
        std::thread::spawn(move || {
            let mut octets = [0u8; 16_384];
            while let Ok(n @ 1..) = stdout.read(&mut octets) {
                if tx.send(octets[..n].to_vec()).is_err() {
                    return;
                }
            }
        });
        let source = self.programme.to_string_lossy();
        let source = source.strip_prefix(r"\\?\").unwrap_or(&source);
        let sourcetype = sourcetype_du_nom(&self.programme);
        let mut flux = Flux::new(self.commun.meta(source, &sourcetype), analyse);
        loop {
            let fin = match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(o) => {
                    flux.ajouter(&o);
                    false
                }
                Err(RecvTimeoutError::Timeout) => false,
                Err(RecvTimeoutError::Disconnected) => true,
            };
            if !flux.vider(fin, sortie, arret) || arret.demande() {
                return Ok(());
            }
            if fin {
                break;
            }
        }
        let etat = enfant.0.wait()?;
        if !etat.success() {
            tracing::warn!("script {} : {etat}", self.programme.display());
        }
        Ok(())
    }
}

/// Le processus ne survit pas a l'entree qui l'a lance.
struct Enfant(Child);

impl Drop for Enfant {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, lire, Recus};
    use super::*;

    const EXT: &str = if cfg!(windows) { "bat" } else { "sh" };

    fn script(chemin: &Path, windows: &str, unix: &str) {
        std::fs::create_dir_all(chemin.parent().unwrap()).unwrap();
        if cfg!(windows) {
            std::fs::write(chemin, format!("@echo off\r\n{windows}\r\n")).unwrap();
            return;
        }
        std::fs::write(chemin, format!("#!/bin/sh\n{unix}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(chemin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn un_script_ne_part_que_des_repertoires_permis() {
        let d = dossier("scripts-permis");
        let etc = d.join("etc");
        for f in [
            "etc/apps/essai/bin/a b",
            "etc/system/bin/a",
            "bin/scripts/a",
            "etc/apps/essai/local/a",
            "ailleurs/a",
            "etc/apps/essai/bin/x/a",
        ] {
            script(&d.join(format!("{f}.{EXT}")), "echo x", "echo x");
        }
        std::fs::write(etc.join("apps/essai/bin/a.path"), "/bin/sh").unwrap();
        let permis = |c: &str| {
            let c = c.replace("EXT", EXT);
            lire(&etc, &format!("[script://{c}]\ninterval = -1\n"))
                .scripts
                .len()
                == 1
        };
        for oui in [
            "./bin/a b.EXT",
            "$SPLUNK_HOME/etc/system/bin/a.EXT",
            "$SPLUNK_HOME/bin/scripts/a.EXT -x 'un deux'",
            "./bin/x/a.EXT",
        ] {
            assert!(permis(oui), "{oui}");
        }
        for non in [
            "./local/a.EXT",
            "./bin/../local/a.EXT",
            "$SPLUNK_HOME/ailleurs/a.EXT",
            "$SPLUNK_HOME/etc/system/bin/../../../ailleurs/a.EXT",
            "./bin/absent.EXT",
            "./bin/a.path",
            "",
        ] {
            assert!(!permis(non), "{non}");
        }
    }

    #[test]
    fn la_ligne_de_commande_n_est_pas_interpretee() {
        assert_eq!(
            decouper(r#"a "b c" '' $X;`y` "d""#),
            ["a", "b c", "", "$X;`y`", "d"]
        );
        let d = dossier("scripts-args");
        let etc = d.join("etc");
        script(
            &etc.join(format!("apps/essai/bin/a.{EXT}")),
            "echo %~1",
            "echo \"$1\"",
        );
        let e = lire(
            &etc,
            &format!("[script://./bin/a.{EXT} \"x & echo y\"]\ninterval = -1\nindex = web\n"),
        );
        let s = Recus::default();
        assert_eq!(e.scripts[0].args, ["x & echo y", "-index", "web"]);
        // `%~1` ote les guillemets : cmd relirait alors le `&` du script.
        if cfg!(not(windows)) {
            e.scripts[0].suivre(&s, &Analyse::default(), &Arret::default());
            assert_eq!(s.texte(), "x & echo y\n");
        }
    }

    #[test]
    fn un_script_est_relance_a_intervalles_puis_arrete() {
        let d = dossier("scripts-cadence");
        let etc = d.join("etc");
        script(
            &etc.join(format!("apps/essai/bin/dire.{EXT}")),
            "echo oui",
            "echo oui",
        );
        let conf = format!("[script://./bin/dire.{EXT}]\ninterval = 0.5\nhost = h\n");
        let e = lire(&etc, &conf);
        let (s, arret) = (std::sync::Arc::new(Recus::default()), Arret::default());
        let fils = e
            .demarrer(s.clone(), Default::default(), &d, &arret)
            .unwrap();
        let debut = Instant::now();
        while s.recus.lock().unwrap().len() < 2 {
            assert!(debut.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(50));
        }
        arret.demander();
        for f in fils {
            f.join().unwrap();
        }
        let m = s.recus.lock().unwrap()[0].meta.clone();
        assert_eq!((m.host.as_str(), m.sourcetype.as_str()), ("h", "dire"));
        assert!(m.source.ends_with(&format!("dire.{EXT}")), "{}", m.source);
    }

    #[test]
    fn interval_est_un_nombre_ou_un_cron() {
        let d = dossier("scripts-interval");
        let etc = d.join("etc");
        script(&etc.join(format!("apps/essai/bin/a.{EXT}")), "", "");
        let cadence = |v: &str| {
            let e = lire(&etc, &format!("[script://./bin/a.{EXT}]\n{v}\n"));
            e.scripts.into_iter().next().map(|s| s.cadence)
        };
        let s = |n| Some(Cadence::Secondes(Duration::from_millis(n)));
        assert_eq!(cadence(""), s(60_000));
        assert_eq!(cadence("interval = 3.5"), s(3500));
        assert_eq!(cadence("interval = 0"), s(0));
        assert_eq!(cadence("interval = -1"), Some(Cadence::Unique));
        assert!(matches!(
            cadence("interval = */5 * * * *"),
            Some(Cadence::Cron(_))
        ));
        assert_eq!(cadence("interval = souvent"), None);
        assert_eq!(cadence("interval = -5"), None);
    }
}
