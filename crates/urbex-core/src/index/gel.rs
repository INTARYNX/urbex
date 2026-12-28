//! `coldToFrozenScript` : un programme archive chaque bucket avant qu'il ne
//! disparaisse. Le bucket reste cherchable tant que le programme n'a pas
//! reussi ; sans succes, il n'est jamais supprime.

use super::*;
use crate::entrees::scripts::{decouper, lanceur, permis};
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Programmes lances ensemble : les buckets suivants attendent.
const ENSEMBLE: usize = 3;
/// Attente avant de reprendre un bucket dont l'archivage a echoue. Il laisse
/// ainsi passer les autres.
const REPRISE: Duration = Duration::from_secs(300);

/// La valeur de `coldToFrozenScript`, et de quoi trouver ses programmes.
#[derive(Debug, Clone, PartialEq)]
pub struct ScriptDeGel {
    pub commande: String,
    pub home: PathBuf,
    pub etc: PathBuf,
}

/// Archivage d'un bucket par un programme.
pub(super) enum Gel {
    EnCours(Child),
    /// Archive ; reste a supprimer.
    Fait,
    Rate(Instant),
}

impl ScriptDeGel {
    /// `[<interprete>] <programme> [<arguments>]`, puis le bucket. Le programme
    /// doit etre la ou les scripts sont permis, ou dans `$SPLUNK_HOME/bin`.
    fn commande(&self, bucket: &Path) -> Result<Command> {
        let (home, etc) = (self.home.to_string_lossy(), self.etc.to_string_lossy());
        let mots: Vec<String> = decouper(&self.commande)
            .iter()
            .map(|m| {
                m.replace("$SPLUNK_HOME/etc", &etc)
                    .replace("$SPLUNK_HOME", &home)
            })
            .collect();
        let premier = mots.first().context("coldToFrozenScript est vide")?;
        let (mut c, reste) = match self.trouver(premier) {
            Ok(p) => (lanceur(&p), &mots[1..]),
            Err(e) => {
                let programme = self.trouver(mots.get(1).ok_or(e)?)?;
                let connu =
                    Path::new(premier).components().count() == 1 || Path::new(premier).is_file();
                // urbex ne livre pas le Python de Splunk : celui du systeme sert.
                let python = programme.extension().is_some_and(|e| e == "py");
                let c = if connu {
                    let mut c = Command::new(premier);
                    c.arg(sans_prefixe(&programme));
                    c
                } else if python {
                    lanceur(&programme)
                } else {
                    bail!("{premier} n'existe pas");
                };
                (c, &mots[2..])
            }
        };
        c.args(reste).arg(std::path::absolute(bucket)?);
        c.env("SPLUNK_HOME", &self.home);
        Ok(c)
    }

    fn trouver(&self, programme: &str) -> Result<PathBuf> {
        let programme = Path::new(programme);
        permis(programme, &self.etc, &self.home).or_else(|e| {
            let bin = self.home.join("bin").canonicalize();
            let reel = programme.canonicalize();
            match (bin, reel) {
                (Ok(bin), Ok(p)) if p.starts_with(&bin) && p.is_file() => Ok(p),
                _ => Err(e),
            }
        })
    }

    fn lancer(&self, bucket: &Path) -> Result<Child> {
        let mut c = self.commande(bucket)?;
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut enfant = c.spawn().context("lancement")?;
        if let Some(erreurs) = enfant.stderr.take() {
            std::thread::spawn(move || {
                let mut lu = BufReader::new(erreurs);
                for l in lu.by_ref().take(1 << 20).lines().map_while(Result::ok) {
                    tracing::warn!("coldToFrozenScript : {l}");
                }
                // Une sortie d'erreur pleine bloquerait le programme.
                let _ = std::io::copy(&mut lu, &mut std::io::sink());
            });
        }
        Ok(enfant)
    }
}

/// Windows note un chemin reel `\\?\C:\...`, que tous ne lisent pas.
fn sans_prefixe(p: &Path) -> PathBuf {
    let t = p.to_string_lossy();
    PathBuf::from(t.strip_prefix(r"\\?\").unwrap_or(&t))
}

impl IndexStore {
    /// Confie un bucket au programme, s'il y a de la place. Il partira quand
    /// `suivre_les_gels` verra le programme reussir.
    pub(super) fn confier(&self, script: &ScriptDeGel, name: &str, from: &Path) -> Result<()> {
        let mut gels = self.gels.lock().unwrap();
        match gels.get(from) {
            Some(Gel::EnCours(_) | Gel::Fait) => return Ok(()),
            Some(Gel::Rate(quand)) if quand.elapsed() < REPRISE => return Ok(()),
            _ => {}
        }
        let en_cours = |g: &&Gel| matches!(g, Gel::EnCours(_));
        if gels.values().filter(en_cours).count() >= ENSEMBLE {
            return Ok(());
        }
        match script.lancer(from) {
            Ok(enfant) => {
                tracing::info!("archivage de {} ({name})", from.display());
                gels.insert(from.into(), Gel::EnCours(enfant));
                Ok(())
            }
            Err(e) => {
                gels.insert(from.into(), Gel::Rate(Instant::now()));
                Err(e.context("coldToFrozenScript"))
            }
        }
    }

    /// Vrai si un programme lit ce bucket, ou l'a deja archive : il ne doit
    /// plus changer de place.
    pub(super) fn en_gel(&self, chemin: &Path) -> bool {
        let gels = self.gels.lock().unwrap();
        matches!(gels.get(chemin), Some(Gel::EnCours(_) | Gel::Fait))
    }

    /// Supprime les buckets que leur programme a archives. Vrai si l'un d'eux
    /// est parti : la suite peut etre confiee.
    pub fn suivre_les_gels(&self) -> bool {
        let mut faits = Vec::new();
        {
            let mut gels = self.gels.lock().unwrap();
            gels.retain(|chemin, _| chemin.exists());
            for (chemin, gel) in gels.iter_mut() {
                if let Gel::EnCours(enfant) = gel {
                    *gel = match enfant.try_wait() {
                        Ok(None) => continue,
                        Ok(Some(e)) if e.success() => Gel::Fait,
                        issue => {
                            let dit = issue.map(|e| e.unwrap_or_default().to_string());
                            tracing::error!(
                                "coldToFrozenScript a echoue ({}) : {} reste en place",
                                dit.unwrap_or_else(|e| e.to_string()),
                                chemin.display()
                            );
                            Gel::Rate(Instant::now())
                        }
                    };
                }
                if matches!(gel, Gel::Fait) {
                    faits.push(chemin.clone());
                }
            }
        }
        let mut parti = false;
        for chemin in faits {
            let index = {
                let state = self.state.lock().unwrap();
                let porte = |l: &[Bucket]| l.iter().any(|b| b.path == chemin);
                let trouve = state.iter().find(|(_, l)| porte(l));
                trouve.map(|(nom, _)| nom.clone())
            };
            let Some(index) = index else {
                continue;
            };
            match self.supprimer_gele(&index, &chemin) {
                Ok(()) => {
                    parti = true;
                    self.gels.lock().unwrap().remove(&chemin);
                }
                Err(e) => tracing::warn!("{} partira plus tard : {e:#}", chemin.display()),
            }
        }
        parti
    }
}
