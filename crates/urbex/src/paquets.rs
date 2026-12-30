//! Knowledge objects search heads entrust to this indexer, so that it keeps the
//! summaries of their data models. One file per search head,
//! `searchpeers/<guid>.<fingerprint>`, kept across restarts.

use anyhow::{ensure, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use urbex_core::context::Contexte;
use urbex_core::paquet;
use urbex_core::time::Fuseau;

/// A search head silent for longer has no more summaries here.
const OUBLI: Duration = Duration::from_secs(7 * 86_400);

struct Recu {
    empreinte: String,
    fichier: PathBuf,
    pour: (Arc<Contexte>, Fuseau),
}

pub struct Paquets {
    dossier: PathBuf,
    recus: Mutex<BTreeMap<String, Recu>>,
    /// Bell of the maintenance thread, for when a bundle arrives.
    entretien: OnceLock<SyncSender<()>>,
}

/// True if this text can be part of a file name.
fn sur(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

impl Paquets {
    /// Rereads the bundles received before a restart.
    pub fn ouvrir(dossier: PathBuf) -> Paquets {
        let mut recus = BTreeMap::new();
        for f in std::fs::read_dir(&dossier).into_iter().flatten().flatten() {
            let fichier = f.path();
            match relire(&fichier) {
                Ok((guid, recu)) => drop(recus.insert(guid, recu)),
                Err(e) => {
                    tracing::warn!("{} : {e:#}", fichier.display());
                    let _ = std::fs::remove_file(&fichier);
                }
            }
        }
        Paquets {
            dossier,
            recus: Mutex::new(recus),
            entretien: OnceLock::new(),
        }
    }

    pub fn reveiller(&self, sonnette: SyncSender<()>) {
        let _ = self.entretien.set(sonnette);
    }

    /// True if this search head does not have to send its bundle again.
    pub fn connait(&self, guid: &str, empreinte: &str) -> bool {
        let recus = self.recus.lock().unwrap();
        let recu = recus.get(guid).filter(|r| r.empreinte == empreinte);
        // The date of the file says when the search head showed up.
        recu.is_some_and(|r| {
            let f = std::fs::File::options().append(true).open(&r.fichier);
            f.and_then(|f| f.set_modified(SystemTime::now())).is_ok()
        })
    }

    pub fn recevoir(&self, guid: &str, empreinte: &str, octets: &[u8]) -> Result<()> {
        ensure!(sur(guid) && sur(empreinte), "invalid bundle name");
        ensure!(paquet::empreinte(octets) == empreinte, "damaged bundle");
        let pour = paquet::ouvrir(octets)?;
        let mut recus = self.recus.lock().unwrap();
        std::fs::create_dir_all(&self.dossier)?;
        let fichier = self.dossier.join(format!("{guid}.{empreinte}"));
        let tmp = self.dossier.join(format!("{guid}.tmp"));
        std::fs::write(&tmp, octets)?;
        std::fs::rename(&tmp, &fichier)?;
        let recu = Recu {
            empreinte: empreinte.into(),
            fichier: fichier.clone(),
            pour,
        };
        if let Some(ancien) = recus.insert(guid.into(), recu) {
            if ancien.fichier != fichier {
                let _ = std::fs::remove_file(ancien.fichier);
            }
        }
        drop(recus);
        if let Some(sonnette) = self.entretien.get() {
            // A bell already rung is enough.
            let _ = sonnette.try_send(());
        }
        Ok(())
    }

    /// This search head no longer accelerates anything.
    pub fn oublier(&self, guid: &str) {
        if let Some(r) = self.recus.lock().unwrap().remove(guid) {
            let _ = std::fs::remove_file(r.fichier);
        }
    }

    /// Knowledge objects of the search heads still present.
    pub fn presents(&self) -> Vec<(Arc<Contexte>, Fuseau)> {
        let mut recus = self.recus.lock().unwrap();
        recus.retain(|guid, r| {
            let vu = std::fs::metadata(&r.fichier).and_then(|m| m.modified());
            let muet = vu.is_ok_and(|t| t.elapsed().is_ok_and(|d| d > OUBLI));
            if muet {
                tracing::info!("search head {guid} muet : ses resumes sont effaces");
                let _ = std::fs::remove_file(&r.fichier);
            }
            !muet
        });
        recus.values().map(|r| r.pour.clone()).collect()
    }
}

fn relire(fichier: &Path) -> Result<(String, Recu)> {
    let nom = fichier.file_name().unwrap_or_default().to_string_lossy();
    let (guid, empreinte) = nom.split_once('.').unwrap_or_default();
    let octets = std::fs::read(fichier)?;
    ensure!(paquet::empreinte(&octets) == empreinte, "paquet abime");
    let recu = Recu {
        empreinte: empreinte.into(),
        fichier: fichier.into(),
        pour: paquet::ouvrir(&octets)?,
    };
    Ok((guid.into(), recu))
}

#[cfg(test)]
mod tests {
    use super::*;
    use urbex_core::config::{parse_conf, ConfTree};
    use urbex_core::connaissances::Connaissances;

    #[test]
    fn un_paquet_se_garde_se_remplace_et_s_oublie() {
        let mut arbre = ConfTree::default();
        arbre.insert(
            "system/local/datamodels.conf".into(),
            parse_conf("[M]\nacceleration = 1\n"),
        );
        arbre.modeles.insert("M".into(), r#"{"objects":[]}"#.into());
        let composer = |arbre: &ConfTree| {
            let c = Contexte::empty();
            c.changer_connaissances(Connaissances::lire(arbre));
            paquet::composer(&c).unwrap().unwrap()
        };
        let (un, octets) = composer(&arbre);
        let d = std::env::temp_dir().join(format!("urbex-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let noms = || {
            let l = std::fs::read_dir(&d).into_iter().flatten().flatten();
            l.map(|f| f.file_name().into_string().unwrap())
                .collect::<Vec<_>>()
        };
        let p = Paquets::ouvrir(d.clone());
        assert!(!p.connait("G-1", &un));
        assert!(p.recevoir("../G", &un, &octets).is_err());
        assert!(p.recevoir("G-1", "0123", &octets).is_err());
        assert!(noms().is_empty());
        p.recevoir("G-1", &un, &octets).unwrap();
        assert!(p.connait("G-1", &un) && !p.connait("G-2", &un));

        let p = Paquets::ouvrir(d.clone());
        assert!(p.connait("G-1", &un));
        assert_eq!(p.presents().len(), 1);
        arbre
            .modeles
            .insert("M".into(), r#"{"objects": []}"#.into());
        let (deux, octets) = composer(&arbre);
        p.recevoir("G-1", &deux, &octets).unwrap();
        assert_eq!(noms(), [format!("G-1.{deux}")]);

        // A damaged file does not count: the search head will send it again.
        std::fs::write(d.join(format!("G-2.{deux}")), "abime").unwrap();
        let p = Paquets::ouvrir(d.clone());
        assert_eq!(p.presents().len(), 1);
        let vieux = SystemTime::now() - OUBLI - Duration::from_secs(60);
        let f = std::fs::File::options()
            .append(true)
            .open(d.join(format!("G-1.{deux}")));
        f.unwrap().set_modified(vieux).unwrap();
        assert!(p.presents().is_empty() && noms().is_empty());
        p.recevoir("G-1", &deux, &octets).unwrap();
        p.oublier("G-1");
        assert!(p.presents().is_empty() && noms().is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
