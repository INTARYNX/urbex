//! Reading of the logs through the Windows API (`wevtapi`).

use super::super::{livrer, Arret, Donnees, Sortie};
use super::{Evenement, Journal};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_OPERATION, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, HANDLE,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::LookupAccountSidW;
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtCreateBookmark, EvtFormatMessage, EvtFormatMessageXml, EvtNext,
    EvtOpenPublisherMetadata, EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSubscribe,
    EvtSubscribeStartAfterBookmark, EvtSubscribeStartAtOldestRecord, EvtSubscribeToFutureEvents,
    EvtUpdateBookmark, EVT_HANDLE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// Events asked at once: beyond that, large events exceed what Windows agrees to
/// return in one go.
const LOT: usize = 32;

fn large(t: &str) -> Vec<u16> {
    t.encode_utf16().chain([0]).collect()
}

fn erreur() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn code(e: &std::io::Error) -> u32 {
    e.raw_os_error().unwrap_or(0) as u32
}

/// A handle of the log, closed at the end.
struct Poignee(EVT_HANDLE);

impl Poignee {
    fn ouvrir(h: EVT_HANDLE) -> std::io::Result<Poignee> {
        match h {
            0 => Err(erreur()),
            h => Ok(Poignee(h)),
        }
    }
}

impl Drop for Poignee {
    fn drop(&mut self) {
        // SAFETY: valid handle, closed only once.
        unsafe { EvtClose(self.0) };
    }
}

/// The "events have arrived" signal.
struct Signal(HANDLE);

impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: valid handle, closed only once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Calls a Windows function with a buffer, enlarged if needed.
/// `f(size, buffer, needed)`, in characters.
fn avec_tampon(
    tampon: &mut Vec<u16>,
    mut f: impl FnMut(u32, *mut u16, &mut u32) -> bool,
) -> std::io::Result<String> {
    if tampon.is_empty() {
        tampon.resize(8192, 0);
    }
    loop {
        let mut besoin = 0;
        if f(tampon.len() as u32, tampon.as_mut_ptr(), &mut besoin) {
            let fin = tampon.iter().position(|c| *c == 0);
            return Ok(String::from_utf16_lossy(
                &tampon[..fin.unwrap_or(tampon.len())],
            ));
        }
        let e = erreur();
        if code(&e) != ERROR_INSUFFICIENT_BUFFER || besoin as usize <= tampon.len() {
            return Err(e);
        }
        tampon.resize(besoin as usize, 0);
    }
}

fn rendre(h: &Poignee, forme: u32, tampon: &mut Vec<u16>) -> std::io::Result<String> {
    avec_tampon(tampon, |taille, t, besoin| {
        let (mut octets, mut n) = (0, 0);
        // SAFETY: the buffer holds `taille` two-byte characters.
        let ok = unsafe { EvtRender(0, h.0, forme, taille * 2, t.cast(), &mut octets, &mut n) };
        *besoin = octets.div_ceil(2);
        ok != 0
    })
}

/// Name and kind of an account.
fn compte(sid: &str) -> Option<(String, i32)> {
    let mut p = null_mut();
    // SAFETY: `sid` ends with a zero; `p` is freed below.
    if unsafe { ConvertStringSidToSidW(large(sid).as_ptr(), &mut p) } == 0 {
        return None;
    }
    let (mut nom, mut domaine) = ([0u16; 257], [0u16; 257]);
    let (mut n, mut d, mut sorte) = (257, 257, 0);
    // SAFETY: the announced sizes are those of the buffers.
    let ok = unsafe {
        let ok = LookupAccountSidW(
            null(),
            p,
            nom.as_mut_ptr(),
            &mut n,
            domaine.as_mut_ptr(),
            &mut d,
            &mut sorte,
        );
        LocalFree(p.cast());
        ok
    };
    (ok != 0).then(|| (String::from_utf16_lossy(&nom[..n as usize]), sorte))
}

/// An open log, from the noted position.
struct Lecture<'a> {
    journal: &'a Journal,
    abonnement: Poignee,
    signal: Signal,
    repere: Poignee,
    fichier: PathBuf,
    /// Texts of each program; `None` if it is not installed.
    programmes: HashMap<String, Option<Poignee>>,
    comptes: HashMap<String, Option<(String, i32)>>,
    tampon: Vec<u16>,
    lot: usize,
}

impl<'a> Lecture<'a> {
    fn ouvrir(journal: &'a Journal, data: &Path) -> Result<Lecture<'a>> {
        let fichier = data
            .join("modinputs")
            .join("WinEventLog")
            .join(journal.repere());
        let ancien = match std::fs::read_to_string(&fichier) {
            Ok(t) if !journal.nouveaux => Some(t),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| fichier.display().to_string())
            }
            _ => None,
        };
        // An unreadable position is forgotten: the log is read again.
        // SAFETY: the text ends with a zero; null asks for an empty bookmark.
        let lire = |t: Option<&str>| unsafe {
            let t = t.map(large);
            Poignee::ouvrir(EvtCreateBookmark(t.as_ref().map_or(null(), |t| t.as_ptr())))
        };
        let connu = ancien.as_deref().and_then(|t| lire(Some(t)).ok());
        let (depart, repere) = match connu {
            Some(r) => (EvtSubscribeStartAfterBookmark, r),
            None if journal.nouveaux => (EvtSubscribeToFutureEvents, lire(None)?),
            None => (EvtSubscribeStartAtOldestRecord, lire(None)?),
        };
        // SAFETY: evenement anonyme, a remise automatique.
        let signal = unsafe { CreateEventW(null(), 0, 0, null()) };
        if signal.is_null() {
            return Err(erreur()).context("signal");
        }
        let signal = Signal(signal);
        let reprise = depart == EvtSubscribeStartAfterBookmark;
        // SAFETY: the handles and texts live during the call.
        let h = unsafe {
            EvtSubscribe(
                0,
                signal.0,
                large(&journal.canal).as_ptr(),
                large("*").as_ptr(),
                if reprise { repere.0 } else { 0 },
                null(),
                None,
                depart,
            )
        };
        let abonnement = Poignee::ouvrir(h).map_err(|e| {
            let refuse = code(&e) == ERROR_ACCESS_DENIED;
            let e = anyhow::Error::from(e);
            match refuse {
                true => e.context("ce journal demande un compte administrateur ou le groupe Lecteurs des journaux d'evenements"),
                false => e,
            }
        })?;
        Ok(Lecture {
            journal,
            abonnement,
            signal,
            repere,
            fichier,
            programmes: HashMap::new(),
            comptes: HashMap::new(),
            tampon: Vec::new(),
            lot: LOT,
        })
    }

    /// The next events, empty if there are none yet.
    fn suivants(&mut self) -> Result<Vec<Poignee>> {
        loop {
            let mut l = [0isize; LOT];
            let mut n = 0;
            // SAFETY: `lot` does not exceed the size of the array.
            let ok = unsafe {
                EvtNext(
                    self.abonnement.0,
                    self.lot as u32,
                    l.as_mut_ptr(),
                    0,
                    0,
                    &mut n,
                )
            };
            if ok != 0 {
                return Ok(l[..n as usize].iter().map(|h| Poignee(*h)).collect());
            }
            const TROP_GROS: u32 = 1734; // RPC_S_INVALID_BOUND
            let e = erreur();
            match code(&e) {
                ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT | ERROR_INVALID_OPERATION => {
                    return Ok(Vec::new())
                }
                TROP_GROS if self.lot > 1 => self.lot /= 2,
                _ => return Err(e).context("lecture du journal"),
            }
        }
    }

    /// The XML of an event with its texts, if its program gives them.
    fn avec_textes(&mut self, h: &Poignee, xml: &str) -> Option<String> {
        // An event forwarded by another machine already has its own.
        if xml.contains("<RenderingInfo") {
            return None;
        }
        let nom = xml.split_once("<Provider Name=")?.1;
        let guillemet = nom.chars().next()?;
        let nom = nom[1..].split(guillemet).next()?;
        let programme = self.programmes.entry(nom.to_string()).or_insert_with(|| {
            let nom = nom.replace("&amp;", "&");
            // SAFETY: the name ends with a zero.
            let h = unsafe { EvtOpenPublisherMetadata(0, large(&nom).as_ptr(), null(), 0, 0) };
            Poignee::ouvrir(h).ok()
        });
        let programme = programme.as_ref()?.0;
        avec_tampon(&mut self.tampon, |taille, t, besoin| {
            // SAFETY: the buffer holds `taille` characters.
            let ok = unsafe {
                EvtFormatMessage(
                    programme,
                    h.0,
                    0,
                    0,
                    null(),
                    EvtFormatMessageXml,
                    taille,
                    t,
                    besoin,
                )
            };
            ok != 0
        })
        .ok()
    }

    /// The event to deliver: machine, instant and text. Nothing if it is filtered.
    fn convertir(&mut self, h: &Poignee) -> Result<Option<(String, i64, String)>> {
        let xml = rendre(h, EvtRenderEventXml, &mut self.tampon)?;
        let riche = match self.journal.textes() {
            true => self.avec_textes(h, &xml),
            false => None,
        };
        let mut e = match Evenement::lire(riche.as_deref().unwrap_or(&xml)) {
            Ok(e) => e,
            // The raw XML is better than a lost event.
            Err(e) => {
                tracing::warn!("{} : evenement illisible : {e:#}", self.journal.canal);
                return Ok(Some((String::new(), crate::time::now_millis(), xml)));
            }
        };
        e.xml = xml;
        if self.journal.comptes && !e.sid.is_empty() {
            let connu = self.comptes.entry(e.sid.clone());
            e.compte = connu.or_insert_with(|| compte(&e.sid)).clone();
        }
        if !self.journal.garde(&e) {
            return Ok(None);
        }
        let texte = match self.journal.xml {
            true => e.xml,
            false => e.texte(&self.journal.omis),
        };
        Ok(Some((e.machine, e.temps, texte)))
    }

    fn noter(&mut self) -> Result<()> {
        let xml = rendre(&self.repere, EvtRenderBookmark, &mut self.tampon)?;
        std::fs::create_dir_all(self.fichier.parent().unwrap())?;
        let temporaire = self.fichier.with_extension("tmp");
        std::fs::write(&temporaire, xml)?;
        Ok(std::fs::rename(&temporaire, &self.fichier)?)
    }

    /// Follows the log until stop. The position is only noted once the events are
    /// safe: a brutal stop may read some again, never skip any.
    fn suivre(&mut self, sortie: &dyn Sortie, arret: &Arret) -> Result<()> {
        let sorte = self.journal.sorte();
        let source = format!("{sorte}:{}", self.journal.canal);
        let meta = self.journal.commun.meta(&source, sorte);
        let mut lot: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
        let (mut octets, mut lus, mut depuis) = (0, 0, Instant::now());
        while !arret.demande() {
            let suivants = self.suivants()?;
            for h in &suivants {
                if lus == 0 {
                    depuis = Instant::now();
                }
                if let Some((machine, temps, texte)) = self.convertir(h)? {
                    octets += texte.len();
                    let host = match self.journal.host_d_origine {
                        true if !machine.is_empty() => machine,
                        _ => meta.host.clone(),
                    };
                    lot.entry(host).or_default().push((temps, texte));
                }
                lus += 1;
                // SAFETY: both handles are open.
                if unsafe { EvtUpdateBookmark(self.repere.0, h.0) } == 0 {
                    return Err(erreur()).context("position");
                }
            }
            if lus > 0 && (octets >= sortie.taille_lot() || depuis.elapsed() >= sortie.attente()) {
                for (host, evenements) in std::mem::take(&mut lot) {
                    let d = Donnees {
                        meta: crate::ingest::EventMeta {
                            host,
                            ..meta.clone()
                        },
                        evenements,
                        ..Default::default()
                    };
                    if !livrer(sortie, &d, arret) {
                        return Ok(());
                    }
                }
                if let Err(e) = sortie.enregistrer().and_then(|()| self.noter()) {
                    tracing::warn!("{} : position non enregistree : {e:#}", self.journal.canal);
                }
                (octets, lus) = (0, 0);
            }
            if suivants.is_empty() {
                // SAFETY: poignee valide.
                unsafe { WaitForSingleObject(self.signal.0, 200) };
            }
        }
        Ok(())
    }
}

impl Journal {
    pub(in super::super) fn suivre(&self, sortie: &dyn Sortie, data: &Path, arret: &Arret) {
        while !arret.demande() {
            let r = Lecture::ouvrir(self, data).and_then(|mut l| l.suivre(sortie, arret));
            if let Err(e) = r {
                tracing::error!("journal {} : {e:#}", self.canal);
                arret.dormir(Duration::from_secs(60));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::essais::{dossier, lire, Recus};
    use super::*;

    /// Reads the real `System` log of this machine, without writing there.
    #[test]
    fn un_journal_se_lit_et_reprend_ou_il_en_etait() {
        let d = dossier("journal-windows");
        let lire = |suite: &str| {
            let inputs = format!("[WinEventLog://System]\nindex = win\nhost = h\n{suite}");
            lire(&d.join("etc"), &inputs).journaux.remove(0)
        };
        // Reads a batch then stops; returns the record numbers.
        let tour = |j: &Journal| -> Vec<u64> {
            let (sortie, arret) = (
                Recus {
                    lot: 4096,
                    ..Default::default()
                },
                Arret::default(),
            );
            std::thread::scope(|s| {
                s.spawn(|| j.suivre(&sortie, &d, &arret));
                let debut = Instant::now();
                while sortie.recus.lock().unwrap().is_empty() {
                    assert!(debut.elapsed() < Duration::from_secs(30));
                    std::thread::sleep(Duration::from_millis(5));
                }
                arret.demander();
            });
            let recus = sortie.recus.into_inner().unwrap();
            assert_eq!(
                (recus[0].meta.index.as_str(), recus[0].meta.host.as_str()),
                ("win", "h")
            );
            let l = recus.iter().flat_map(|d| &d.evenements);
            l.map(|(temps, texte)| {
                assert!(*temps > 0);
                assert!(texte.contains("System"));
                let (_, n) = texte
                    .split_once("RecordNumber=")
                    .or_else(|| texte.split_once("<EventRecordID>"))
                    .unwrap();
                let n: String = n.chars().take_while(char::is_ascii_digit).collect();
                n.parse().unwrap()
            })
            .collect()
        };
        let un = tour(&lire(""));
        let deux = tour(&lire("renderXml = 1\n"));
        assert!(un.windows(2).all(|p| p[0] < p[1]));
        // Neither gap nor duplicate when resuming.
        assert!(deux[0] > *un.last().unwrap() && deux[0] < un.last().unwrap() + 50);
        // A missing log is an error, not a panic.
        let mut absent = lire("");
        absent.canal = "Urbex-Absent".into();
        assert!(Lecture::ouvrir(&absent, &d).is_err());
        assert_eq!(compte("S-1-5-18").map(|c| c.1), Some(5));
    }
}
