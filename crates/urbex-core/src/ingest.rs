//! Indexation : du texte recu a l'evenement ecrit, comme l'indexeur de Splunk.
//!
//! Separation des lignes, fusion en evenements, horodatage, `SEDCMD-`, puis
//! `TRANSFORMS-`. Les regles viennent de `props.conf` et `transforms.conf`.
//! Les champs de recherche ne sont pas extraits ici : c'est le role du
//! search head (voir `connaissances`).
//!
//! Un envoi est complet : aucun evenement ne continue dans le suivant. Les
//! files sont bornees : une ecriture lente ralentit l'emetteur au lieu de
//! perdre des evenements. Les lots s'analysent en parallele et s'ecrivent dans
//! leur ordre d'arrivee.

mod regles;
mod structure;
mod transforms;

use crate::config::ConfFile;
use crate::event::{Event, FieldValue};
use crate::time::{self, Trouve};
use anyhow::Result;
use regles::Heure;
pub use regles::{texte_utf8, Regles};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use transforms::EnCours;

/// Metadonnees d'un evenement, renseignees a l'entree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EventMeta {
    pub index: String,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
}

/// Texte recu d'une entree, en evenements entiers.
#[derive(Debug, Clone)]
pub struct RawLine {
    pub text: String,
    pub meta: EventMeta,
    /// Champs deja connus, indexes tels quels (collecte HEC).
    pub fields: BTreeMap<String, FieldValue>,
    /// Vrai si le texte est deja un evenement (`/services/collector/event`) :
    /// il n'est ni decoupe, ni horodate d'apres son texte.
    pub entier: bool,
    /// Vrai si l'emetteur a deja applique ses regles d'indexation : celles
    /// d'ici ne s'appliquent pas une seconde fois.
    pub cuit: bool,
    /// Fuseau de l'emetteur, pour les dates qui n'en portent pas.
    pub fuseau: Option<time::Fuseau>,
    /// Instant fourni par l'emetteur, en millisecondes.
    pub time: Option<i64>,
    /// Date de modification du fichier, en millisecondes : celle des
    /// evenements sans date.
    pub modifie: Option<i64>,
}

impl RawLine {
    /// Une ligne sans champ pre-connu.
    pub fn new(text: impl Into<String>, meta: EventMeta) -> RawLine {
        RawLine {
            text: text.into(),
            meta,
            fields: BTreeMap::new(),
            entier: false,
            cuit: false,
            fuseau: None,
            time: None,
            modifie: None,
        }
    }
}

/// Regles d'indexation de tous les sourcetypes, hosts et sources.
#[derive(Debug, Clone, Default)]
pub struct Analyse {
    props: ConfFile,
    transforms: ConfFile,
}

impl Analyse {
    pub fn new(props: ConfFile, transforms: ConfFile) -> Analyse {
        Analyse { props, transforms }
    }

    /// Stanzas d'un prefixe, la plus prioritaire en dernier : `priority`,
    /// puis l'ordre ASCII, ou la premiere l'emporte.
    fn stanzas(&self, prefixe: &str, suit: impl Fn(&str) -> bool) -> Vec<&str> {
        let mut noms: Vec<&str> = self
            .props
            .noms()
            .filter(|n| n.strip_prefix(prefixe).is_some_and(&suit))
            .collect();
        noms.sort_by_key(|n| {
            let motif = n.contains('*') || n.contains("...");
            let defaut = if motif { 0 } else { 100 };
            let p = self.props.get(n, "priority").and_then(|p| p.parse().ok());
            (p.unwrap_or(defaut), std::cmp::Reverse(*n))
        });
        noms
    }

    fn de_la_source(&self, source: &str) -> Vec<&str> {
        self.stanzas("source::", |x| crate::connaissances::chemin(x, source))
    }

    /// Sourcetype que `props.conf` donne a une source.
    pub fn sourcetype(&self, source: &str) -> Option<String> {
        self.de_la_source(source)
            .iter()
            .rev()
            .find_map(|n| self.props.get(n, "sourcetype"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Regles d'un evenement : [default], puis sourcetype, host et source.
    pub fn pour(&self, m: &EventMeta) -> Regles {
        let host = m.host.to_lowercase();
        let hosts = self.stanzas("host::", |x| {
            crate::joker::suit_joker(&host, &x.to_lowercase())
        });
        let mut cles: BTreeMap<&str, &str> = self.props.cles(&m.sourcetype);
        for nom in [hosts, self.de_la_source(&m.source)].concat() {
            let stanza = &self.props.stanzas[nom];
            cles.extend(stanza.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        Regles::lire(&cles, &self.transforms)
    }
}

/// Une source en cours d'indexation.
struct Canal {
    regles: Arc<Regles>,
    etat: Etat,
}

/// Ce que les evenements precedents d'une source changent aux suivants.
#[derive(Default)]
struct Etat {
    /// Date du dernier evenement date.
    precedente: Option<i64>,
    /// Une regle a deja separe deux evenements.
    coupe: bool,
    /// Rien ne les separe : chaque ligne en est un.
    seule: bool,
}

/// Des lignes en cours de fusion.
#[derive(Default)]
struct Fusion {
    texte: String,
    lignes: usize,
    /// Date de la premiere ligne.
    date: Option<Trouve>,
}

impl RawLine {
    /// Seul un fichier se suit d'un envoi a l'autre.
    fn suivi(&self) -> bool {
        !self.entier && self.modifie.is_some()
    }

    /// Evenements d'un envoi. `etat` : celui de sa source.
    fn evenements(&self, regles: &Regles, etat: &mut Etat, cfg: &IngestConfig) -> Vec<Event> {
        let (raw, analyse) = (self, &cfg.analyse);
        let maintenant = time::now_millis();
        let mut out = Vec::new();
        let modele = |texte: &str, time: i64| {
            let ou = |v: &str, defaut: &str| if v.is_empty() { defaut } else { v }.to_string();
            Event {
                time,
                index: ou(&raw.meta.index, &cfg.default_index),
                host: ou(&raw.meta.host, &cfg.default_host),
                source: raw.meta.source.clone(),
                sourcetype: ou(&raw.meta.sourcetype, &cfg.default_sourcetype),
                raw: texte.to_string(),
                fields: raw.fields.clone(),
            }
        };
        if raw.cuit {
            return vec![modele(&raw.text, raw.time.unwrap_or(maintenant))];
        }
        if raw.entier {
            let e = modele(regles.tronquer(&raw.text), raw.time.unwrap_or(maintenant));
            terminer(e, regles, analyse, &mut out);
            return out;
        }
        let reference = match regles.heure {
            Heure::Courante => maintenant,
            _ => raw.modifie.unwrap_or(maintenant),
        };
        // Une date hors limites laisse au plus l'heure qu'elle porte.
        let dater = |t: Trouve, etat: &mut Etat| {
            raw.time.unwrap_or_else(|| match t {
                Trouve::Date(t) | Trouve::Heure(t) => {
                    etat.precedente = Some(t);
                    t
                }
                Trouve::HorsLimites(h) => etat.precedente.or(h).unwrap_or(reference),
                Trouve::Rien => etat.precedente.unwrap_or(reference),
            })
        };
        if let Some(s) = &regles.structure {
            for r in s.enregistrements(&raw.text) {
                let t = match s.date(&r.champs) {
                    Some((d, true)) => Regles::date_universelle(&d, reference),
                    Some((d, false)) => regles.date(&d, reference, etat.precedente),
                    None => regles.date(r.texte, reference, etat.precedente),
                };
                let mut e = modele(regles.tronquer(r.texte), dater(t, etat));
                for (k, v) in r.champs {
                    transforms::ajouter(&mut e, k, v);
                }
                terminer(e, regles, analyse, &mut out);
            }
            return out;
        }
        let mut fusion = Fusion::default();
        // `MUST_NOT_BREAK_AFTER` : pas de coupure avant `MUST_BREAK_AFTER`.
        let mut retenu = false;
        let mut emettre = |f: Fusion, etat: &mut Etat| {
            let t = match f.date {
                Some(t @ Trouve::Date(_)) => t,
                Some(t) if f.lignes == 1 => t,
                _ => regles.date(&f.texte, reference, etat.precedente),
            };
            let e = modele(&f.texte, dater(t, etat));
            terminer(e, regles, analyse, &mut out);
        };
        for ligne in regles.lignes(&raw.text) {
            let ligne = regles.tronquer(ligne);
            let date = std::cell::OnceCell::new();
            let lire = || *date.get_or_init(|| regles.date(ligne, reference, etat.precedente));
            let avant = !regles.fusionner || regles.coupe_avant(ligne, etat.seule, lire);
            let pleine = fusion.lignes > regles.max_events;
            etat.coupe |= avant;
            if fusion.lignes > 0 && (avant && !retenu || pleine) {
                etat.seule |= pleine && !etat.coupe;
                emettre(std::mem::take(&mut fusion), etat);
            }
            if fusion.lignes == 0 {
                fusion.date = date.get().copied();
            } else {
                fusion.texte.push('\n');
            }
            fusion.texte += ligne;
            fusion.lignes += 1;
            if !regles.fusionner || regles.coupe_apres(ligne) {
                etat.coupe = true;
                retenu = false;
                emettre(std::mem::take(&mut fusion), etat);
            } else {
                retenu = !etat.seule && (retenu || regles.retient_apres(ligne));
            }
        }
        if fusion.lignes > 0 {
            emettre(fusion, etat);
        }
        out
    }
}

/// `SEDCMD-` puis `TRANSFORMS-` : l'evenement est ajoute a `out`, avec ses
/// copies, sauf s'il est ecarte ou vide.
fn terminer(e: Event, regles: &Regles, analyse: &Analyse, out: &mut Vec<Event>) {
    let mut a_faire = vec![EnCours { e, ecarte: false }];
    let mut n = 0;
    while let Some(mut x) = a_faire.pop() {
        // Une copie suit les regles de son nouveau sourcetype.
        let siennes;
        let regles = if n == 0 {
            regles
        } else {
            siennes = analyse.pour(&EventMeta {
                index: x.e.index.clone(),
                host: x.e.host.clone(),
                source: x.e.source.clone(),
                sourcetype: x.e.sourcetype.clone(),
            });
            &siennes
        };
        n += 1;
        for s in &regles.sed {
            x.e.raw = s.appliquer(&x.e.raw);
        }
        let mut copies = Vec::new();
        for classe in &regles.transforms {
            for t in classe {
                if t.appliquer(&mut x, &mut copies) {
                    break;
                }
            }
        }
        // Deux sourcetypes qui se copient l'un l'autre ne finiraient pas.
        if n + a_faire.len() + copies.len() <= COPIES {
            a_faire.append(&mut copies);
        }
        if !x.ecarte && !x.e.raw.is_empty() {
            out.push(x.e);
        }
    }
}

/// Exemplaires d'un meme evenement par `CLONE_SOURCETYPE`.
const COPIES: usize = 16;

/// Destination des evenements indexes.
pub trait EventSink: Send + Sync + 'static {
    /// Ecrit des evenements, dans l'ordre, jusqu'au premier refuse. Le pipeline
    /// reprend a celui-ci apres une erreur de fichiers ; invalide, il l'ecarte.
    fn write(&self, events: &[Event]) -> std::result::Result<(), Refuse>;

    /// Le pipeline renonce a un evenement refuse.
    fn abandonner(&self) {}

    /// Vidage final (commit de l'index).
    fn flush(&self) -> Result<()> {
        Ok(())
    }

    /// Ce qui est ecrit survit ensuite a un arret brutal.
    fn mettre_a_l_abri(&self) -> Result<()> {
        self.flush()
    }

    /// Un temoin est arrive : tout ce qui le precede est passe par `write`.
    fn temoin(&self, _id: i64) {}
}

/// Ecriture interrompue.
#[derive(Debug)]
pub struct Refuse {
    /// Evenements ecrits avant celui qui est refuse.
    pub ecrits: usize,
    pub cause: anyhow::Error,
}

/// Destination de test : conserve les evenements en memoire.
#[derive(Default)]
pub struct MemorySink {
    pub events: std::sync::Mutex<Vec<Event>>,
}

impl EventSink for MemorySink {
    fn write(&self, events: &[Event]) -> std::result::Result<(), Refuse> {
        let mut guard = self.events.lock().unwrap();
        guard.extend_from_slice(events);
        Ok(())
    }
}

/// Configuration du pipeline.
#[derive(Debug, Clone)]
pub struct IngestConfig {
    pub queue_capacity: usize,
    pub analyse: Analyse,
    pub default_index: String,
    pub default_host: String,
    pub default_sourcetype: String,
}

impl Default for IngestConfig {
    fn default() -> Self {
        IngestConfig {
            queue_capacity: 1024,
            analyse: Analyse::default(),
            default_index: "main".to_string(),
            default_host: "localhost".to_string(),
            default_sourcetype: "unknown".to_string(),
        }
    }
}

/// Ce qui circule dans les files.
enum Message<T> {
    /// La place que le lot occupe est rendue une fois qu'il est ecrit.
    Lot(T, OwnedSemaphorePermit),
    /// Repond une fois tout ce qui precede ecrit sur le disque.
    Repere(oneshot::Sender<()>),
    /// Suit les donnees dans l'ordre, sans que l'analyse le voie.
    Temoin(i64),
}

/// Evenements d'un lot, prets ou en cours d'analyse dans un autre fil.
enum Analyses {
    Faites(Vec<Event>),
    EnCours(tokio::task::JoinHandle<Vec<Event>>),
}

/// Lignes d'un lot au plus : au-dela, un envoi est coupe.
const LIGNES: usize = 5_000;

/// En dessous, en octets, un lot ne vaut pas un changement de fil.
const PETIT: usize = 16 * 1024;

/// Texte en attente au plus dans le pipeline, en Kio.
const EN_ATTENTE: u32 = 64 * 1024;

/// Pipeline d'ingestion : submit applique la contre-pression.
pub struct IngestPipeline {
    input_tx: mpsc::Sender<Message<Vec<RawLine>>>,
    place: Arc<Semaphore>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

/// Analyse des lots, dans l'ordre d'arrivee.
struct Analyseur {
    cfg: Arc<IngestConfig>,
    canaux: HashMap<(EventMeta, Option<time::Fuseau>), Canal>,
}

impl Analyseur {
    fn canal(&mut self, l: &RawLine) -> &mut Canal {
        let cle = (l.meta.clone(), l.fuseau);
        // Une source peut varier sans fin : leur nombre reste borne.
        if self.canaux.len() > 1000 && !self.canaux.contains_key(&cle) {
            self.canaux.clear();
        }
        self.canaux.entry(cle).or_insert_with(|| Canal {
            regles: Arc::new(self.cfg.analyse.pour(&l.meta).a_l_heure_de(l.fuseau)),
            etat: Etat::default(),
        })
    }

    fn lot(&mut self, lignes: Vec<RawLine>) -> Analyses {
        let octets: usize = lignes.iter().map(|l| l.text.len()).sum();
        if octets < PETIT || lignes.iter().any(RawLine::suivi) {
            let cfg = self.cfg.clone();
            let evenements = lignes.iter().flat_map(|l| {
                let canal = self.canal(l);
                if !l.suivi() {
                    canal.etat = Etat::default();
                }
                l.evenements(&canal.regles, &mut canal.etat, &cfg)
            });
            return Analyses::Faites(evenements.collect());
        }
        let mut regles: Vec<Arc<Regles>> = Vec::with_capacity(lignes.len());
        for (i, l) in lignes.iter().enumerate() {
            let memes = i > 0 && lignes[i - 1].meta == l.meta && lignes[i - 1].fuseau == l.fuseau;
            regles.push(if memes {
                regles[i - 1].clone()
            } else {
                self.canal(l).regles.clone()
            });
        }
        let cfg = self.cfg.clone();
        Analyses::EnCours(tokio::task::spawn_blocking(move || {
            let l = lignes.iter().zip(&regles);
            l.flat_map(|(l, r)| l.evenements(r, &mut Etat::default(), &cfg))
                .collect()
        }))
    }
}

/// Ecrit un lot. Une panne du disque suspend l'ingestion : les files se
/// remplissent et la collecte attend, sans rien perdre. Une erreur propre a un
/// evenement ne bloque pas les suivants.
async fn ecrire(sink: &dyn EventSink, mut events: &[Event]) {
    const ATTENTE: std::time::Duration = std::time::Duration::from_millis(200);
    let mut panne: Option<std::time::Instant> = None;
    let mut attente = ATTENTE;
    while let Err(Refuse { ecrits, cause }) = sink.write(events) {
        if ecrits > 0 {
            events = &events[ecrits..];
            (panne, attente) = (None, ATTENTE);
        }
        let Some((premier, suivants)) = events.split_first() else {
            return;
        };
        let debut = *panne.get_or_insert_with(std::time::Instant::now);
        if !est_passagere(&cause) || debut.elapsed() > ABANDON {
            tracing::error!(
                index = %premier.index,
                "evenement perdu, indexation impossible : {cause:#}"
            );
            sink.abandonner();
            events = suivants;
            (panne, attente) = (None, ATTENTE);
            continue;
        }
        tracing::warn!("indexation en echec, nouvel essai : {cause:#}");
        tokio::time::sleep(attente).await;
        attente = (attente * 2).min(std::time::Duration::from_secs(10));
    }
}

impl IngestPipeline {
    /// Demarre les deux etapes : analyse et ecriture.
    pub fn start(sink: Arc<dyn EventSink>, cfg: IngestConfig) -> Self {
        let (tx_input, mut rx_input) = mpsc::channel::<Message<Vec<RawLine>>>(cfg.queue_capacity);
        let (tx_event, mut rx_event) = mpsc::channel::<Message<Analyses>>(cfg.queue_capacity);

        let mut analyseur = Analyseur {
            cfg: Arc::new(cfg),
            canaux: HashMap::new(),
        };
        let h1 = tokio::spawn(async move {
            while let Some(m) = rx_input.recv().await {
                let m = match m {
                    Message::Lot(l, place) => Message::Lot(analyseur.lot(l), place),
                    Message::Repere(r) => Message::Repere(r),
                    Message::Temoin(id) => Message::Temoin(id),
                };
                if tx_event.send(m).await.is_err() {
                    return;
                }
            }
        });

        let h2 = tokio::spawn(async move {
            while let Some(m) = rx_event.recv().await {
                match m {
                    Message::Lot(Analyses::Faites(l), _place) => ecrire(&*sink, &l).await,
                    Message::Lot(Analyses::EnCours(l), _place) => match l.await {
                        Ok(l) => ecrire(&*sink, &l).await,
                        Err(e) => {
                            tracing::error!("lot perdu, analyse interrompue : {e}");
                            sink.abandonner();
                        }
                    },
                    Message::Temoin(id) => sink.temoin(id),
                    // Sans reponse, l'appelant sait que rien n'est sur.
                    Message::Repere(r) => match sink.mettre_a_l_abri() {
                        Ok(()) => drop(r.send(())),
                        Err(e) => tracing::warn!("evenements non enregistres : {e:#}"),
                    },
                }
            }
            if let Err(e) = sink.flush() {
                tracing::error!("echec du commit final : {e:#}");
            }
        });

        IngestPipeline {
            input_tx: tx_input,
            place: Arc::new(Semaphore::new(EN_ATTENTE as usize)),
            handles: vec![h1, h2],
        }
    }

    /// Soumet une ligne ; la future attend que la file ait de la place.
    pub async fn submit(&self, raw: RawLine) -> Result<()> {
        self.soumettre(vec![raw]).await
    }

    /// Soumet des lignes, dans l'ordre.
    pub async fn soumettre(&self, mut lignes: Vec<RawLine>) -> Result<()> {
        while !lignes.is_empty() {
            let suite = lignes.split_off(lignes.len().min(LIGNES));
            let octets: usize = lignes.iter().map(|l| l.text.len() + 256).sum();
            // Un lot plus gros que toute la place l'occupe seul.
            let kio = u32::try_from(octets / 1024 + 1).unwrap_or(EN_ATTENTE);
            let place = self.place.clone();
            let place = place.acquire_many_owned(kio.min(EN_ATTENTE)).await?;
            self.input_tx
                .send(Message::Lot(lignes, place))
                .await
                .map_err(|_| anyhow::anyhow!("pipeline d'ingestion arrete"))?;
            lignes = suite;
        }
        Ok(())
    }

    /// Soumet un temoin apres ce qui l'a deja ete ; voir `EventSink::temoin`.
    pub async fn temoin(&self, id: i64) -> Result<()> {
        self.input_tx
            .send(Message::Temoin(id))
            .await
            .map_err(|_| anyhow::anyhow!("pipeline d'ingestion arrete"))
    }

    /// Attend que tout ce qui a ete soumis soit ecrit sur le disque.
    pub async fn enregistrer(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.input_tx
            .send(Message::Repere(tx))
            .await
            .map_err(|_| anyhow::anyhow!("pipeline d'ingestion arrete"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("l'index n'a pas pu etre enregistre"))
    }

    /// Attend la fin du pipeline (fin des entrees).
    pub async fn drain(self) {
        drop(self.input_tx);
        for h in self.handles {
            let _ = h.await;
        }
    }
}

/// Duree au bout de laquelle un evenement impossible a ecrire est abandonne.
const ABANDON: std::time::Duration = std::time::Duration::from_secs(300);

/// Une erreur du systeme de fichiers ou du moteur d'index peut se resorber ;
/// un evenement ou un nom d'index invalide, non.
fn est_passagere(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.is::<std::io::Error>() || c.is::<tantivy::TantivyError>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Destination dont les premieres ecritures echouent.
    #[derive(Default)]
    struct Capricieux {
        essais: std::sync::atomic::AtomicUsize,
        recus: std::sync::Mutex<Vec<String>>,
    }

    impl EventSink for Capricieux {
        fn write(&self, events: &[Event]) -> std::result::Result<(), Refuse> {
            for (ecrits, e) in events.iter().enumerate() {
                let refus = |cause| Err(Refuse { ecrits, cause });
                if e.raw == "invalide" {
                    return refus(anyhow::anyhow!("evenement refuse"));
                }
                let n = self
                    .essais
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < 2 {
                    let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
                    return refus(e.into());
                }
                self.recus.lock().unwrap().push(e.raw.clone());
            }
            Ok(())
        }

        fn abandonner(&self) {
            self.recus.lock().unwrap().push("-".into());
        }
    }

    #[tokio::test]
    async fn une_erreur_d_ecriture_n_arrete_pas_le_pipeline() {
        let sink = Arc::new(Capricieux::default());
        let pipeline = IngestPipeline::start(sink.clone(), IngestConfig::default());
        let ligne = |texte: &str| RawLine {
            entier: true,
            ..RawLine::new(texte, EventMeta::default())
        };
        for texte in ["un", "invalide", "deux"] {
            pipeline.submit(ligne(texte)).await.unwrap();
        }
        let lot = [
            "trois", "quatre", "invalide", "invalide", "cinq", "invalide",
        ];
        pipeline.soumettre(lot.map(ligne).into()).await.unwrap();
        pipeline.drain().await;
        assert_eq!(
            sink.recus.lock().unwrap().join(" "),
            "un - deux trois quatre - - cinq -"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn les_lots_analyses_en_parallele_gardent_leur_ordre() {
        let sink = Arc::new(MemorySink::default());
        let pipe = IngestPipeline::start(sink.clone(), IngestConfig::default());
        let mut attendu = Vec::new();
        for lot in 0..30 {
            // Des lots de tailles tres differentes, dont un a couper.
            let n = [1, 700, 40, 2 * LIGNES + 1][lot % 4];
            let lignes = (0..n).map(|i| RawLine {
                entier: true,
                ..RawLine::new(format!("{lot}/{i} {}", "x".repeat(40)), meta("st"))
            });
            let lignes: Vec<_> = lignes.collect();
            attendu.extend(lignes.iter().map(|l| l.text.clone()));
            pipe.soumettre(lignes).await.unwrap();
            pipe.temoin(lot as i64).await.unwrap();
        }
        pipe.drain().await;
        assert!(bruts(&sink.events.lock().unwrap()) == attendu);
    }

    fn meta(sourcetype: &str) -> EventMeta {
        EventMeta {
            index: "main".into(),
            host: "web01".into(),
            source: "acces".into(),
            sourcetype: sourcetype.into(),
        }
    }

    async fn indexer(props: &str, transforms: &str, textes: &[&str]) -> Vec<Event> {
        let sink = Arc::new(MemorySink::default());
        let conf = crate::config::parse_conf;
        let cfg = IngestConfig {
            analyse: Analyse::new(conf(props), conf(transforms)),
            ..Default::default()
        };
        let pipe = IngestPipeline::start(sink.clone(), cfg);
        for t in textes {
            pipe.submit(RawLine::new(*t, meta("st"))).await.unwrap();
        }
        pipe.drain().await;
        let e = sink.events.lock().unwrap().clone();
        e
    }

    fn bruts(e: &[Event]) -> Vec<&str> {
        e.iter().map(|e| e.raw.as_str()).collect()
    }

    // Cas releves sur Splunk avec un sourcetype sans configuration.
    #[tokio::test]
    async fn le_decoupage_par_defaut_est_celui_de_splunk() {
        let e = indexer("", "", &["un a=1\ndeux a=2\n", "trois a=3\n"]).await;
        assert_eq!(bruts(&e), ["un a=1\ndeux a=2", "trois a=3"]);
        let e = indexer(
            "",
            "",
            &["2026-12-26 10:00:00 un\n  at x\nautre\n2026-12-26 10:00:05 deux\n\n\n2026-12-26 10:00:06 trois\n"],
        )
        .await;
        assert_eq!(
            bruts(&e),
            [
                "2026-12-26 10:00:00 un\n  at x\nautre",
                "2026-12-26 10:00:05 deux",
                "2026-12-26 10:00:06 trois"
            ]
        );
        assert_eq!(e[1].time, 1_798_279_205_000);
        let e = indexer("", "", &["1798279200 un\n1798279201.5 deux\n"]).await;
        assert_eq!(
            [e[0].time, e[1].time],
            [1_798_279_200_000, 1_798_279_201_500]
        );
    }

    #[tokio::test]
    async fn props_regle_le_decoupage_et_l_horodatage() {
        let e = indexer(
            "[st]\nSHOULD_LINEMERGE = false\nTRUNCATE = 3\n",
            "",
            &["un\néé\nquatre"],
        )
        .await;
        assert_eq!(bruts(&e), ["un", "é", "qua"]);
        let e = indexer(
            "[st]\nLINE_BREAKER = (\\|)\\d\nSHOULD_LINEMERGE = 0\n",
            "",
            &["a|b|1c|2d"],
        )
        .await;
        assert_eq!(bruts(&e), ["a|b", "1c", "2d"]);
        let e = indexer("[st]\nBREAK_ONLY_BEFORE = ^--\n", "", &["-- a\nb\n-- c"]).await;
        assert_eq!(bruts(&e), ["-- a\nb", "-- c"]);
        let e = indexer(
            "[host::web*]\nTIME_PREFIX = le\\s\nTIME_FORMAT = %d/%m/%Y %H:%M\n",
            "",
            &["2001-01-01 00:00:00 le 26/12/2026 10:00 fin"],
        )
        .await;
        assert_eq!(e[0].time, 1_798_279_200_000);
    }

    #[tokio::test]
    async fn transforms_route_et_masque() {
        let props = "[st]\nSHOULD_LINEMERGE = 0\nSEDCMD-a = s/\\d{4}/XXXX/g\nTRANSFORMS-b = jeter, ranger, champ\n";
        let transforms = "[jeter]\nREGEX = DEBUG\nDEST_KEY = queue\nFORMAT = nullQueue\n[ranger]\nREGEX = (secu)\nDEST_KEY = _MetaData:Index\nFORMAT = $1\n[champ]\nREGEX = u=(\\w+)\nWRITE_META = true\nFORMAT = qui::$1\n";
        let e = indexer(props, transforms, &["DEBUG x\nsecu u=bob 1234\nautre"]).await;
        assert_eq!(bruts(&e), ["secu u=bob XXXX", "autre"]);
        assert_eq!((e[0].index.as_str(), e[1].index.as_str()), ("secu", "main"));
        assert_eq!(e[0].field_text("qui").as_deref(), Some("bob"));
    }

    /// Evenements d'un fichier date du 2026-12-27T21:00:00Z.
    fn fichier(props: &str, transforms: &str, octets: &[u8]) -> Vec<Event> {
        let conf = crate::config::parse_conf;
        let analyse = Analyse::new(conf(&format!("[st]\n{props}")), conf(transforms));
        let regles = analyse.pour(&meta("st"));
        let raw = RawLine {
            modifie: Some(FICHIER),
            ..RawLine::new(regles.decoder(octets, true), meta("st"))
        };
        let cfg = IngestConfig {
            analyse,
            ..Default::default()
        };
        raw.evenements(&regles, &mut Etat::default(), &cfg)
    }

    const FICHIER: i64 = 1_798_405_200_000;

    // Releve sur Splunk 10.9 (`/services/indexing/preview`).
    #[test]
    fn la_fusion_des_lignes_est_celle_de_splunk() {
        let cas: &[(&str, &str, &[&str])] = &[
            (
                "",
                "a\r\nb\r\n\r\n2026-12-26 10:00:05 c\r\n",
                &["a\nb", "2026-12-26 10:00:05 c"],
            ),
            // Une epoque est une date, une heure seule non.
            (
                "",
                "2026-12-26 10:00:00 a\n10:00:03 b\ncode 1798279203 c\n",
                &["2026-12-26 10:00:00 a\n10:00:03 b", "code 1798279203 c"],
            ),
            (
                "",
                "2026-12-26 10:00:00 a\n2026-12-30 10:00:00 b\nc\n",
                &["2026-12-26 10:00:00 a", "2026-12-30 10:00:00 b\nc"],
            ),
            (
                "BREAK_ONLY_BEFORE_DATE = 0",
                "2026-12-26 10:00:00 a\n b\n",
                &["2026-12-26 10:00:00 a", " b"],
            ),
            (
                "BREAK_ONLY_BEFORE = ^--",
                "-- a\n2026-12-26 10:00:00 b\n-- c",
                &["-- a\n2026-12-26 10:00:00 b", "-- c"],
            ),
            (
                "MUST_BREAK_AFTER = ;$",
                "a\nb;\nc\nd;\ne\n",
                &["a\nb;", "c\nd;", "e"],
            ),
            (
                "MUST_NOT_BREAK_AFTER = ;",
                "b;\nc\n2026-12-26 10:00:05 d;\ne\n",
                &["b;\nc\n2026-12-26 10:00:05 d;\ne"],
            ),
            (
                "MUST_NOT_BREAK_AFTER = b\nMUST_BREAK_AFTER = b|c",
                "a\nb\nc\nd\n",
                &["a\nb", "c", "d"],
            ),
            (
                "BREAK_ONLY_BEFORE = ^x\nMUST_NOT_BREAK_AFTER = b\nMUST_BREAK_AFTER = ;",
                "x a\nx b\nc;\nx c\nd;\ne\n",
                &["x a", "x b\nc;", "x c\nd;", "e"],
            ),
            // MAX_EVENTS sans aucune coupure : chaque ligne devient un evenement.
            (
                "MAX_EVENTS = 3",
                "0\n1\n2\n3\n4\n5\n",
                &["0\n1\n2\n3", "4", "5"],
            ),
            (
                "MAX_EVENTS = 3",
                "2026-12-26 10:00:00 a\n1\n2\n3\n4\n5\n",
                &["2026-12-26 10:00:00 a\n1\n2\n3", "4\n5"],
            ),
            (
                "DATETIME_CONFIG = NONE",
                "2026-12-26 10:00:00 a\n2026-12-26 10:00:01 b\n",
                &["2026-12-26 10:00:00 a\n2026-12-26 10:00:01 b"],
            ),
            ("DATETIME_CONFIG = CURRENT", "a\nb\n", &["a", "b"]),
            ("TRUNCATE = 5", "abcdefg\nh\n", &["abcde\nh"]),
        ];
        for (props, texte, attendu) in cas {
            let e = fichier(props, "", texte.as_bytes());
            assert_eq!(bruts(&e), *attendu, "{props} : {texte:?}");
        }
    }

    #[test]
    fn line_breaker_separe_comme_splunk() {
        let cas: &[(&str, &str, &[&str])] = &[
            // Sans groupe, le separateur par defaut.
            ("\\n", "a\nb\n", &["a", "b"]),
            ("END(\\d )", "a END1 b END2 c\n", &["a END", "b END", "c\n"]),
            ("(;)|(,)", "a;b,c", &["a", "b", "c"]),
            ("(X)|Y", "aXbYc", &["a", "b", "Yc"]),
            ("\\}()\\{", "{1}{2}", &["{1}", "{2}"]),
            ("([\\r\\n]+)a", "\n\na\n", &["a\n"]),
        ];
        for (separateur, texte, attendu) in cas {
            let props = format!("SHOULD_LINEMERGE = 0\nLINE_BREAKER = {separateur}");
            let e = fichier(&props, "", texte.as_bytes());
            assert_eq!(bruts(&e), *attendu, "{separateur}");
        }
    }

    #[test]
    fn un_evenement_sans_date_suit_le_precedent() {
        let dates = |props: &str, texte: &str| -> Vec<i64> {
            let e = fichier(
                &format!("SHOULD_LINEMERGE = 0\n{props}"),
                "",
                texte.as_bytes(),
            );
            e.iter()
                .map(|e| (e.time - 1_798_279_201_000) / 1000)
                .collect()
        };
        let modifie = (FICHIER - 1_798_279_201_000) / 1000;
        let texte = "rien\n2026-12-26 10:00:01 x\nencore\n2001-01-01 00:00:00 y\n11:00:01 z\n";
        assert_eq!(dates("", texte), [modifie, 0, 0, 0, 3600]);
        assert_eq!(dates("DATETIME_CONFIG = NONE", texte), [modifie; 5]);
        assert_eq!(
            dates("TIME_PREFIX = t=", "2026-12-26 10:00:01 x"),
            [modifie]
        );
        // MAX_TIMESTAMP_LOOKAHEAD part de la fin de TIME_PREFIX.
        let props = "TIME_PREFIX = t=\nMAX_TIMESTAMP_LOOKAHEAD = ";
        let texte = "2026-12-25 10:00:01 t=2026-12-26 10:00:01 x";
        assert_eq!(dates(&format!("{props}19"), texte), [0]);
        assert_eq!(dates(&format!("{props}10"), texte), [modifie]);
        let loin = format!("{} 2026-12-26 10:00:01", "x".repeat(200));
        assert_eq!(dates("", &loin), [modifie]);
        assert_eq!(dates("MAX_TIMESTAMP_LOOKAHEAD = 0", &loin), [0]);
        // Hors de MAX_DAYS_AGO, il reste l'heure, le jour du fichier.
        assert_eq!(dates("MAX_DAYS_AGO = 1", "2026-12-26 10:00:01"), [86_400]);
    }

    #[test]
    fn sedcmd_suit_la_syntaxe_de_splunk() {
        let cas = [
            ("s/\\d{4}/X/g", "a 1234 5678", "a X X"),
            ("s/\\d{4}/X/2", "a 1234 5678", "a 1234 X"),
            ("s/(\\d)\\d+/\\1x/", "a 1234 5678", "a 1x 5678"),
            ("y/abc/xyz/", "a b 1", "x y 1"),
            ("s/un/x/g s/deux/y/", "un deux", "x y"),
            ("s#a/b#c#", "a/b", "c"),
            ("s/(a)(b)/\\2\\1\\n&$1/", "ab", "ba\nab$1"),
            // Une option inconnue fait ignorer tout le script.
            ("s/UN/x/gi s/deux/y/", "un deux", "un deux"),
        ];
        for (script, texte, attendu) in cas {
            let e = fichier(&format!("SEDCMD-x = {script}"), "", texte.as_bytes());
            assert_eq!(bruts(&e), [attendu], "{script}");
        }
        // Les classes vont dans l'ordre ASCII, apres la lecture de la date.
        let e = fichier("SEDCMD-b = s/1/2/g\nSEDCMD-a = s/2/3/g", "", b"1234");
        assert_eq!(bruts(&e), ["2334"]);
        let e = fichier("SEDCMD-a = s/10:/11:/", "", b"2026-12-26 10:00:01 x");
        assert_eq!(
            (e[0].raw.as_str(), e[0].time),
            ("2026-12-26 11:00:01 x", 1_798_279_201_000)
        );
        assert!(fichier("SEDCMD-a = s/^.*$//", "", b"abc").is_empty());
    }

    #[test]
    fn charset_decode_comme_splunk() {
        let cas: [(&str, &[u8], &str); 8] = [
            ("", b"\xEF\xBB\xBFcaf\xC3\xA9", "café"),
            ("", b"caf\xE9 a\0b", "caf\\xE9 a\\x00b"),
            ("AUTO", b"caf\xE9", "caf\\xE9"),
            ("ISO-8859-1", b"caf\xE9 \x80", "café \u{80}"),
            ("CP1252", b"caf\xE9 \x80", "café €"),
            ("SHIFT-JIS", b"\x93\xFA\x96\x7B", "日本"),
            ("UTF-16LE", b"\xFF\xFEa\0\xE9\0", "aé"),
            ("UTF-16BE", b"\0a\0\xE9", "aé"),
        ];
        for (nom, octets, attendu) in cas {
            let e = fichier(&format!("CHARSET = {nom}"), "", octets);
            assert_eq!(bruts(&e), [attendu], "{nom}");
        }
    }

    fn champs(e: &Event) -> Vec<String> {
        let l = e.fields.iter();
        l.map(|(k, v)| format!("{k}={}", v.to_text().replace('\n', "|")))
            .collect()
    }

    #[test]
    fn les_transformations_s_enchainent() {
        let props = "SHOULD_LINEMERGE = 0\nTRANSFORMS-x = ";
        // Releves : champs repetes, `_meta` complete, host et en-tete syslog.
        let t = "[kv]\nREGEX = (\\w+)=(\\w+)\nFORMAT = $1::$2\nREPEAT_MATCH = 1\nWRITE_META = 1\n\
                 [meta]\nREGEX = ^(\\S+)\nFORMAT = $0 un::$1\nDEST_KEY = _meta\n\
                 [host]\nREGEX = :\\d\\d (\\w+)\nFORMAT = host::$1\nDEST_KEY = MetaData:Host\n\
                 [corps]\nREGEX = ^.*? app: (.*)$\nFORMAT = $1\nDEST_KEY = _raw\n";
        let e = fichier(&format!("{props}kv, meta"), t, b"a=1 b=2 a=3");
        assert_eq!(champs(&e[0]), ["a=1|3", "b=2", "un=a=1"]);
        let e = fichier(
            &format!("{props}host, corps, kv"),
            t,
            b"Dec 26 10:00:01 srv9 app: k=v",
        );
        assert_eq!((e[0].host.as_str(), e[0].raw.as_str()), ("srv9", "k=v"));
        assert_eq!(champs(&e[0]), ["k=v"]);
        // La suite suit la documentation. Tout jeter, puis garder : le dernier
        // `queue` l'emporte.
        let t = "[jeter]\nREGEX = .\nDEST_KEY = queue\nFORMAT = nullQueue\n\
                 [garder]\nREGEX = garde\nDEST_KEY = queue\nFORMAT = indexQueue\n\
                 [nom]\nREGEX = (\\d+)\nWRITE_META = 1\n\
                 [defaut]\nREGEX = zzz\nDEST_KEY = MetaData:Host\nFORMAT = host::a\nDEFAULT_VALUE = host::b\n\
                 [champ]\nSOURCE_KEY = field:nom\nREGEX = (.)$\nWRITE_META = 1\nFORMAT = fin::$1\n\
                 [copie]\nREGEX = (\\d+)\nCLONE_SOURCETYPE = autre\nDEST_KEY = _raw\nFORMAT = copie $1\n\
                 [stop]\nSTOP_PROCESSING_IF = len(_raw) > 3\n";
        let e = fichier(&format!("{props}jeter, garder"), t, b"a\ngarde\n");
        assert_eq!(bruts(&e), ["garde"]);
        let e = fichier(&format!("{props}nom, defaut, champ"), t, b"x 12");
        assert_eq!(champs(&e[0]), ["fin=2", "nom=12"]);
        assert_eq!(e[0].host, "b");
        let mut e = fichier(&format!("{props}copie"), t, b"x 12");
        e.sort_by(|a, b| a.raw.cmp(&b.raw));
        assert_eq!(bruts(&e), ["copie 12", "x 12"]);
        assert_eq!(
            (e[0].sourcetype.as_str(), e[1].sourcetype.as_str()),
            ("autre", "st")
        );
        let e = fichier(&format!("{props}stop, jeter"), t, b"abc\nabcd\n");
        assert_eq!(bruts(&e), ["abcd"]);
    }

    #[test]
    fn ingest_eval_calcule_a_l_indexation() {
        let t = "[e]\nINGEST_EVAL = n=len(_raw), n=n+1, m=1, m:=m+1, \
                 queue=if(match(_raw, \"non\"), \"nullQueue\", queue), \
                 index=\"web\", _time=_time+60, $field:p$=upper($pd:_raw$), \
                 tous=mvcount($mv:n$), vide:=null(), l=split(\"a,b\", \",\")\n";
        let props = "SHOULD_LINEMERGE = 0\nTRANSFORMS-x = e";
        let e = fichier(props, t, b"oui\nnon\n");
        assert_eq!(bruts(&e), ["oui"]);
        assert_eq!(champs(&e[0]), ["l=a|b", "m=2", "n=3|4", "p=OUI", "tous=2"]);
        assert_eq!((e[0].index.as_str(), e[0].time), ("web", FICHIER + 60_000));
    }

    // Releve sur Splunk 10.9 (`/services/indexing/preview`).
    #[test]
    fn les_extractions_indexees_sont_celles_de_splunk() {
        type Attendu<'a> = &'a [(&'a str, &'a [&'a str])];
        let cas: &[(&str, &str, Attendu)] = &[
            (
                "csv",
                "nom,mon champ,x.y,nom,,é\na,\"b, \"\"c\"\"\",,d,e,f,g\n",
                &[("a,\"b, \"\"c\"\"\",,d,e,f,g", &["EXTRA_FIELD_7=g", "mon champ=b, \"c\"", "nom=a|d"])],
            ),
            ("csv", "a,b\n\"un\ndeux\",2\n\na,b\n", &[("\"un\ndeux\",2", &["a=un|deux", "b=2"]), ("a,b", &["a=a", "b=b"])]),
            ("tsv", "a\tb\n1\t2 3\n", &[("1\t2 3", &["a=1", "b=2 3"])]),
            ("csv\nFIELD_DELIMITER = ;", "a;b\n1;2\n", &[("1;2", &["a=1", "b=2"])]),
            ("csv\nFIELD_NAMES = x,y", "1,2\n", &[("1,2", &["x=1", "y=2"])]),
            ("csv\nPREAMBLE_REGEX = ^#", "# note\na,b\n1,2\n", &[("1,2", &["a=1", "b=2"])]),
            ("csv\nHEADER_FIELD_LINE_NUMBER = 2", "titre\na,b\n1,2\n", &[("1,2", &["a=1", "b=2"])]),
            ("csv\nMISSING_VALUE_REGEX = NA", "a,b\n1,NA\n", &[("1,NA", &["a=1"])]),
            // Les champs precedent SEDCMD.
            ("csv\nSEDCMD-x = s/1/X/", "a\n1\n", &[("X", &["a=1"])]),
            (
                "w3c",
                "#Version: 1.0\n#Fields: date time cs-uri c(User)\n2026-12-26 10:00:01 /a -\n",
                &[("2026-12-26 10:00:01 /a -", &["cs_uri=/a", "date=2026-12-26", "time=10:00:01"])],
            ),
            (
                "json",
                "{\"a\":{\"b\":1.50,\"c\":[1,2]},\"d\":true,\"e\":null,\"h\":[]}{\"a\":2}\n[{\"a\":\n3}]",
                &[
                    (
                        "{\"a\":{\"b\":1.50,\"c\":[1,2]},\"d\":true,\"e\":null,\"h\":[]}",
                        &["a.b=1.50", "a.c{}=1|2", "d=true", "e=null"],
                    ),
                    ("{\"a\":2}", &["a=2"]),
                    ("{\"a\":\n3}", &["a=3"]),
                ],
            ),
        ];
        for (genre, texte, attendu) in cas {
            let e = fichier(
                &format!("INDEXED_EXTRACTIONS = {genre}"),
                "",
                texte.as_bytes(),
            );
            let lus: Vec<_> = e.iter().map(|e| (e.raw.as_str(), champs(e))).collect();
            let attendu: Vec<_> = attendu
                .iter()
                .map(|(r, c)| (*r, c.iter().map(|c| c.to_string()).collect::<Vec<_>>()))
                .collect();
            assert_eq!(lus, attendu, "{genre}");
        }
        let props =
            "INDEXED_EXTRACTIONS = csv\nTIMESTAMP_FIELDS = j,h\nTIME_FORMAT = %d/%m/%Y %H:%M";
        let e = fichier(props, "", b"v,j,h\n1,26/12/2026,10:00\n");
        assert_eq!(e[0].time, 1_798_279_200_000);
    }

    #[test]
    fn la_stanza_la_plus_prioritaire_l_emporte() {
        let conf = crate::config::parse_conf(
            "[host::WEB*]\nTRUNCATE = 1\n[source::ac...]\nTRUNCATE = 2\n[source::acc*]\nTRUNCATE = 3\n\
             sourcetype = b\n[source::a*]\nTRUNCATE = 4\nsourcetype = a\n",
        );
        let a = Analyse::new(conf.clone(), ConfFile::default());
        let long = |a: &Analyse| a.pour(&meta("st")).tronquer("123456789").len();
        // Premier dans l'ordre ASCII : `a*`.
        assert_eq!(long(&a), 4);
        assert_eq!(a.sourcetype("acces").as_deref(), Some("a"));
        let mut conf = conf;
        let s = conf.stanzas.get_mut("source::acc*").unwrap();
        s.insert("priority".into(), "5".into());
        assert_eq!(long(&Analyse::new(conf.clone(), ConfFile::default())), 3);
        // Un nom exact passe avant un motif.
        conf.stanzas.insert(
            "source::acces".into(),
            [("TRUNCATE".into(), "5".into())].into(),
        );
        assert_eq!(long(&Analyse::new(conf, ConfFile::default())), 5);
    }

    #[tokio::test]
    async fn un_evenement_entier_n_est_ni_decoupe_ni_date_par_son_texte() {
        let sink = Arc::new(MemorySink::default());
        let pipe = IngestPipeline::start(sink.clone(), IngestConfig::default());
        for time in [None, Some(5000)] {
            let raw = RawLine {
                entier: true,
                time,
                fields: BTreeMap::from([("f".into(), FieldValue::Str("v".into()))]),
                ..RawLine::new("2001-01-01 00:00:00 a\nb", meta("st"))
            };
            pipe.submit(raw).await.unwrap();
        }
        pipe.drain().await;
        let e = sink.events.lock().unwrap();
        assert_eq!(e.len(), 2);
        assert!(e[0].time > 1_700_000_000_000);
        assert_eq!(
            (e[1].time, e[1].raw.as_str()),
            (5000, "2001-01-01 00:00:00 a\nb")
        );
        assert_eq!(e[1].field_text("f").as_deref(), Some("v"));
    }

    #[tokio::test]
    async fn pipeline_ecrit_dans_un_index_reel() {
        use crate::backend::Backend;
        use crate::index::{BucketConfig, IndexStore};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-index")
            .join("pipeline-index");
        let _ = std::fs::remove_dir_all(&dir);
        let store = std::sync::Arc::new(IndexStore::open(&dir, BucketConfig::default()).unwrap());
        let pipe =
            IngestPipeline::start(store.clone() as Arc<dyn EventSink>, IngestConfig::default());
        pipe.submit(RawLine::new("hello world", meta("st")))
            .await
            .unwrap();
        pipe.drain().await;
        assert_eq!(
            store.bucket_summary("main").len(),
            1,
            "le bucket doit exister"
        );
        let req = crate::backend::SearchRequest {
            indexes: vec!["main".into()],
            limit: 10,
            ..Default::default()
        };
        let events = store.search(&req).unwrap();
        assert_eq!(events.len(), 1, "evenement interrogeable");
        assert_eq!(events[0].raw, "hello world");
    }

    #[tokio::test]
    async fn backpressure_blocks_when_sink_is_slow() {
        struct SlowSink;
        impl EventSink for SlowSink {
            fn write(&self, _events: &[Event]) -> std::result::Result<(), Refuse> {
                std::thread::sleep(std::time::Duration::from_millis(20));
                Ok(())
            }
        }
        let cfg = IngestConfig {
            queue_capacity: 2,
            ..Default::default()
        };
        let pipe = IngestPipeline::start(Arc::new(SlowSink), cfg);
        let start = std::time::Instant::now();
        for i in 0..40 {
            pipe.submit(RawLine {
                entier: true,
                ..RawLine::new(format!("e{i}"), meta("st"))
            })
            .await
            .unwrap();
        }
        assert!(
            start.elapsed().as_millis() >= 20,
            "la contre-pression doit ralentir l'emetteur"
        );
    }
}
