//! Indexation : du texte recu a l'evenement ecrit, comme l'indexeur de Splunk.
//!
//! Decoupage en lignes, fusion en evenements, horodatage, puis routage par
//! `TRANSFORMS-`. Les regles viennent de `props.conf` et `transforms.conf`.
//! Les champs de recherche ne sont pas extraits ici : c'est le role du
//! search head (voir `connaissances`).
//!
//! Chaque etape est une tache Tokio, et chaque file un canal borne : une
//! etape lente ralentit l'emetteur au lieu de perdre des evenements.

use crate::config::{booleen, ConfFile};
use crate::event::{Event, FieldValue};
use crate::time;
use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Metadonnees d'un evenement, renseignees a l'entree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EventMeta {
    pub index: String,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
}

/// Ligne brute capturee par une source d'entree.
#[derive(Debug, Clone)]
pub struct RawLine {
    pub text: String,
    pub meta: EventMeta,
    /// Champs deja connus, indexes tels quels (collecte HEC).
    ///
    pub fields: BTreeMap<String, FieldValue>,
    /// Vrai si le texte est deja un evenement (`/services/collector/event`) :
    /// il n'est ni decoupe, ni horodate d'apres son texte.
    pub entier: bool,
    /// Instant fourni par l'emetteur, en millisecondes.
    pub time: Option<i64>,
}

impl RawLine {
    /// Une ligne sans champ pre-connu.
    pub fn new(text: impl Into<String>, meta: EventMeta) -> RawLine {
        RawLine {
            text: text.into(),
            meta,
            fields: BTreeMap::new(),
            entier: false,
            time: None,
        }
    }
}

/// Destination d'un `TRANSFORMS-` d'indexation.
#[derive(Debug, Clone, PartialEq)]
enum Cible {
    /// `queue` : `nullQueue` ecarte l'evenement.
    File,
    Index,
    Host,
    Source,
    Sourcetype,
    Brut,
    /// `WRITE_META = true` : champs indexes.
    Champs,
}

#[derive(Debug, Clone)]
struct Transform {
    regex: fancy_regex::Regex,
    source: String,
    cible: Cible,
    format: String,
}

/// Regles d'indexation d'une stanza de `props.conf`.
#[derive(Debug, Clone)]
pub struct Regles {
    line_breaker: fancy_regex::Regex,
    should_linemerge: bool,
    break_only_before: Option<fancy_regex::Regex>,
    break_only_before_date: bool,
    must_break_after: Option<fancy_regex::Regex>,
    max_events: usize,
    truncate: usize,
    /// `DATETIME_CONFIG = CURRENT` ou `NONE` : l'heure de reception.
    heure_courante: bool,
    time_prefix: Option<fancy_regex::Regex>,
    time_format: Option<String>,
    lookahead: usize,
    transforms: Vec<Transform>,
    /// `SEDCMD-`
    sed: Vec<String>,
}

fn expression(v: Option<&str>) -> Option<fancy_regex::Regex> {
    let v = v.map(str::trim).filter(|v| !v.is_empty())?;
    fancy_regex::Regex::new(v)
        .map_err(|e| tracing::warn!("expression ignoree dans props.conf : {v} ({e})"))
        .ok()
}

impl Regles {
    fn lire(cles: &BTreeMap<&str, &str>, transforms: &ConfFile) -> Regles {
        let v = |c: &str| cles.get(c).copied();
        let nombre =
            |c: &str, defaut: usize| v(c).and_then(|v| v.trim().parse().ok()).unwrap_or(defaut);
        let oui = |c: &str| v(c).is_none_or(booleen);
        let noms = cles
            .iter()
            .filter(|(c, _)| c.starts_with("TRANSFORMS-"))
            .flat_map(|(_, v)| v.split(','));
        Regles {
            line_breaker: expression(v("LINE_BREAKER"))
                .unwrap_or_else(|| fancy_regex::Regex::new(r"([\r\n]+)").unwrap()),
            should_linemerge: oui("SHOULD_LINEMERGE"),
            break_only_before: expression(v("BREAK_ONLY_BEFORE")),
            break_only_before_date: oui("BREAK_ONLY_BEFORE_DATE"),
            must_break_after: expression(v("MUST_BREAK_AFTER")),
            max_events: nombre("MAX_EVENTS", 256),
            truncate: match nombre("TRUNCATE", 10_000) {
                0 => usize::MAX,
                n => n,
            },
            heure_courante: v("DATETIME_CONFIG")
                .is_some_and(|v| matches!(v.to_uppercase().as_str(), "CURRENT" | "NONE")),
            time_prefix: expression(v("TIME_PREFIX")),
            time_format: v("TIME_FORMAT")
                .map(str::to_string)
                .filter(|f| !f.is_empty()),
            lookahead: nombre("MAX_TIMESTAMP_LOOKAHEAD", 128),
            transforms: noms
                .filter_map(|n| Transform::lire(transforms, n.trim()))
                .collect(),
            sed: cles
                .iter()
                .filter(|(c, _)| c.starts_with("SEDCMD-"))
                .map(|(_, v)| v.to_string())
                .collect(),
        }
    }

    /// Lignes d'un texte : le premier groupe de LINE_BREAKER est le
    /// separateur, le reste du motif appartient aux evenements.
    fn lignes<'a>(&self, texte: &'a str) -> Vec<&'a str> {
        let (mut out, mut debut) = (Vec::new(), 0);
        for c in self.line_breaker.captures_iter(texte).flatten() {
            if let Some(m) = c.get(1) {
                out.push(&texte[debut..m.start()]);
                debut = m.end();
            }
        }
        out.push(&texte[debut..]);
        out.retain(|l| !l.is_empty());
        out
    }

    fn tronquer(&self, texte: &str) -> String {
        let mut fin = self.truncate.min(texte.len());
        while !texte.is_char_boundary(fin) {
            fin -= 1;
        }
        texte[..fin].to_string()
    }

    /// Date portee par un texte, selon TIME_PREFIX et TIME_FORMAT.
    fn date(&self, texte: &str) -> Option<i64> {
        if self.heure_courante {
            return None;
        }
        let debut = match &self.time_prefix {
            Some(r) => r.find(texte).ok()??.end(),
            None => 0,
        };
        let mut fin = texte.len().min(debut.saturating_add(self.lookahead));
        while !texte.is_char_boundary(fin) {
            fin -= 1;
        }
        let zone = &texte[debut..fin];
        let Some(format) = &self.time_format else {
            // Le prefixe a pu consommer le crochet ouvrant d'une date Apache.
            return time::extract_timestamp(zone).or_else(|| {
                let fin = zone.find([']', '"'])?;
                time::parse_timestamp(&zone[..fin])
            });
        };
        // Le format decrit le debut du texte : on essaie des fins de plus en
        // plus courtes.
        let zone = zone.trim_start();
        zone.char_indices()
            .map(|(i, c)| i + c.len_utf8())
            .rev()
            .find_map(|i| crate::langage::strptime(&zone[..i], format))
            .map(|t| (t * 1000.0).round() as i64)
    }

    /// La ligne commence-t-elle un nouvel evenement ?
    fn coupe_avant(&self, ligne: &str) -> bool {
        if !self.should_linemerge {
            return true;
        }
        if let Some(r) = &self.break_only_before {
            return r.is_match(ligne).unwrap_or(false);
        }
        self.break_only_before_date && self.date(ligne).is_some()
    }

    fn coupe_apres(&self, ligne: &str) -> bool {
        let r = self.must_break_after.as_ref();
        !self.should_linemerge || r.is_some_and(|r| r.is_match(ligne).unwrap_or(false))
    }
}

impl Transform {
    fn lire(conf: &ConfFile, nom: &str) -> Option<Transform> {
        let v = |c: &str| conf.valeur(nom, c).unwrap_or_default().trim();
        let cible = match v("DEST_KEY") {
            "queue" => Cible::File,
            "_MetaData:Index" => Cible::Index,
            "MetaData:Host" => Cible::Host,
            "MetaData:Source" => Cible::Source,
            "MetaData:Sourcetype" => Cible::Sourcetype,
            "_raw" => Cible::Brut,
            "_meta" => Cible::Champs,
            "" if booleen(v("WRITE_META")) => Cible::Champs,
            autre => {
                tracing::warn!("transforms.conf [{nom}] : DEST_KEY '{autre}' non pris en charge");
                return None;
            }
        };
        Some(Transform {
            regex: expression(Some(v("REGEX")))?,
            source: v("SOURCE_KEY").to_string(),
            cible,
            format: v("FORMAT").to_string(),
        })
    }

    /// Applique la transformation. Rend faux si l'evenement est ecarte.
    fn appliquer(&self, e: &mut Event) -> bool {
        let texte = match self.source.as_str() {
            "MetaData:Host" => format!("host::{}", e.host),
            "MetaData:Source" => format!("source::{}", e.source),
            "MetaData:Sourcetype" => format!("sourcetype::{}", e.sourcetype),
            _ => e.raw.clone(),
        };
        let Ok(Some(c)) = self.regex.captures(&texte) else {
            return true;
        };
        let rendre = |motif: &str| {
            (0..c.len()).rev().fold(motif.to_string(), |s, i| {
                s.replace(&format!("${i}"), c.get(i).map_or("", |m| m.as_str()))
            })
        };
        let valeur = rendre(&self.format);
        let simple = valeur.split_once("::").map_or(valeur.as_str(), |(_, v)| v);
        match self.cible {
            Cible::File => return valeur != "nullQueue",
            Cible::Index => e.index = valeur,
            Cible::Host => e.host = simple.to_string(),
            Cible::Source => e.source = simple.to_string(),
            Cible::Sourcetype => e.sourcetype = simple.to_string(),
            Cible::Brut => e.raw = valeur,
            Cible::Champs => {
                for p in self.format.split_whitespace() {
                    if let Some((k, v)) = p.split_once("::") {
                        let v = rendre(v).trim_matches('"').to_string();
                        e.fields.insert(rendre(k), FieldValue::Str(v));
                    }
                }
            }
        }
        true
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

    /// Regles d'un evenement : [default], puis sourcetype, host et source.
    pub fn pour(&self, m: &EventMeta) -> Regles {
        let mut cles: BTreeMap<&str, &str> = self.props.cles("default");
        let stanzas = |f: &dyn Fn(&str) -> bool| -> Vec<&str> {
            self.props.noms().filter(|n| f(n)).collect()
        };
        let retenues = [
            stanzas(&|n| n == m.sourcetype),
            stanzas(&|n| {
                n.strip_prefix("host::")
                    .is_some_and(|x| crate::joker::suit_joker(&m.host, x))
            }),
            stanzas(&|n| {
                n.strip_prefix("source::")
                    .is_some_and(|x| crate::connaissances::chemin(x, &m.source))
            }),
        ];
        for nom in retenues.concat() {
            let stanza = &self.props.stanzas[nom];
            cles.extend(stanza.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        Regles::lire(&cles, &self.transforms)
    }
}

/// Destination des evenements indexes.
pub trait EventSink: Send + Sync + 'static {
    /// Ecrit un lot d'evenements. Le pipeline reessaie les erreurs de
    /// fichiers et ecarte, en le journalisant, un evenement invalide.
    fn write(&self, events: &[Event]) -> Result<()>;

    /// Vidage final (commit de l'index).
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Destination de test : conserve les evenements en memoire.
#[derive(Default)]
pub struct MemorySink {
    pub events: std::sync::Mutex<Vec<Event>>,
}

impl EventSink for MemorySink {
    fn write(&self, events: &[Event]) -> Result<()> {
        let mut guard = self.events.lock().unwrap();
        guard.extend_from_slice(events);
        Ok(())
    }
}

/// Configuration du pipeline.
#[derive(Debug, Clone)]
pub struct IngestConfig {
    pub queue_capacity: usize,
    /// Attente maximale de la suite d'un evenement (millisecondes). Au-dela,
    /// l'evenement est emis : un flux sans fin ne doit pas l'immobiliser.
    pub merge_wait_ms: u64,
    pub analyse: Analyse,
    pub default_index: String,
    pub default_host: String,
    pub default_sourcetype: String,
}

impl Default for IngestConfig {
    fn default() -> Self {
        IngestConfig {
            queue_capacity: 1024,
            merge_wait_ms: 50,
            analyse: Analyse::default(),
            default_index: "main".to_string(),
            default_host: "localhost".to_string(),
            default_sourcetype: "unknown".to_string(),
        }
    }
}

/// Une ligne en route vers un evenement, avec ses regles.
struct Ligne {
    raw: RawLine,
    regles: Arc<Regles>,
    /// Lignes deja fusionnees.
    nombre: usize,
}

impl Ligne {
    /// La ligne suivante prolonge-t-elle cet evenement ?
    fn absorbe(&self, suivante: &Ligne) -> bool {
        !suivante.raw.entier
            && self.raw.meta == suivante.raw.meta
            && self.nombre < self.regles.max_events
            && !self.regles.coupe_avant(&suivante.raw.text)
    }
}

/// Pipeline d'ingestion : submit applique la contre-pression.
pub struct IngestPipeline {
    input_tx: mpsc::Sender<RawLine>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl IngestPipeline {
    /// Demarre les etapes : decoupage, fusion, horodatage et ecriture.
    pub fn start(sink: Arc<dyn EventSink>, cfg: IngestConfig) -> Self {
        let (tx_input, mut rx_input) = mpsc::channel::<RawLine>(cfg.queue_capacity);
        let (tx_merge, mut rx_merge) = mpsc::channel::<Ligne>(cfg.queue_capacity);
        let (tx_type, mut rx_type) = mpsc::channel::<Ligne>(cfg.queue_capacity);

        let analyse = cfg.analyse.clone();
        let h1 = tokio::spawn(async move {
            let mut cache: HashMap<EventMeta, Arc<Regles>> = HashMap::new();
            while let Some(raw) = rx_input.recv().await {
                // Une source peut varier sans fin : le cache reste borne.
                if cache.len() > 1000 {
                    cache.clear();
                }
                let regles = cache
                    .entry(raw.meta.clone())
                    .or_insert_with(|| Arc::new(analyse.pour(&raw.meta)))
                    .clone();
                let textes = if raw.entier {
                    vec![raw.text.as_str()]
                } else {
                    regles.lignes(&raw.text)
                };
                for texte in textes {
                    let ligne = Ligne {
                        raw: RawLine {
                            text: regles.tronquer(texte),
                            ..raw.clone()
                        },
                        regles: regles.clone(),
                        nombre: 1,
                    };
                    if tx_merge.send(ligne).await.is_err() {
                        return;
                    }
                }
            }
        });

        let merge_wait = std::time::Duration::from_millis(cfg.merge_wait_ms);
        let h2 = tokio::spawn(async move {
            let mut attente: Option<Ligne> = None;
            loop {
                let suivante = if attente.is_some() {
                    match tokio::time::timeout(merge_wait, rx_merge.recv()).await {
                        Ok(l) => l,
                        Err(_) => {
                            // La suite tarde : l'evenement part.
                            if tx_type.send(attente.take().unwrap()).await.is_err() {
                                return;
                            }
                            continue;
                        }
                    }
                } else {
                    rx_merge.recv().await
                };
                let Some(ligne) = suivante else {
                    if let Some(l) = attente.take() {
                        let _ = tx_type.send(l).await;
                    }
                    return;
                };
                if let Some(l) = attente.as_mut().filter(|l| l.absorbe(&ligne)) {
                    l.raw.text.push('\n');
                    l.raw.text.push_str(&ligne.raw.text);
                    l.nombre += 1;
                } else if let Some(l) = attente.replace(ligne) {
                    if tx_type.send(l).await.is_err() {
                        return;
                    }
                }
                let finie = attente.as_ref().is_some_and(|l| {
                    let derniere = l.raw.text.rsplit('\n').next().unwrap_or_default();
                    l.raw.entier || l.regles.coupe_apres(derniere)
                });
                if finie && tx_type.send(attente.take().unwrap()).await.is_err() {
                    return;
                }
            }
        });

        let h3 = tokio::spawn(async move {
            while let Some(raw) = rx_type.recv().await {
                let Some(event) = build_event(&raw.raw, &raw.regles, &cfg) else {
                    continue;
                };
                let event = [event];
                let mut attente = std::time::Duration::from_millis(200);
                let debut = std::time::Instant::now();
                // Une panne du disque suspend l'ingestion : les files se
                // remplissent et la collecte attend, sans rien perdre. Une
                // erreur propre a l'evenement ne bloque pas les suivants.
                while let Err(e) = sink.write(&event) {
                    if !est_passagere(&e) || debut.elapsed() > ABANDON {
                        tracing::error!(
                            index = %event[0].index,
                            "evenement perdu, indexation impossible : {e:#}"
                        );
                        break;
                    }
                    tracing::warn!("indexation en echec, nouvel essai : {e:#}");
                    tokio::time::sleep(attente).await;
                    attente = (attente * 2).min(std::time::Duration::from_secs(10));
                }
            }
            if let Err(e) = sink.flush() {
                tracing::error!("echec du commit final : {e:#}");
            }
        });

        IngestPipeline {
            input_tx: tx_input,
            handles: vec![h1, h2, h3],
        }
    }

    /// Soumet une ligne ; la future attend que la file ait de la place.
    pub async fn submit(&self, raw: RawLine) -> Result<()> {
        self.input_tx
            .send(raw)
            .await
            .map_err(|e| anyhow::anyhow!("pipeline d'ingestion arrete : {e}"))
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

/// Construit l'evenement, ou rien si un `TRANSFORMS-` l'ecarte.
fn build_event(raw: &RawLine, regles: &Regles, cfg: &IngestConfig) -> Option<Event> {
    let ou = |v: &str, defaut: &str| if v.is_empty() { defaut } else { v }.to_string();
    let date = || (!raw.entier).then(|| regles.date(&raw.text)).flatten();
    let mut e = Event {
        time: raw.time.or_else(date).unwrap_or_else(time::now_millis),
        index: ou(&raw.meta.index, &cfg.default_index),
        host: ou(&raw.meta.host, &cfg.default_host),
        source: raw.meta.source.clone(),
        sourcetype: ou(&raw.meta.sourcetype, &cfg.default_sourcetype),
        raw: raw.text.clone(),
        fields: raw.fields.clone(),
    };
    for s in &regles.sed {
        match crate::langage::sed(s, &e.raw) {
            Ok(t) => e.raw = t,
            Err(x) => tracing::warn!("SEDCMD ignore : {x}"),
        }
    }
    regles
        .transforms
        .iter()
        .all(|t| t.appliquer(&mut e))
        .then_some(e)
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
        fn write(&self, events: &[Event]) -> Result<()> {
            if events[0].raw == "invalide" {
                anyhow::bail!("evenement refuse");
            }
            if self
                .essais
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                < 2
            {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            self.recus.lock().unwrap().push(events[0].raw.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn une_erreur_d_ecriture_n_arrete_pas_le_pipeline() {
        let sink = Arc::new(Capricieux::default());
        let pipeline = IngestPipeline::start(sink.clone(), IngestConfig::default());
        for texte in ["un", "invalide", "deux"] {
            let raw = RawLine {
                entier: true,
                ..RawLine::new(texte, EventMeta::default())
            };
            pipeline.submit(raw).await.unwrap();
        }
        pipeline.drain().await;
        assert_eq!(*sink.recus.lock().unwrap(), ["un", "deux"]);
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
        assert_eq!(bruts(&e), ["un a=1\ndeux a=2\ntrois a=3"]);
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
            fn write(&self, _events: &[Event]) -> Result<()> {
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
