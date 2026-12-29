//! Connaissances du search head, appliquees a chaque recherche et jamais a
//! l'indexation : extractions de `props.conf` et `transforms.conf`,
//! `eventtypes.conf`, `tags.conf` et data models.

use crate::config::{booleen, ConfFile};
use crate::datamodel::Modeles;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Tags de `tags.conf` : `[champ=valeur]` puis `tag = enabled`. La valeur est
/// comparee telle quelle, casse comprise et sans joker.
#[derive(Debug, Clone, Default)]
pub struct Tags(pub BTreeMap<String, BTreeMap<String, BTreeSet<String>>>);

impl Tags {
    pub fn lire(conf: &ConfFile) -> Tags {
        let mut t = Tags::default();
        for (stanza, kv) in &conf.stanzas {
            let Some((champ, valeur)) = stanza.split_once('=') else {
                continue;
            };
            let actifs: BTreeSet<String> = kv
                .iter()
                .filter(|(_, v)| v.eq_ignore_ascii_case("enabled"))
                .map(|(k, _)| k.clone())
                .collect();
            if !actifs.is_empty() {
                t.0.entry(champ.trim().to_string())
                    .or_default()
                    .insert(decoder(valeur.trim()), actifs);
            }
        }
        t
    }

    /// Tags d'une valeur de champ.
    pub fn de(&self, champ: &str, valeur: &str) -> impl Iterator<Item = &String> {
        self.0
            .get(champ)
            .and_then(|v| v.get(valeur))
            .into_iter()
            .flatten()
    }
}

/// Dit pourquoi une expression reguliere ne se compile pas ; vide, elle convient.
pub fn expression_valide(expr: &str) -> Result<(), String> {
    let r = fancy_regex::Regex::new(expr);
    r.map(drop).map_err(|e| e.to_string())
}

/// Decode `%3A` ; une sequence invalide reste telle quelle.
pub fn decoder(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hexa = (b[i] == b'%')
            .then(|| b.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match hexa {
            Some(c) => {
                out.push(c);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventType {
    pub nom: String,
    pub recherche: String,
    pub description: String,
    pub priorite: u32,
    pub couleur: String,
}

fn lire_eventtypes(conf: &ConfFile) -> Vec<EventType> {
    conf.noms()
        .filter(|n| !conf.valeur(n, "disabled").is_some_and(booleen))
        .filter_map(|nom| {
            let texte = |cle: &str| conf.valeur(nom, cle).unwrap_or_default().to_string();
            let recherche = texte("search");
            (!recherche.is_empty()).then(|| EventType {
                nom: nom.to_string(),
                recherche,
                description: texte("description"),
                priorite: texte("priority").parse().unwrap_or(1),
                couleur: texte("color"),
            })
        })
        .collect()
}

/// Extraction d'une stanza de `props.conf` ou de `transforms.conf`.
#[derive(Debug, Clone, PartialEq)]
pub struct Extraction {
    pub regex: String,
    /// Champ lu, `_raw` par defaut.
    pub source: String,
    /// `FORMAT` d'une transformation : `nom::$1`, ou `$1::$2`.
    pub format: Vec<(String, String)>,
    /// `DELIMS` et `FIELDS` d'une transformation, a la place de la regex.
    pub delims: Vec<String>,
    pub champs: Vec<String>,
    /// `MV_ADD` : garde toutes les valeurs.
    pub multiple: bool,
    /// `CLEAN_KEYS = false` : garde les noms lus tels quels.
    pub noms_bruts: bool,
}

/// Regles d'une stanza de `props.conf`.
#[derive(Debug, Clone, Default)]
pub struct Regles {
    /// EXTRACT-* puis REPORT-*.
    pub extractions: Vec<Extraction>,
    pub kv_mode: Option<String>,
    /// FIELDALIAS-* : (source, alias, vrai si l'alias ne remplace rien).
    pub alias: Vec<(String, String, bool)>,
    /// EVAL-<champ>
    pub calculs: Vec<(String, String)>,
    /// LOOKUP-* : arguments de la commande `lookup`.
    pub lookups: Vec<String>,
}

/// Regles de recherche de `props.conf`, par stanza : `[<sourcetype>]`,
/// `[host::<motif>]` ou `[source::<motif>]`.
#[derive(Debug, Clone, Default)]
pub struct Props(pub Vec<(String, Regles)>);

/// Separe les mots, en gardant les textes entre guillemets.
fn mots(s: &str) -> Vec<String> {
    crate::langage::mots(s)
        .iter()
        .map(|m| crate::langage::nu(m))
        .collect()
}

fn lire_transform(conf: &ConfFile, nom: &str) -> Option<Extraction> {
    let v = |cle: &str| conf.valeur(nom, cle).unwrap_or_default();
    let regex = v("REGEX").to_string();
    let delims = mots(v("DELIMS"));
    if regex.is_empty() && delims.is_empty() {
        tracing::warn!("transforms.conf : [{nom}] absente, ou sans REGEX ni DELIMS");
        return None;
    }
    Some(Extraction {
        regex,
        source: match v("SOURCE_KEY") {
            "" => "_raw".into(),
            s => s.to_string(),
        },
        format: v("FORMAT")
            .split_whitespace()
            .filter_map(|p| p.split_once("::"))
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        delims,
        champs: mots(v("FIELDS")),
        multiple: booleen(v("MV_ADD")),
        noms_bruts: conf.valeur(nom, "CLEAN_KEYS").is_some_and(|v| !booleen(v)),
    })
}

impl Regles {
    fn lire(props: &ConfFile, transforms: &ConfFile, stanza: &str) -> Regles {
        let mut r = Regles::default();
        let mut reports = Vec::new();
        for (cle, valeur) in props.cles(stanza) {
            if cle == "KV_MODE" {
                r.kv_mode = Some(valeur.to_lowercase());
            } else if cle.starts_with("EXTRACT-") {
                let (regex, source) = match valeur.rsplit_once(" in ") {
                    Some((x, c)) if c.trim().chars().all(|c| c.is_alphanumeric() || c == '_') => {
                        (x.trim(), c.trim())
                    }
                    _ => (valeur, "_raw"),
                };
                r.extractions.push(Extraction {
                    regex: regex.to_string(),
                    source: source.to_string(),
                    format: Vec::new(),
                    delims: Vec::new(),
                    champs: Vec::new(),
                    multiple: false,
                    noms_bruts: false,
                });
            } else if cle.starts_with("REPORT-") {
                reports.extend(
                    valeur
                        .split(',')
                        .filter_map(|n| lire_transform(transforms, n.trim())),
                );
            } else if cle.starts_with("FIELDALIAS-") {
                for t in mots(valeur).chunks(3) {
                    if let [de, mot, vers] = t {
                        r.alias
                            .push((de.clone(), vers.clone(), mot.eq_ignore_ascii_case("asnew")));
                    }
                }
            } else if let Some(champ) = cle.strip_prefix("EVAL-") {
                r.calculs.push((champ.to_string(), valeur.to_string()));
            } else if cle.starts_with("LOOKUP-") {
                r.lookups.push(lookup(transforms, valeur));
            }
        }
        r.extractions.extend(reports);
        r
    }

    fn est_vide(&self) -> bool {
        self.extractions.is_empty()
            && self.kv_mode.is_none()
            && self.alias.is_empty()
            && self.calculs.is_empty()
            && self.lookups.is_empty()
    }
}

/// Une definition de `transforms.conf` renvoie a son fichier.
fn lookup(transforms: &ConfFile, valeur: &str) -> String {
    let (nom, reste) = valeur.split_once(' ').unwrap_or((valeur, ""));
    let fichier = transforms.valeur(nom, "filename").unwrap_or(nom);
    format!("{fichier} {reste}")
}

impl Props {
    pub fn lire(props: &ConfFile, transforms: &ConfFile) -> Props {
        Props(
            props
                .noms()
                .map(|n| (n.to_string(), Regles::lire(props, transforms, n)))
                .filter(|(_, r)| !r.est_vide())
                .collect(),
        )
    }

    /// Regles d'un evenement, de la moins a la plus prioritaire :
    /// sourcetype, puis host, puis source.
    pub fn pour(&self, sourcetype: &str, host: &str, source: &str) -> Vec<&Regles> {
        let mut l: Vec<(u8, &Regles)> = self
            .0
            .iter()
            .filter_map(|(n, r)| {
                let rang = if let Some(m) = n.strip_prefix("host::") {
                    crate::joker::suit_joker(host, m).then_some(1)
                } else if let Some(m) = n.strip_prefix("source::") {
                    chemin(m, source).then_some(2)
                } else {
                    (n == sourcetype).then_some(0)
                };
                Some((rang?, r))
            })
            .collect();
        l.sort_by_key(|(rang, _)| *rang);
        l.into_iter().map(|(_, r)| r).collect()
    }
}

/// Motif de chemin : `...` traverse les repertoires, `*` non.
pub fn chemin(motif: &str, source: &str) -> bool {
    let expr = regex::escape(motif)
        .replace("\\.\\.\\.", ".*")
        .replace("\\*", r"[^/\\]*");
    regex::Regex::new(&format!("^{expr}$")).is_ok_and(|r| r.is_match(source))
}

/// Une stanza de `.conf`, par cle.
pub type Cles = BTreeMap<String, String>;

/// Tout ce que le search head sait des donnees.
#[derive(Debug, Clone, Default)]
pub struct Connaissances {
    pub modeles: Modeles,
    pub tags: Tags,
    pub eventtypes: Vec<EventType>,
    pub props: Props,
    /// Stanzas de `macros.conf`.
    pub macros: BTreeMap<String, Cles>,
    /// Change avec tout ce qui donne ses champs a un evenement.
    pub empreinte: u64,
    /// Les textes dont tout ceci est lu.
    pub sources: Arc<Sources>,
}

/// Configuration fusionnee des connaissances, telle qu'un search head l'envoie
/// a ses indexeurs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sources {
    /// Stanzas de chaque `.conf`.
    confs: BTreeMap<String, BTreeMap<String, Cles>>,
    /// Data models, en JSON.
    pub modeles: BTreeMap<String, String>,
    apps_des_modeles: BTreeMap<String, String>,
}

impl Sources {
    fn conf(&self, nom: &str) -> ConfFile {
        ConfFile {
            stanzas: self.confs.get(nom).cloned().unwrap_or_default(),
        }
    }
}

impl Connaissances {
    pub fn lire(arbre: &crate::config::ConfTree) -> Connaissances {
        let lire = |nom: &str| (nom.to_string(), arbre.merged(nom).stanzas);
        Connaissances::des_sources(Sources {
            confs: [
                "transforms.conf",
                "datamodels.conf",
                "tags.conf",
                "eventtypes.conf",
                "props.conf",
                "macros.conf",
            ]
            .map(lire)
            .into(),
            modeles: arbre.modeles.clone(),
            apps_des_modeles: arbre.apps_des_modeles.clone(),
        })
    }

    pub fn des_sources(s: Sources) -> Connaissances {
        let transforms = s.conf("transforms.conf");
        let mut c = Connaissances {
            modeles: Modeles::charger(&s.modeles, &s.conf("datamodels.conf")),
            tags: Tags::lire(&s.conf("tags.conf")),
            eventtypes: lire_eventtypes(&s.conf("eventtypes.conf")),
            props: Props::lire(&s.conf("props.conf"), &transforms),
            macros: s.conf("macros.conf").stanzas,
            empreinte: 0,
            sources: Arc::default(),
        };
        for (nom, app) in &s.apps_des_modeles {
            if let Some(m) = c.modeles.0.get_mut(nom) {
                m.app = app.clone();
            }
        }
        let champs = format!("{:?}{:?}{:?}", c.tags, c.eventtypes, c.props);
        c.empreinte = crate::cluster::hash64(champs.as_bytes());
        c.sources = Arc::new(s);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_conf;

    #[test]
    fn les_tags_suivent_le_format_de_splunk() {
        let t = Tags::lire(&parse_conf(
            "[sourcetype=compat%3Akv]\nkv = enabled\nvieux = disabled\n[host=web-01]\nprod = enabled\nfacade = enabled\n",
        ));
        assert_eq!(t.de("sourcetype", "compat:kv").collect::<Vec<_>>(), ["kv"]);
        assert_eq!(t.de("host", "web-01").count(), 2);
        assert_eq!(t.de("host", "WEB-01").count(), 0);
        assert_eq!(decoder("100%"), "100%");
    }

    #[test]
    fn un_eventtype_inactif_est_ignore() {
        let l = lire_eventtypes(&parse_conf(
            "[achat]\nsearch = action=buy\npriority = 3\n[vieux]\nsearch = x\ndisabled = 1\n[vide]\n",
        ));
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].nom.as_str(), l[0].priorite), ("achat", 3));
    }

    #[test]
    fn les_regles_se_choisissent_par_sourcetype_host_et_source() {
        let p = Props::lire(
            &parse_conf(
                "[web]\nEXTRACT-a = (?<x>\\d+) in uri\nREPORT-b = paires\nFIELDALIAS-c = a AS b c ASNEW \"d e\"\nTRUNCATE = 10\n[host::db*]\nKV_MODE = none\n[source::/var/.../*.log]\nEVAL-y = x+1\n[neutre]\nTRUNCATE = 5\n",
            ),
            &parse_conf("[paires]\nREGEX = (\\w+)=(\\w+)\nFORMAT = $1::$2\n"),
        );
        assert_eq!(p.0.len(), 3);
        let r = p.pour("web", "db1", "/var/log/a/b.log");
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].extractions[0].source, "uri");
        assert_eq!(r[0].extractions[1].format, [("$1".into(), "$2".into())]);
        assert_eq!(r[0].alias[1], ("c".into(), "d e".into(), true));
        assert_eq!(r[2].calculs, [("y".to_string(), "x+1".to_string())]);
        assert!(p.pour("web", "a", "/var/log").len() == 1);
    }
}
