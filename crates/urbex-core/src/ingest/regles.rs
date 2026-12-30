//! Regles d'indexation d'une stanza de `props.conf` : separation des lignes,
//! fusion en evenements, date, `SEDCMD-`, jeu de caracteres.

use super::structure::Structure;
use super::transforms::Transform;
use crate::config::{booleen, ConfFile};
use crate::time::{self, Fuseau, Reglages, Trouve};
use fancy_regex::Regex;
use std::collections::BTreeMap;

/// `DATETIME_CONFIG`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Heure {
    /// Lue dans le texte.
    Texte,
    /// `CURRENT` : heure de reception.
    Courante,
    /// `NONE` : date du fichier.
    Fichier,
}

/// Regles d'indexation d'un evenement.
#[derive(Debug, Clone)]
pub struct Regles {
    /// `None` : le separateur par defaut, `([\r\n]+)`.
    line_breaker: Option<Regex>,
    pub(super) fusionner: bool,
    break_only_before: Option<Regex>,
    break_only_before_date: bool,
    must_break_after: Option<Regex>,
    must_not_break_after: Option<Regex>,
    pub(super) max_events: usize,
    truncate: usize,
    pub(super) heure: Heure,
    time_prefix: Option<Regex>,
    time_format: Option<String>,
    lookahead: usize,
    reglages: Reglages,
    /// `TZ` est regle : il l'emporte sur le fuseau de l'emetteur.
    fuseau_fixe: bool,
    pub(super) sed: Vec<Sed>,
    /// Transformations, par classe.
    pub(super) transforms: Vec<Vec<Transform>>,
    pub(super) structure: Option<Structure>,
    charset: Charset,
    binaires: bool,
}

pub(super) fn expression(v: Option<&str>) -> Option<Regex> {
    let v = v.map(str::trim).filter(|v| !v.is_empty())?;
    Regex::new(v)
        .map_err(|e| tracing::warn!("expression ignoree dans props.conf : {v} ({e})"))
        .ok()
}

pub(super) fn trouve(r: &Regex, texte: &str) -> bool {
    r.is_match(texte).unwrap_or(false)
}

/// Le plus grand debut de `texte` d'au plus `n` octets.
pub(super) fn debut(texte: &str, n: usize) -> &str {
    let mut fin = n.min(texte.len());
    while !texte.is_char_boundary(fin) {
        fin -= 1;
    }
    &texte[..fin]
}

impl Regles {
    /// Les dates sans fuseau sont a l'heure de l'emetteur.
    pub(super) fn a_l_heure_de(mut self, f: Option<Fuseau>) -> Regles {
        if let Some(f) = f.filter(|_| !self.fuseau_fixe) {
            self.reglages.fuseau = f;
        }
        self
    }

    pub(super) fn lire(cles: &BTreeMap<&str, &str>, transforms: &ConfFile) -> Regles {
        let v = |c: &str| cles.get(c).map(|v| v.trim()).filter(|v| !v.is_empty());
        let nombre = |c: &str, defaut: i64| v(c).and_then(|v| v.parse().ok()).unwrap_or(defaut);
        let borne = |c: &str, defaut: i64| match nombre(c, defaut) {
            ..=0 => usize::MAX,
            n => n as usize,
        };
        let oui = |c: &str| v(c).is_none_or(booleen);
        let fuseau = |tz: &str| {
            let f = Fuseau::lire(tz);
            if f.is_none() {
                tracing::warn!("props.conf : fuseau {tz} inconnu, ignore");
            }
            f
        };
        let classe = |c: &str, prefixe: &str| {
            c.strip_prefix(prefixe)
                .is_some_and(|r| r.is_empty() || r.starts_with('-'))
        };
        let classes = ["TRANSFORMS", "RULESET"].iter().flat_map(|prefixe| {
            cles.iter()
                .filter(|(c, _)| classe(c, prefixe))
                .map(|(_, v)| Transform::classe(transforms, v))
        });
        let tz = v("TZ").and_then(fuseau);
        Regles {
            fuseau_fixe: tz.is_some(),
            line_breaker: expression(v("LINE_BREAKER").filter(|v| *v != r"([\r\n]+)")).filter(
                |r| {
                    let groupe = r.captures_len() > 1;
                    if !groupe {
                        tracing::warn!("props.conf : LINE_BREAKER sans groupe, ignore : {r}");
                    }
                    groupe
                },
            ),
            fusionner: oui("SHOULD_LINEMERGE"),
            break_only_before: expression(v("BREAK_ONLY_BEFORE")),
            break_only_before_date: oui("BREAK_ONLY_BEFORE_DATE"),
            must_break_after: expression(v("MUST_BREAK_AFTER")),
            must_not_break_after: expression(v("MUST_NOT_BREAK_AFTER")),
            max_events: borne("MAX_EVENTS", 256),
            truncate: borne("TRUNCATE", 10_000),
            heure: match v("DATETIME_CONFIG").map(str::to_uppercase).as_deref() {
                Some("CURRENT") => Heure::Courante,
                Some("NONE") => Heure::Fichier,
                _ => Heure::Texte,
            },
            time_prefix: expression(v("TIME_PREFIX")),
            time_format: v("TIME_FORMAT").map(time::format),
            lookahead: borne("MAX_TIMESTAMP_LOOKAHEAD", 128),
            reglages: Reglages {
                fuseau: tz.unwrap_or_else(time::fuseau_du_serveur),
                alias: v("TZ_ALIAS")
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(|p| p.split_once('='))
                    .filter_map(|(n, tz)| Some((n.trim().to_string(), fuseau(tz.trim())?)))
                    .collect(),
                jours_avant: nombre("MAX_DAYS_AGO", 2000),
                jours_apres: nombre("MAX_DAYS_HENCE", 2),
            },
            sed: cles
                .iter()
                .filter(|(c, _)| c.starts_with("SEDCMD-"))
                .flat_map(|(c, v)| {
                    Sed::lire(v).unwrap_or_else(|| {
                        tracing::warn!("props.conf : {c} ignore : {v}");
                        Vec::new()
                    })
                })
                .collect(),
            transforms: classes.collect(),
            structure: Structure::lire(&v),
            charset: Charset::lire(v("CHARSET").unwrap_or_default()),
            binaires: v("NO_BINARY_CHECK").is_some_and(booleen),
        }
    }

    /// Separateurs d'un texte : le premier groupe de LINE_BREAKER qui
    /// participe, le reste du motif appartient aux evenements.
    fn separateurs<'a>(&'a self, texte: &'a str) -> Box<dyn Iterator<Item = (usize, usize)> + 'a> {
        if let Some(r) = &self.line_breaker {
            return Box::new(r.captures_iter(texte).flatten().map(|c| {
                let groupe = c.iter().skip(1).flatten().next();
                let debut = c.get(0).map_or(0, |m| m.start());
                groupe.map_or((debut, debut), |m| (m.start(), m.end()))
            }));
        }
        let b = texte.as_bytes();
        let mut i = 0;
        Box::new(std::iter::from_fn(move || {
            let fin = |c: &u8| matches!(c, b'\r' | b'\n');
            let debut = i + b[i..].iter().position(fin)?;
            i = debut + b[debut..].iter().take_while(|c| fin(c)).count();
            Some((debut, i))
        }))
    }

    /// Lignes d'un texte, sans les vides.
    pub(super) fn lignes<'a>(&'a self, texte: &'a str) -> impl Iterator<Item = &'a str> {
        let mut de = 0;
        self.separateurs(texte)
            .chain(std::iter::once((texte.len(), texte.len())))
            .filter_map(move |(debut, fin)| {
                let l = texte.get(de..debut).unwrap_or_default();
                de = fin;
                (!l.is_empty()).then_some(l)
            })
    }

    pub(super) fn tronquer<'a>(&self, texte: &'a str) -> &'a str {
        debut(texte, self.truncate)
    }

    /// Cherche la date d'un texte, selon TIME_PREFIX et TIME_FORMAT.
    pub(super) fn date(&self, texte: &str, reference: i64, precedent: Option<i64>) -> Trouve {
        if self.heure != Heure::Texte {
            return Trouve::Rien;
        }
        let de = match &self.time_prefix {
            Some(r) => match r.find(texte) {
                Ok(Some(m)) => m.end(),
                _ => return Trouve::Rien,
            },
            None => 0,
        };
        time::extraire(
            debut(&texte[de..], self.lookahead),
            self.time_format.as_deref(),
            &self.reglages,
            reference,
            precedent,
        )
    }

    /// Date en temps universel, quel que soit `TZ` (journaux W3C).
    pub(super) fn date_universelle(texte: &str, reference: i64) -> Trouve {
        time::extraire(texte, None, &Reglages::default(), reference, None)
    }

    /// La ligne commence-t-elle un evenement ? `seule` : la source n'a pas de
    /// date, chaque ligne en est un.
    pub(super) fn coupe_avant(&self, ligne: &str, seule: bool, date: impl Fn() -> Trouve) -> bool {
        if let Some(r) = &self.break_only_before {
            return trouve(r, ligne);
        }
        if seule || !self.break_only_before_date {
            return true;
        }
        match self.heure {
            Heure::Texte => matches!(date(), Trouve::Date(_) | Trouve::HorsLimites(_)),
            Heure::Courante => true,
            Heure::Fichier => false,
        }
    }

    pub(super) fn coupe_apres(&self, ligne: &str) -> bool {
        self.must_break_after
            .as_ref()
            .is_some_and(|r| trouve(r, ligne))
    }

    pub(super) fn retient_apres(&self, ligne: &str) -> bool {
        let r = self.must_not_break_after.as_ref();
        r.is_some_and(|r| trouve(r, ligne))
    }

    /// Ou couper des octets lus au fil de l'eau sans separer un evenement :
    /// fin du texte a envoyer, et octets consommes. `reste` : la suite est
    /// deja la, un evenement inacheve peut l'attendre.
    pub fn coupe(&self, octets: &[u8], reste: bool) -> Option<(usize, usize)> {
        let fin = self.charset.derniere_ligne(octets).map(|n| (n, n));
        // Une fin de lecture peut couper un caractere.
        let texte = match std::str::from_utf8(octets) {
            Ok(t) => t,
            Err(e) if e.error_len().is_none() => {
                std::str::from_utf8(&octets[..e.valid_up_to()]).unwrap_or_default()
            }
            Err(_) => return fin,
        };
        if let Some(s) = &self.structure {
            return s.coupe(texte).map(|n| (n, n)).filter(|(n, _)| *n > 0);
        }
        if self.line_breaker.is_none() && !self.fusionner {
            return fin;
        }
        let separateurs: Vec<_> = self
            .separateurs(texte)
            .filter(|(debut, fin)| *debut > 0 && *fin < texte.len())
            .collect();
        let maintenant = time::now_millis();
        let mut fin_ligne = texte.len();
        for (n, (a, b)) in separateurs.iter().rev().enumerate() {
            let ligne = &texte[*b..fin_ligne];
            let date = || self.date(ligne, maintenant, None);
            if !self.fusionner || self.coupe_avant(ligne, false, date) || n > self.max_events {
                return Some((*a, *b));
            }
            fin_ligne = *a;
        }
        if reste {
            None
        } else {
            fin
        }
    }

    /// Un fichier binaire n'est pas indexe, sauf `NO_BINARY_CHECK`.
    pub fn binaire(&self, debut: &[u8]) -> bool {
        !self.binaires && !matches!(self.charset, Charset::Utf16 { .. }) && debut.contains(&0)
    }

    /// Texte d'octets selon `CHARSET`. `debut` : ils commencent le fichier.
    pub fn decoder(&self, octets: &[u8], debut: bool) -> String {
        self.charset.decoder(octets, debut)
    }

    /// Debut d'un fichier a repeter devant chacun de ses morceaux : les noms
    /// de ses colonnes.
    pub fn entete(&self, debut: &str) -> Option<String> {
        let n = self.structure.as_ref()?.entete(debut)?;
        Some(debut[..n].to_string())
    }
}

/// `CHARSET`.
#[derive(Debug, Clone, Copy)]
enum Charset {
    Utf8,
    /// Chaque octet est le caractere de meme rang.
    Latin1,
    Utf16 {
        gros: bool,
    },
    Autre(&'static encoding_rs::Encoding),
}

impl Charset {
    fn lire(nom: &str) -> Charset {
        let normal = nom.to_ascii_uppercase().replace('_', "-");
        match normal.as_str() {
            "" | "UTF-8" | "UTF8" | "AUTO" | "ASCII" | "US-ASCII" => Charset::Utf8,
            "ISO-8859-1" | "LATIN1" | "LATIN-1" => Charset::Latin1,
            "UTF-16" | "UTF-16LE" | "UCS-2LE" => Charset::Utf16 { gros: false },
            "UTF-16BE" | "UCS-2BE" => Charset::Utf16 { gros: true },
            n => match encoding_rs::Encoding::for_label(n.as_bytes()) {
                Some(e) => Charset::Autre(e),
                None => {
                    tracing::warn!("props.conf : CHARSET {nom} inconnu, UTF-8 est suppose");
                    Charset::Utf8
                }
            },
        }
    }

    fn decoder(self, octets: &[u8], debut: bool) -> String {
        match self {
            Charset::Utf8 => {
                let bom = octets.strip_prefix(b"\xEF\xBB\xBF").filter(|_| debut);
                texte_utf8(bom.unwrap_or(octets))
            }
            Charset::Latin1 => octets.iter().map(|b| char::from(*b)).collect(),
            Charset::Utf16 { gros } => {
                let (gros, octets) = match octets {
                    [0xFF, 0xFE, r @ ..] if debut => (false, r),
                    [0xFE, 0xFF, r @ ..] if debut => (true, r),
                    o => (gros, o),
                };
                let e = if gros {
                    encoding_rs::UTF_16BE
                } else {
                    encoding_rs::UTF_16LE
                };
                e.decode_without_bom_handling(octets).0.into_owned()
            }
            Charset::Autre(e) => e.decode_without_bom_handling(octets).0.into_owned(),
        }
    }

    /// Octets jusqu'a la derniere fin de ligne comprise.
    fn derniere_ligne(self, octets: &[u8]) -> Option<usize> {
        let Charset::Utf16 { gros } = self else {
            return octets.iter().rposition(|b| *b == b'\n').map(|i| i + 1);
        };
        let saut: [u8; 2] = if gros { [0, b'\n'] } else { [b'\n', 0] };
        let i = octets.as_chunks::<2>().0.iter().rposition(|p| *p == saut)?;
        Some(i * 2 + 2)
    }
}

/// Texte UTF-8 ; un octet invalide ou nul s'ecrit `\xE9`, comme Splunk.
pub fn texte_utf8(octets: &[u8]) -> String {
    let mut out = String::with_capacity(octets.len());
    for m in octets.utf8_chunks() {
        out += m.valid();
        for b in m.invalid() {
            out += &format!("\\x{b:02X}");
        }
    }
    if out.contains('\0') {
        out = out.replace('\0', "\\x00");
    }
    out
}

/// Une commande d'un `SEDCMD-`.
#[derive(Debug, Clone)]
pub(super) enum Sed {
    /// `s/motif/remplacement/` ; toutes les occurrences, ou la n-ieme.
    Remplacer {
        motif: Regex,
        par: Vec<Morceau>,
        rang: Option<usize>,
    },
    /// `y/abc/xyz/`
    Echanger(Vec<(char, char)>),
}

/// Un morceau de remplacement.
#[derive(Debug, Clone)]
pub(super) enum Morceau {
    Texte(String),
    Groupe(usize),
}

impl Sed {
    /// Commandes separees par des blancs ; `None` si une seule est invalide.
    fn lire(script: &str) -> Option<Vec<Sed>> {
        let mut out = Vec::new();
        let mut r = script.trim();
        while !r.is_empty() {
            let mut it = r.char_indices();
            let commande = it.next()?.1;
            let sep = it.next()?.1;
            let mut parts = vec![String::new()];
            let mut fin = None;
            while let Some((i, c)) = it.next() {
                let part = parts.last_mut()?;
                if c == '\\' {
                    let (_, suivant) = it.next()?;
                    if suivant != sep {
                        part.push('\\');
                    }
                    part.push(suivant);
                } else if c == sep {
                    if parts.len() == 2 {
                        fin = Some(i + c.len_utf8());
                        break;
                    }
                    parts.push(String::new());
                } else {
                    part.push(c);
                }
            }
            let suite = &r[fin?..];
            let n = suite.find(char::is_whitespace).unwrap_or(suite.len());
            let (options, reste) = suite.split_at(n);
            r = reste.trim_start();
            out.push(match commande {
                's' => Sed::Remplacer {
                    motif: Regex::new(&parts[0]).ok()?,
                    par: Sed::remplacement(&parts[1]),
                    rang: match options {
                        "g" => None,
                        "" => Some(1),
                        n => Some(n.parse().ok()?),
                    },
                },
                'y' if parts[0].chars().count() == parts[1].chars().count() => {
                    Sed::Echanger(parts[0].chars().zip(parts[1].chars()).collect())
                }
                _ => return None,
            });
        }
        Some(out)
    }

    fn remplacement(s: &str) -> Vec<Morceau> {
        let mut out = Vec::new();
        let mut texte = String::new();
        let mut it = s.chars();
        while let Some(c) = it.next() {
            let groupe = match c {
                '&' => 0,
                '\\' => match it.next() {
                    Some(d) if d.is_ascii_digit() => d as usize - '0' as usize,
                    Some('n') => {
                        texte.push('\n');
                        continue;
                    }
                    Some('t') => {
                        texte.push('\t');
                        continue;
                    }
                    x => {
                        texte.push(x.unwrap_or('\\'));
                        continue;
                    }
                },
                c => {
                    texte.push(c);
                    continue;
                }
            };
            out.push(Morceau::Texte(std::mem::take(&mut texte)));
            out.push(Morceau::Groupe(groupe));
        }
        out.push(Morceau::Texte(texte));
        out
    }

    pub(super) fn appliquer(&self, texte: &str) -> String {
        match self {
            Sed::Echanger(l) => texte
                .chars()
                .map(|c| l.iter().find(|(a, _)| *a == c).map_or(c, |(_, b)| *b))
                .collect(),
            Sed::Remplacer { motif, par, rang } => {
                let (mut out, mut de) = (String::new(), 0);
                for (i, c) in motif.captures_iter(texte).flatten().enumerate() {
                    if rang.is_some_and(|n| n != i + 1) {
                        continue;
                    }
                    let Some(m) = c.get(0) else { continue };
                    out += &texte[de..m.start()];
                    for p in par {
                        out += match p {
                            Morceau::Texte(t) => t,
                            Morceau::Groupe(n) => c.get(*n).map_or("", |m| m.as_str()),
                        };
                    }
                    de = m.end();
                }
                out + &texte[de..]
            }
        }
    }
}
