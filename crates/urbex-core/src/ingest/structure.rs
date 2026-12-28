//! `INDEXED_EXTRACTIONS` : CSV, TSV, PSV, W3C et JSON. Leurs champs sont
//! extraits a l'indexation, et chaque enregistrement est un evenement.

use super::regles::{expression, trouve};
use fancy_regex::Regex;

#[derive(Debug, Clone)]
pub(super) struct Structure {
    genre: Genre,
    /// `TIMESTAMP_FIELDS`
    date: Vec<String>,
}

#[derive(Debug, Clone)]
enum Genre {
    Json,
    Colonnes(Box<Colonnes>),
}

#[derive(Debug, Clone)]
struct Colonnes {
    /// Separateur des valeurs, et celui des noms.
    separateur: Separateur,
    separateur_noms: Separateur,
    guillemet: char,
    /// `FIELD_NAMES` : pas de ligne d'en-tete.
    noms: Option<Vec<String>>,
    /// `HEADER_FIELD_LINE_NUMBER`
    ligne_noms: usize,
    preambule: Option<Regex>,
    /// `FIELD_HEADER_REGEX` : ce qui precede les noms.
    avant_noms: Option<Regex>,
    manquante: Option<Regex>,
    w3c: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Separateur {
    Un(char),
    /// Une suite de blancs.
    Blancs,
}

impl Separateur {
    fn lire(v: &str) -> Option<Separateur> {
        Some(match v.to_ascii_lowercase().as_str() {
            "tab" | "\\t" => Separateur::Un('\t'),
            "space" => Separateur::Un(' '),
            "whitespace" => Separateur::Blancs,
            _ => Separateur::Un(v.chars().next()?),
        })
    }

    fn est(self, c: char) -> bool {
        match self {
            Separateur::Un(s) => c == s,
            Separateur::Blancs => c.is_whitespace(),
        }
    }
}

/// Un enregistrement et ses champs.
pub(super) struct Enregistrement<'a> {
    pub texte: &'a str,
    pub champs: Vec<(String, String)>,
}

impl Structure {
    pub(super) fn lire<'a>(v: &impl Fn(&str) -> Option<&'a str>) -> Option<Structure> {
        let genre = v("INDEXED_EXTRACTIONS")?.to_ascii_lowercase();
        let defaut = match genre.as_str() {
            "csv" => ',',
            "tsv" => '\t',
            "psv" => '|',
            "w3c" => ' ',
            "json" => {
                return Some(Structure {
                    genre: Genre::Json,
                    date: liste(v("TIMESTAMP_FIELDS")),
                })
            }
            "none" => return None,
            _ => {
                tracing::warn!("props.conf : INDEXED_EXTRACTIONS = {genre} non pris en charge");
                return None;
            }
        };
        let separateur = v("FIELD_DELIMITER")
            .and_then(Separateur::lire)
            .unwrap_or(Separateur::Un(defaut));
        let w3c = genre == "w3c";
        Some(Structure {
            date: match v("TIMESTAMP_FIELDS") {
                None if w3c => vec!["date".into(), "time".into()],
                l => liste(l),
            },
            genre: Genre::Colonnes(Box::new(Colonnes {
                separateur,
                separateur_noms: v("HEADER_FIELD_DELIMITER")
                    .and_then(Separateur::lire)
                    .unwrap_or(separateur),
                guillemet: v("FIELD_QUOTE")
                    .and_then(|q| q.chars().next())
                    .unwrap_or('"'),
                noms: v("FIELD_NAMES").map(|n| {
                    let l = liste(Some(n));
                    l.iter().map(|n| nom(n)).collect()
                }),
                ligne_noms: v("HEADER_FIELD_LINE_NUMBER")
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0),
                preambule: expression(v("PREAMBLE_REGEX")),
                avant_noms: expression(v("FIELD_HEADER_REGEX")),
                manquante: expression(v("MISSING_VALUE_REGEX")),
                w3c,
            })),
        })
    }

    /// Enregistrements d'un texte.
    pub(super) fn enregistrements<'a>(&self, texte: &'a str) -> Vec<Enregistrement<'a>> {
        match &self.genre {
            Genre::Json => objets(texte)
                .0
                .into_iter()
                .map(|(a, b)| {
                    let texte = &texte[a..b];
                    let champs = crate::langage::J::lire(texte).map(|j| j.aplatir());
                    Enregistrement {
                        texte,
                        champs: champs.unwrap_or_default(),
                    }
                })
                .collect(),
            Genre::Colonnes(c) => c.enregistrements(texte),
        }
    }

    /// Texte de la date, s'il est dans des champs designes. Le booleen est
    /// vrai si elle est en temps universel.
    pub(super) fn date(&self, champs: &[(String, String)]) -> Option<(String, bool)> {
        let valeurs: Vec<&str> = self
            .date
            .iter()
            .filter_map(|n| champs.iter().find(|(c, _)| c == n))
            .map(|(_, v)| v.as_str())
            .collect();
        let w3c = matches!(&self.genre, Genre::Colonnes(c) if c.w3c);
        (!valeurs.is_empty()).then(|| (valeurs.join(" "), w3c))
    }

    /// Longueur du texte jusqu'a la fin du dernier enregistrement complet.
    pub(super) fn coupe(&self, texte: &str) -> Option<usize> {
        match &self.genre {
            Genre::Json => match objets(texte) {
                (_, Some(ouvert)) => Some(ouvert),
                _ => texte.rfind('\n').map(|i| i + 1),
            },
            Genre::Colonnes(c) => {
                let (debut, _, fin, entiere) = c.lignes(texte).last()?;
                Some(if entiere { fin } else { debut })
            }
        }
    }

    /// Longueur de l'en-tete d'un fichier, noms des colonnes compris.
    pub(super) fn entete(&self, texte: &str) -> Option<usize> {
        let Genre::Colonnes(c) = &self.genre else {
            return None;
        };
        if c.noms.is_some() {
            return None;
        }
        let mut etat = Etat::default();
        for (a, b, fin, _) in c.lignes(texte) {
            c.ligne(&texte[a..b], &mut etat);
            if etat.noms.is_some() {
                return Some(fin);
            }
        }
        None
    }
}

fn liste(v: Option<&str>) -> Vec<String> {
    v.unwrap_or_default()
        .split(',')
        .map(|n| n.trim().trim_matches('"').to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

/// Nom de champ d'une colonne : hors lettres et chiffres, `_`. Vide si la
/// colonne n'est pas gardee.
fn nom(n: &str) -> String {
    let n = n.trim();
    if !n.is_ascii() {
        return String::new();
    }
    let n: String = n
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    n.trim_matches('_').to_string()
}

#[derive(Default)]
struct Etat {
    /// Lignes vues.
    rang: usize,
    hors_preambule: bool,
    noms: Option<Vec<String>>,
}

/// Debut, fin, debut de la suivante, et vrai si la ligne est finie.
type Bornes = (usize, usize, usize, bool);

impl Colonnes {
    /// Un guillemet ne compte qu'au debut d'une valeur ; double, il reste
    /// dans la valeur deja ouverte.
    fn ouvre(&self, precedent: Option<char>) -> bool {
        precedent.is_none_or(|c| c == self.guillemet || self.separateur.est(c))
    }

    /// Lignes d'un texte ; une fin de ligne entre guillemets n'en est pas une.
    fn lignes<'a>(&'a self, texte: &'a str) -> impl Iterator<Item = Bornes> + 'a {
        let mut i = 0;
        std::iter::from_fn(move || {
            let debut = i;
            if debut >= texte.len() {
                return None;
            }
            let (mut dedans, mut avant) = (false, None);
            for (j, c) in texte[debut..].char_indices() {
                if c == self.guillemet && (dedans || self.ouvre(avant)) {
                    dedans = !dedans;
                }
                avant = Some(c);
                if c == '\n' && !dedans {
                    i = debut + j + 1;
                    let fin = texte[debut..i].trim_end_matches(['\r', '\n']).len();
                    return Some((debut, debut + fin, i, true));
                }
            }
            i = texte.len();
            Some((debut, texte.len(), i, false))
        })
    }

    fn valeurs(&self, ligne: &str, separateur: Separateur) -> Vec<String> {
        let est_sep = |c: char| separateur.est(c);
        let mut out = vec![String::new()];
        let (mut dedans, mut avant) = (false, None);
        let mut it = ligne.chars().peekable();
        while let Some(c) = it.next() {
            let precedent = avant.replace(c);
            if c == self.guillemet && (dedans || self.ouvre(precedent)) {
                if dedans && it.peek() == Some(&c) {
                    it.next();
                    out.last_mut().unwrap().push(c);
                } else {
                    dedans = !dedans;
                }
            } else if est_sep(c) && !dedans {
                while separateur == Separateur::Blancs && it.peek().is_some_and(|c| est_sep(*c)) {
                    it.next();
                }
                out.push(String::new());
            } else {
                out.last_mut().unwrap().push(c);
            }
        }
        out
    }

    /// Les champs d'une ligne, ou rien si elle fait partie de l'en-tete.
    fn ligne(&self, ligne: &str, etat: &mut Etat) -> Option<Vec<(String, String)>> {
        etat.rang += 1;
        if self.w3c && ligne.starts_with('#') {
            if let Some(n) = ligne.strip_prefix("#Fields:") {
                let n = self.valeurs(n.trim(), self.separateur_noms);
                etat.noms = Some(n.iter().map(|n| nom(n)).collect());
            }
            return None;
        }
        if !etat.hors_preambule {
            if self.preambule.as_ref().is_some_and(|r| trouve(r, ligne)) {
                return None;
            }
            etat.hors_preambule = true;
        }
        if ligne.is_empty() {
            return None;
        }
        let Some(noms) = self.noms.as_ref().or(etat.noms.as_ref()) else {
            if etat.rang < self.ligne_noms {
                return None;
            }
            let noms = match &self.avant_noms {
                Some(r) => match r.find(ligne) {
                    Ok(Some(m)) => &ligne[m.end()..],
                    _ => return None,
                },
                None => ligne,
            };
            let noms = self.valeurs(noms, self.separateur_noms);
            etat.noms = Some(noms.iter().map(|n| nom(n)).collect());
            return None;
        };
        let absente = |v: &str| {
            v.is_empty()
                || self.w3c && v == "-"
                || self.manquante.as_ref().is_some_and(|r| trouve(r, v))
        };
        let valeurs = self.valeurs(ligne, self.separateur).into_iter().enumerate();
        Some(
            valeurs
                .filter(|(_, v)| !absente(v))
                .filter_map(|(i, v)| match noms.get(i) {
                    Some(n) if n.is_empty() => None,
                    Some(n) => Some((n.clone(), v)),
                    None => Some((format!("EXTRA_FIELD_{}", i + 1), v)),
                })
                .collect(),
        )
    }

    fn enregistrements<'a>(&self, texte: &'a str) -> Vec<Enregistrement<'a>> {
        let mut etat = Etat::default();
        self.lignes(texte)
            .filter_map(|(a, b, _, _)| {
                let texte = &texte[a..b];
                let champs = self.ligne(texte, &mut etat)?;
                Some(Enregistrement { texte, champs })
            })
            .collect()
    }
}

/// Objets JSON d'un texte, l'un derriere l'autre ou dans un tableau, et debut
/// de celui qui n'est pas ferme. Une ligne qui n'en est pas un est gardee.
fn objets(texte: &str) -> (Vec<(usize, usize)>, Option<usize>) {
    let mut out = Vec::new();
    let b = texte.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']') {
            i += 1;
            continue;
        }
        if b[i] != b'{' {
            let fin = b[i..]
                .iter()
                .position(|c| *c == b'\n')
                .unwrap_or(b.len() - i);
            out.push((i, i + texte[i..i + fin].trim_end().len()));
            i += fin;
            continue;
        }
        let (mut ouverts, mut dedans, mut echap) = (0usize, false, false);
        let fin = b[i..].iter().position(|c| {
            match c {
                _ if echap => echap = false,
                b'\\' if dedans => echap = true,
                b'"' => dedans = !dedans,
                b'{' if !dedans => ouverts += 1,
                b'}' if !dedans => ouverts -= 1,
                _ => {}
            }
            ouverts == 0
        });
        let Some(fin) = fin else {
            // Rien ne le ferme : le texte est garde tel quel.
            out.push((i, i + texte[i..].trim_end().len()));
            return (out, Some(i));
        };
        out.push((i, i + fin + 1));
        i += fin + 1;
    }
    (out, None)
}
