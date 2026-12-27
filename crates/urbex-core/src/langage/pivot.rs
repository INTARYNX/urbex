//! Commande `pivot` : traduite, comme chez Splunk, en `stats`, `chart` ou
//! `timechart` sur les evenements d'un objet de data model.

use super::commandes::{formater, Format};
use super::{nu, recherche, Moteur, Tab};
use crate::datamodel::{vrai, Modele, Objet};
use anyhow::{anyhow, bail, Result};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;

const MAL_ECRIT: &str = "Could not parse pivot search. Search appears to be malformed.";
/// Marque de la ligne ou de la colonne de total, remplacee par `ALL`.
const TOTAL: &str = "~~~";
/// Separe les valeurs de plusieurs lignes ou colonnes reunies.
const ENTRE: &str = " ::: ";

fn erreur(ou: &str, texte: impl Display) -> anyhow::Error {
    anyhow!("Error in '{ou}': {texte}")
}

fn citer(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn cites<S: AsRef<str>>(l: &[S]) -> String {
    let l: Vec<String> = l.iter().map(|s| citer(s.as_ref())).collect();
    l.join(", ")
}

/// Decoupe sur les separateurs, hors guillemets et parentheses.
fn decouper(s: &str, separe: impl Fn(char) -> bool) -> Vec<String> {
    let (mut out, mut mot) = (Vec::new(), String::new());
    let (mut cite, mut echap, mut n) = (false, false, 0usize);
    for c in s.chars() {
        if !cite && n == 0 && separe(c) {
            out.push(std::mem::take(&mut mot));
            continue;
        }
        mot.push(c);
        match c {
            _ if echap => echap = false,
            '\\' => echap = true,
            '"' => cite = !cite,
            '(' if !cite => n += 1,
            ')' if !cite => n = n.saturating_sub(1),
            _ => {}
        }
    }
    out.push(mot);
    out.retain(|m| !m.trim().is_empty());
    out
}

struct Cellule {
    fonction: String,
    champ: String,
    label: Option<String>,
}

#[derive(Default)]
struct Coupe {
    champ: String,
    label: Option<String>,
    /// `start`, `end`, `max` et `size`.
    tranches: BTreeMap<String, String>,
    periode: String,
    vrai: Option<String>,
    faux: Option<String>,
}

struct Filtre {
    champ: String,
    op: String,
    valeurs: Vec<String>,
}

struct Limite {
    champ: String,
    haut: bool,
    nombre: String,
    mesure: Cellule,
}

/// Le texte de la commande, avant toute verification dans le modele.
#[derive(Default)]
struct Demande {
    cellules: Vec<Cellule>,
    lignes: Vec<Coupe>,
    colonnes: Vec<Coupe>,
    filtres: Vec<Filtre>,
    limites: Vec<Limite>,
    total_lignes: bool,
    total_colonnes: bool,
    nombre_colonnes: Option<i64>,
    sans_autres: bool,
    tri: Option<(i64, String)>,
}

/// `fonction(champ)` ; `champ` seul se compte.
fn lire_cellule(mot: &str) -> Cellule {
    let mot = nu(mot);
    let (fonction, champ) = match mot.strip_suffix(')').and_then(|m| m.split_once('(')) {
        Some((f, c)) => (f.trim().to_string(), nu(c.trim())),
        None => ("count".to_string(), mot),
    };
    Cellule {
        fonction,
        champ,
        label: None,
    }
}

impl Demande {
    fn lire(mots: &[String]) -> Option<Demande> {
        let mut d = Demande::default();
        let mut mots = mots.iter().peekable();
        while let Some(mot) = mots.next() {
            let mut suivant = || mots.next().map(|m| nu(m));
            let cle = mot.to_ascii_uppercase();
            match cle.as_str() {
                "SPLITROW" | "SPLITCOL" => {
                    let mut c = Coupe {
                        champ: suivant()?,
                        ..Default::default()
                    };
                    while let Some(m) = mots.peek() {
                        match m.to_ascii_uppercase().as_str() {
                            "AS" if cle == "SPLITCOL" => return None,
                            "RANGE" => {
                                mots.next();
                                while let Some((k, v)) = mots.peek().and_then(|m| m.split_once('='))
                                {
                                    if !["start", "end", "max", "size"].contains(&k) {
                                        break;
                                    }
                                    c.tranches.insert(k.to_string(), nu(v));
                                    mots.next();
                                }
                                continue;
                            }
                            "AS" | "PERIOD" | "TRUELABEL" | "FALSELABEL" => {}
                            _ => break,
                        }
                        let option = mots.next()?.to_ascii_uppercase();
                        let valeur = nu(mots.next()?);
                        match option.as_str() {
                            "AS" => c.label = Some(valeur),
                            "PERIOD" => c.periode = valeur,
                            "TRUELABEL" => c.vrai = Some(valeur),
                            _ => c.faux = Some(valeur),
                        }
                    }
                    if cle == "SPLITROW" {
                        d.lignes.push(c);
                    } else {
                        d.colonnes.push(c);
                    }
                }
                "FILTER" => {
                    let (champ, op) = (suivant()?, suivant()?);
                    let valeurs = match op.as_str() {
                        // Une autre casse est refusee plus loin.
                        o if ["isnull", "isnotnull"].contains(&o.to_ascii_lowercase().as_str()) => {
                            Vec::new()
                        }
                        "in" => {
                            let l = mots.next()?.strip_prefix('(')?.strip_suffix(')')?;
                            let l = decouper(l, |c| c == ',');
                            l.iter().map(|v| nu(v.trim())).collect()
                        }
                        _ => vec![suivant()?],
                    };
                    if op == "in" && valeurs.is_empty() {
                        return None;
                    }
                    d.filtres.push(Filtre { champ, op, valeurs });
                }
                "LIMIT" => {
                    let champ = suivant()?;
                    suivant().filter(|m| m.eq_ignore_ascii_case("BY"))?;
                    let haut = match suivant()?.to_ascii_uppercase().as_str() {
                        "TOP" => true,
                        "BOTTOM" => false,
                        _ => return None,
                    };
                    let nombre = suivant()?;
                    nombre.parse::<u64>().ok()?;
                    let mesure = lire_cellule(mots.next()?);
                    d.limites.push(Limite {
                        champ,
                        haut,
                        nombre,
                        mesure,
                    });
                }
                "ROWSUMMARY" | "COLSUMMARY" | "SHOWOTHER" => {
                    let oui = match suivant()?.to_ascii_lowercase().as_str() {
                        "1" | "t" | "true" => true,
                        "0" | "f" | "false" => false,
                        _ => return None,
                    };
                    match cle.as_str() {
                        "ROWSUMMARY" => d.total_lignes = oui,
                        "COLSUMMARY" => d.total_colonnes = oui,
                        _ => d.sans_autres = !oui,
                    }
                }
                "NUMCOLS" => d.nombre_colonnes = Some(suivant()?.parse().ok()?),
                "SORT" => {
                    let n = suivant()?.parse().ok()?;
                    d.tri = Some((n, suivant().unwrap_or_default()));
                }
                _ => {
                    let mut c = lire_cellule(mot);
                    if mots.next_if(|m| m.eq_ignore_ascii_case("AS")).is_some() {
                        c.label = Some(nu(mots.next()?));
                    }
                    d.cellules.push(c);
                }
            }
        }
        Some(d)
    }
}

/// Un champ de l'objet, tel que le pivot le voit.
#[derive(Clone)]
struct Attribut {
    nom: String,
    /// Nom dans les evenements : `Racine.Fils.champ`.
    complet: String,
    genre: String,
    label: String,
    cache: bool,
}

struct Attributs {
    objet: String,
    lignee: String,
    l: Vec<Attribut>,
}

impl Attributs {
    fn lire(m: &Modele, o: &Objet) -> Attributs {
        let j = m.objet_json(o);
        let liste = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
        let mut champs = liste(&j["fields"]);
        for c in liste(&j["calculations"]) {
            champs.extend(liste(&c["outputFields"]));
        }
        let mut l: Vec<Attribut> = champs
            .iter()
            .map(|c| {
                let texte = |cle: &str| c[cle].as_str().unwrap_or_default().to_string();
                let nom = texte("fieldName");
                Attribut {
                    complet: match texte("owner").as_str() {
                        "BaseEvent" => nom.clone(),
                        p => format!("{p}.{nom}"),
                    },
                    genre: texte("type"),
                    label: texte("displayName"),
                    cache: vrai(&c["hidden"]),
                    nom,
                }
            })
            .collect();
        let compte = |nom: String, complet: String, genre: &str| Attribut {
            complet,
            genre: genre.into(),
            label: nom.clone(),
            cache: false,
            nom,
        };
        for a in m.chaine(o) {
            l.push(compte(a.nom.clone(), a.lignee.clone(), "objectCount"));
        }
        for a in m.chaine(o) {
            for f in m.enfants(a) {
                for prefixe in ["is_", "is_not_"] {
                    let nom = format!("{prefixe}{}", f.nom);
                    let complet = format!("{}.{nom}", a.lignee);
                    l.push(compte(nom, complet, "childCount"));
                }
            }
        }
        Attributs {
            objet: o.nom.clone(),
            lignee: o.lignee.clone(),
            l,
        }
    }

    fn trouver(&self, ou: &str, nom: &str) -> Result<&Attribut> {
        let absent = || {
            erreur(
                ou,
                format!("The dataset '{}' has no field '{nom}'.", self.objet),
            )
        };
        self.l.iter().find(|a| a.nom == nom).ok_or_else(absent)
    }

    /// Verifie une fonction, et la traduit pour `stats`.
    fn mesure(&self, ou: &str, c: &Cellule) -> Result<(&Attribut, String)> {
        const TEXTES: &[&str] = &[
            "count", "dc", "list", "values", "first", "last", "earliest", "latest",
        ];
        const NOMBRES: &[&str] = &[
            "sum", "avg", "max", "min", "stdev", "median", "range", "duration",
        ];
        let f = c.fonction.as_str();
        if !TEXTES.contains(&f) && !NOMBRES.contains(&f) {
            return Err(erreur(ou, format!("Invalid stats function '{f}' in cell.")));
        }
        let a = self.trouver(ou, &c.champ)?;
        let permis = match a.genre.as_str() {
            "number" | "boolean" => true,
            "timestamp" => ["earliest", "latest", "duration"].contains(&f),
            "objectCount" | "childCount" => f == "count",
            _ => TEXTES.contains(&f),
        };
        if !permis {
            return Err(erreur(
                ou,
                format!("Cannot use '{f}' on field type '{}'.", a.genre),
            ));
        }
        let champ = citer(&a.complet);
        let calcul = match (a.genre.as_str(), f) {
            ("objectCount", _) if a.complet == self.lignee => "count".to_string(),
            ("childCount", _) => format!("sum({champ})"),
            (_, "duration") => format!("range({champ})"),
            _ => format!("{f}({champ})"),
        };
        Ok((a, calcul))
    }

    /// Le filtre, en langage de recherche.
    fn filtre(&self, f: &Filtre) -> Result<String> {
        let a = self.trouver("PivotUtil", &f.champ)?;
        let op = f.op.as_str();
        let valeur = f.valeurs.first().map_or("", String::as_str);
        let refus = || {
            erreur(
                "PivotUtil",
                format!("Cannot filter using '{op}' on field type '{}'.", a.genre),
            )
        };
        // Un compte d'objets n'est pas un champ des evenements.
        let champ = citer(match a.genre.as_str() {
            "childCount" => &a.nom,
            _ => &a.complet,
        });
        let compare = |op: &str, v: String| format!("{champ}{op}{}", citer(&v));
        let un_de = |l: Vec<String>| format!("({})", l.join(" OR "));
        Ok(match (a.genre.as_str(), op) {
            (_, "isNull") => format!("{champ}!=*"),
            (_, "isNotNull") => format!("{champ}=*"),
            ("timestamp", _) => return Err(refus()),
            ("boolean", "=") => {
                let formes = match valeur {
                    "true" | "t" | "1" => ["1", "t", "true"],
                    "false" | "f" | "0" => ["0", "f", "false"],
                    _ => return Err(refus()),
                };
                un_de(formes.map(|v| compare("=", v.into())).into())
            }
            ("boolean", _) => return Err(refus()),
            ("number", "=" | "!=" | "<" | "<=" | ">" | ">=") => compare(op, valeur.into()),
            (_, "is") => compare("=", valeur.into()),
            (_, "isNot") => compare("!=", valeur.into()),
            ("number", _) => return Err(refus()),
            (_, "contains") => compare("=", format!("*{valeur}*")),
            (_, "doesNotContain") => compare("!=", format!("*{valeur}*")),
            (_, "startsWith") => compare("=", format!("{valeur}*")),
            (_, "endsWith") => compare("=", format!("*{valeur}")),
            (_, "in") => un_de(f.valeurs.iter().map(|v| compare("=", v.clone())).collect()),
            _ => return Err(refus()),
        })
    }
}

/// Une coupe verifiee.
struct Axe<'a> {
    a: &'a Attribut,
    label: String,
    c: &'a Coupe,
}

impl<'a> Axe<'a> {
    fn lire(attributs: &'a Attributs, coupes: &'a [Coupe]) -> Result<Vec<Axe<'a>>> {
        let un = |c: &'a Coupe| {
            let a = attributs.trouver("PivotRowCol", &c.champ)?;
            if a.genre.ends_with("Count") {
                let texte = format!("Cannot split using field of type '{}'.", a.genre);
                return Err(erreur("PivotRowCol", texte));
            }
            let label = c.label.as_ref().unwrap_or(&a.label).clone();
            Ok(Axe { a, label, c })
        };
        coupes.iter().map(un).collect()
    }

    fn est_temps(&self) -> bool {
        self.a.complet == "_time"
    }

    /// `span=` d'un axe de temps ; vide si Splunk le choisit.
    fn pas(&self) -> &'static str {
        match self.c.periode.as_str() {
            "year" => " span=1year",
            "month" => " span=1mon",
            "day" => " span=1d",
            "hour" => " span=1h",
            "minute" => " span=1m",
            "second" => " span=1s",
            _ => "",
        }
    }

    /// Regroupe ou renomme les valeurs avant de compter.
    fn preparer(&self) -> String {
        let champ = citer(&self.a.complet);
        let t = &self.c.tranches;
        match self.a.genre.as_str() {
            "timestamp" if !self.pas().is_empty() => format!("| bucket _time{} ", self.pas()),
            "number" if t.contains_key("size") || t.contains_key("max") => {
                let options = [
                    ("size", "span"),
                    ("max", "bins"),
                    ("start", "start"),
                    ("end", "end"),
                ];
                let options = options
                    .iter()
                    .filter_map(|(k, n)| Some(format!(" {n}={}", t.get(*k)?)));
                format!("| bucket {champ}{} ", options.collect::<String>())
            }
            "boolean" => [("true", &self.c.vrai), ("false", &self.c.faux)]
                .iter()
                .filter_map(|(v, l)| {
                    let l = citer(l.as_deref()?);
                    Some(format!("| replace \"{v}\" with {l} in {champ} "))
                })
                .collect(),
            _ => String::new(),
        }
    }
}

/// `'a'." ::: ".'b'` : une seule valeur pour plusieurs axes.
fn reunir(axes: &[Axe]) -> String {
    let l: Vec<String> = axes.iter().map(|x| format!("'{}'", x.a.complet)).collect();
    l.join(&format!(".\"{ENTRE}\"."))
}

impl Moteur<'_> {
    /// `pivot <modele> <objet> <cellules et options>`.
    pub(super) fn pivot(&mut self, args: &str) -> Result<Tab> {
        self.pivoter(args).map_err(|e| {
            let s = e.to_string();
            // Les refus de `stats` et de ses voisines gardent leur texte.
            let propre = s == MAL_ECRIT
                || s.starts_with("Error in 'Pivot")
                || s.starts_with("Error in 'DataModelEvaluator'");
            if propre {
                erreur("PivotProcessor", s)
            } else {
                e
            }
        })
    }

    fn pivoter(&mut self, args: &str) -> Result<Tab> {
        let mots = decouper(args, |c| c.is_whitespace() || c == ',');
        let [modele, objet, suite @ ..] = &mots[..] else {
            bail!(MAL_ECRIT);
        };
        let mut d = Demande::lire(suite).ok_or_else(|| anyhow!(MAL_ECRIT))?;
        let modeles = self.modeles();
        let m = modeles.trouver(modele)?;
        let o = m.objet(objet).ok_or_else(|| {
            erreur(
                "PivotEvaluator",
                "Cannot use Pivot because no dataset is loaded.",
            )
        })?;
        if d.cellules.is_empty() {
            if d.lignes.is_empty() {
                let texte = "Must have non-empty cells or non-empty rows.";
                return Err(erreur("PivotReport", texte));
            }
            d.cellules.push(lire_cellule(&format!("count({})", o.nom)));
        }
        let attributs = Attributs::lire(m, o);
        let requetes = d.traduire(&attributs)?;
        let filtres = d.filtres.iter().map(|f| attributs.filtre(f));
        let filtres = filtres.collect::<Result<Vec<_>>>()?.join(" ");

        let limites = self.limites(m, o, &attributs, &d.limites)?;
        let mut tab = self.evenements_de_l_objet(m, o, false, false, &limites)?;
        if !filtres.is_empty() {
            let filtre = recherche::analyser(&filtres)?;
            tab.lignes.retain(|l| filtre.accepte(l));
        }
        // Un champ cache peut filtrer, mais ne se compte pas.
        let visibles = attributs.l.iter().filter(|a| !a.cache);
        let visibles: HashSet<&str> = visibles.map(|a| a.complet.as_str()).collect();
        for l in &mut tab.lignes {
            l.retain(|c, _| visibles.contains(c.as_str()));
        }

        if !requetes.preparation.is_empty() {
            tab = self.pipeline(&requetes.preparation, Some(tab))?;
        }
        if let Some(total) = &requetes.total {
            let ligne = self.pipeline(total, Some(tab.clone()))?;
            tab = self.pipeline(&requetes.calcul, Some(tab))?;
            self.ajouter(&mut tab, ligne);
        } else {
            tab = self.pipeline(&requetes.calcul, Some(tab))?;
        }
        self.pipeline(&requetes.presentation, Some(tab))
    }

    /// Les `LIMIT`, en filtre de la recherche racine. Comme chez Splunk, il
    /// s'applique avant les calculs du modele, et ignore les `FILTER`.
    fn limites(
        &mut self,
        m: &Modele,
        o: &Objet,
        attributs: &Attributs,
        limites: &[Limite],
    ) -> Result<String> {
        let mut out = String::new();
        for l in limites {
            let a = attributs.trouver("PivotUtil", &l.champ)?;
            let (_, calcul) = attributs.mesure("PivotUtil", &l.mesure)?;
            let sens = if l.haut { "-" } else { "" };
            let requete = format!(
                "| stats {calcul} as mesure by {champ} | sort limit={} {sens}mesure \
                 | fields - mesure | rename {champ} as {}",
                l.nombre,
                citer(&a.nom),
                champ = citer(&a.complet),
            );
            let tab = self.evenements_de_l_objet(m, o, false, true, "")?;
            let tab = self.pipeline(&requete, Some(tab))?;
            out += &format!(" {}", formater(&tab, &Format::default()));
        }
        Ok(out)
    }
}

/// La traduction d'un pivot, en morceaux de pipeline.
struct Requetes {
    preparation: String,
    calcul: String,
    /// Calcul de la ligne de total, sur les memes evenements.
    total: Option<String>,
    presentation: String,
}

impl Demande {
    fn traduire(&self, attributs: &Attributs) -> Result<Requetes> {
        let (mut calculs, mut labels, mut comptes, mut dates) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for c in &self.cellules {
            let (a, calcul) = attributs.mesure("PivotCell", c)?;
            let defaut = || format!("{}({})", c.fonction, c.champ);
            let label = c.label.clone().unwrap_or_else(defaut);
            let nom = citer(&label);
            calculs.push(format!("{calcul} as {nom}"));
            match c.fonction.as_str() {
                "count" | "dc" if a.genre != "childCount" => comptes.push(label.clone()),
                "earliest" | "latest" if a.genre == "timestamp" => {
                    dates.push(format!("{nom}=strftime('{label}',\"%FT%H:%M:%S.%3N%z\")"));
                }
                _ => {}
            }
            labels.push(label);
        }
        let calculs = calculs.join(" ");
        let lignes = Axe::lire(attributs, &self.lignes)?;
        let colonnes = Axe::lire(attributs, &self.colonnes)?;
        let tri = match &self.tri {
            Some((_, champ)) if champ.is_empty() => {
                return Err(erreur("PivotSortLimit", "Missing field name to sort by."))
            }
            Some((n, champ)) => {
                let a = attributs.trouver("PivotSortLimit", champ)?;
                format!(" | sort limit={n} {}", citer(&a.complet))
            }
            None => String::new(),
        };
        let noms: Vec<&str> = lignes.iter().map(|x| x.label.as_str()).collect();
        let noms_cites = cites(&noms);
        let totaux = format!("| replace *{TOTAL}* with *ALL* in {} ", noms_cites);
        let mut preparation: String = lignes.iter().chain(&colonnes).map(Axe::preparer).collect();
        let en_dates = if dates.is_empty() {
            String::new()
        } else {
            format!(" | eval {}", dates.join(", "))
        };
        let chronologique = lignes.len() == 1 && lignes[0].est_temps();
        // Un axe de temps seul est regroupe par `timechart`.
        if chronologique {
            preparation = colonnes.iter().map(Axe::preparer).collect();
            preparation += &format!("| eval {noms_cites}='_time' ");
        }

        if colonnes.is_empty() {
            let mut presentation = String::new();
            let par: Vec<&str> = lignes.iter().map(|x| x.a.complet.as_str()).collect();
            let calcul = if chronologique {
                format!("| timechart{} {calculs}{tri}", lignes[0].pas())
            } else {
                let by = if par.is_empty() { "" } else { " by " };
                let tri = if tri.is_empty() {
                    tri
                } else {
                    tri + " | fields - _span"
                };
                for x in &lignes {
                    let (de, a) = (citer(&x.a.complet), citer(&x.label));
                    presentation += &format!("| rename {de} as {a} ");
                }
                if !comptes.is_empty() {
                    presentation += &format!("| fillnull {} ", cites(&comptes));
                }
                format!("| stats {calculs}{by}{}{tri}", cites(&par))
            };
            let total = (self.total_lignes && !lignes.is_empty()).then(|| {
                presentation += &totaux;
                let l = par.iter().map(|c| format!("{}=\"{TOTAL}\"", citer(c)));
                let l = l.collect::<Vec<_>>().join(", ");
                format!("| stats {calculs} | eval {l}")
            });
            let tout: Vec<&str> = noms
                .into_iter()
                .chain(labels.iter().map(String::as_str))
                .collect();
            presentation += &format!("| fields + {}{en_dates}", cites(&tout));
            return Ok(Requetes {
                preparation,
                calcul,
                total,
                presentation,
            });
        }

        if colonnes.iter().any(Axe::est_temps) {
            preparation += "| eval _time=strftime(_time,\"%FT%T.%Q%:z\") ";
        }
        let colonne = colonnes.iter().map(|x| match x.est_temps() {
            true => "time",
            false => x.a.complet.as_str(),
        });
        let colonne = colonne.collect::<Vec<_>>().join(ENTRE);
        let ligne = match &noms[..] {
            [] => "newX".to_string(),
            noms => noms.join(ENTRE),
        };
        let (ligne_citee, colonne_citee) = (citer(&ligne), citer(&colonne));
        preparation += &format!("| eval {colonne_citee}={} ", reunir(&colonnes));
        if lignes.is_empty() {
            preparation += "| eval newX=\" \" ";
        } else if !chronologique {
            preparation += &format!("| eval {ligne_citee}={} ", reunir(&lignes));
        }
        if self.total_colonnes {
            preparation += &format!("| eval {colonne_citee}=mvappend('{colonne}',\"{TOTAL}\") ");
        }
        let limite = match self.nombre_colonnes {
            Some(n) if n >= 0 => format!(" limit={}", n + i64::from(self.total_colonnes)),
            _ => String::new(),
        };
        let nombre = colonnes.iter().any(|x| x.a.genre == "number");
        let autres = if self.sans_autres || nombre { "f" } else { "t" };
        let options = format!("{limite} useother={autres} format=$VAL$:::$AGG$");
        let tableau =
            |ligne: &str| format!("| chart{options} {calculs} by {ligne} {colonne_citee}{tri}");
        let calcul = if chronologique {
            let pas = lignes[0].pas();
            format!("| timechart{options}{pas} {calculs} by {colonne_citee}{tri}")
        } else {
            tableau(&ligne_citee)
        };
        let total = self.total_lignes.then(|| {
            let (nom, valeur) = match lignes.len() {
                0 => ("newX", String::new()),
                1 if chronologique => ("_time", TOTAL.to_string()),
                n => (ligne.as_str(), vec![TOTAL; n].join(ENTRE)),
            };
            let nom = citer(nom);
            format!("| eval {nom}=\"{valeur}\" {}", tableau(&nom))
        });

        let mut presentation = String::new();
        if self.total_colonnes {
            presentation += &format!("| rename \"*{TOTAL}*\" as \"*ALL*\" ");
        }
        if lignes.len() > 1 {
            presentation += &format!("| makemv {ligne_citee} delim=\"{ENTRE}\" ");
            for (i, nom) in noms.iter().enumerate() {
                presentation += &format!("| eval {}=mvindex('{ligne}',{i}) ", citer(nom));
            }
            presentation += &format!("| fields - {ligne_citee} ");
        }
        if lignes.is_empty() {
            presentation += "| fields - newX";
        } else {
            if self.total_lignes {
                presentation += &totaux;
            }
            // Splunk oublie ici le titre d'un axe de temps seul.
            let premieres = if chronologique { "_time" } else { &noms_cites };
            presentation += &format!("| fields + {premieres}, \"*\"");
            if self.total_colonnes {
                presentation += &match &labels[..] {
                    [_] => ", ALL".to_string(),
                    l => l
                        .iter()
                        .map(|l| format!(", {}", citer(&format!("ALL:::{l}"))))
                        .collect(),
                };
            }
        }
        presentation += &en_dates;
        Ok(Requetes {
            preparation,
            calcul,
            total,
            presentation,
        })
    }
}
