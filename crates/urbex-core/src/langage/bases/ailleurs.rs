//! `index=federated:<nom>` sur un autre Splunk, ou un autre urbex. Il parle la
//! meme langue : il execute lui-meme le debut de la recherche, avec ses propres
//! champs, eventtypes et tags, et urbex acheve. Son jugement fait foi.

use super::federe::{est_federee, federe_nomme, nommes, Lieu};
use super::MAX_LIGNES;
use crate::bases::splunk::{Client, Demande, Splunk};
use crate::langage::commandes::sur_erreur;
use crate::langage::flux::est_reductible;
use crate::langage::recherche::{Recherche, R};
use crate::langage::utiles::Noms;
use crate::langage::valeur::{Ligne, Val};
use crate::langage::{crochets, Moteur, Tab};
use crate::time::{fuseau_courant, now_millis};
use anyhow::{anyhow, Result};
use chrono::Datelike;
use std::sync::atomic::Ordering;

/// Champ que Splunk ajoute aux evenements venus d'ailleurs.
const FOURNISSEUR: &str = "splunk_federated_provider";

pub(in crate::langage) struct Ailleurs {
    pub source: Splunk,
    pub client: Client,
    /// Nom complet de l'index federe.
    pub index: String,
}

/// Un texte de recherche entre guillemets.
fn cite(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Un nom de champ : les guillemets n'y servent que s'il le faut.
fn nomme(s: &str) -> String {
    let simple = |c: char| c.is_ascii_alphanumeric() || "_.:{}@-".contains(c);
    match !s.is_empty() && s.chars().all(simple) {
        true => s.to_string(),
        false => cite(s),
    }
}

/// Une valeur comparee : entre guillemets, Splunk range un nombre comme un
/// texte, et `90` n'est plus inferieur a `500`.
fn nombre_ou_cite(s: &str) -> String {
    let chiffre = s
        .trim_start_matches('-')
        .starts_with(|c: char| c.is_ascii_digit());
    let simple = s.chars().all(|c| c.is_ascii_digit() || "-.".contains(c));
    match chiffre && simple {
        true => s.to_string(),
        false => cite(s),
    }
}

/// Une condition, ecrite comme dans une recherche. Un index nomme a ete choisi
/// ici : la-bas, seul l'index lu compte.
fn ecrire(r: &R, index: &str) -> String {
    let tous = |l: &[R], lien: &str| {
        let l: Vec<String> = l.iter().map(|r| ecrire(r, index)).collect();
        format!("({})", l.join(lien))
    };
    match r {
        R::Tout => "*".into(),
        R::Ou(l) if l.is_empty() => "(NOT *)".into(),
        R::Et(l) => {
            // Un `*` de trop prive Splunk de ses raccourcis.
            let mut l: Vec<String> = l.iter().map(|r| ecrire(r, index)).collect();
            l.retain(|c| c != "*");
            match l.len() {
                0 => "*".into(),
                1 => l.remove(0),
                _ => format!("({})", l.join(" ")),
            }
        }
        R::Ou(l) => tous(l, " OR "),
        R::Non(r) => format!("(NOT {})", ecrire(r, index)),
        R::Champ { nom, .. } | R::Exact { nom, .. } if nom == "index" => {
            let mut l = Ligne::new();
            l.insert("index".into(), Val::txt(index));
            match r.accepte(&l) {
                true => "*".into(),
                false => "(NOT *)".into(),
            }
        }
        R::Mot { motif, casse: true } => format!("CASE({})", cite(motif)),
        R::Mot { motif, .. } => cite(motif),
        R::Champ { nom, op, val } => format!("{}{op}{}", nomme(nom), nombre_ou_cite(val)),
        R::Exact { nom, motif } => format!("{}=CASE({})", nomme(nom), cite(motif)),
    }
}

/// Vrai si la source peut executer cette commande a la place d'urbex : elle ne
/// lit que ses lignes, n'ecrit rien et ne demande aucun objet d'ici. `fuseau` :
/// la source connait le fuseau du compte.
fn confiable(nom: &str, fuseau: bool) -> bool {
    match nom {
        "eval" | "where" | "convert" | "bin" | "bucket" | "discretize" | "timechart" | "chart" => {
            fuseau
        }
        _ => {
            matches!(
                nom,
                "search"
                    | "regex"
                    | "rex"
                    | "spath"
                    | "strcat"
                    | "makemv"
                    | "mvexpand"
                    | "rangemap"
                    | "fields"
                    | "table"
                    | "rename"
                    | "replace"
                    | "fillnull"
                    | "stats"
                    | "top"
                    | "rare"
                    | "dedup"
                    | "head"
                    | "tail"
                    | "reverse"
                    | "sort"
                    | "eventstats"
                    | "streamstats"
                    | "transaction"
            )
        }
    }
}

/// Vrai si la commande rend une table, dont l'ordre des colonnes compte.
fn rend_une_table(nom: &str) -> bool {
    est_reductible(nom) || nom == "table"
}

impl Moteur<'_> {
    /// Vrai si la recherche vise un autre Splunk.
    pub(in crate::langage) fn chez_un_splunk(&self, r: &R) -> bool {
        let mut l = Vec::new();
        nommes(r, &mut l);
        let federe =
            |n: &str| federe_nomme(n) && self.backend.splunk(&n["federated:".len()..]).is_some();
        est_federee(r) && l.into_iter().any(federe)
    }

    /// Fait executer par la source la recherche et les commandes qu'elle peut
    /// prendre. Rend le resultat et le nombre de commandes faites.
    pub(in crate::langage) fn au_loin(
        &mut self,
        r: &Recherche,
        commandes: &[(String, String)],
    ) -> Result<(Tab, usize)> {
        let r = self.avec_filtre(r)?;
        let Lieu::Splunk(s) = self.lieu(&r.r)? else {
            return Ok((Tab::default(), 1));
        };
        let fuseau = self.fuseau_transmis();
        let mut suite: Vec<(&str, String)> = Vec::new();
        for (nom, args) in &commandes[1..] {
            if !confiable(nom, fuseau.is_some()) {
                break;
            }
            // Une sous-recherche se fait ici : elle peut lire d'autres index.
            let args = match nom.as_str() {
                _ if crochets(args).is_empty() => args.clone(),
                "search" | "where" | "eval" => self.substituer(args).map_err(sur_erreur(nom))?,
                _ => break,
            };
            suite.push((nom, args));
        }
        let faites = 1 + suite.len();
        let table = suite.iter().any(|(n, _)| rend_une_table(n));
        let apres = commandes[faites..].iter();
        let utiles = match table {
            true => None,
            false => self.utiles(apres.map(|(n, a)| (n.as_str(), a.as_str()))),
        };
        let (tab, lus) = self.demander(&s, &r.r, &suite, utiles.as_ref(), fuseau)?;
        self.bilan.lus.fetch_add(lus, Ordering::Relaxed);
        Ok((tab, faites))
    }

    /// Les evenements d'une recherche, juges par la source.
    pub(in crate::langage) fn lire_ailleurs(
        &self,
        s: &Ailleurs,
        r: &R,
        utiles: Option<&Noms>,
    ) -> Result<Vec<Ligne>> {
        let fuseau = self.fuseau_transmis();
        Ok(self.demander(s, r, &[], utiles, fuseau)?.0.lignes)
    }

    /// Le fuseau du compte, si Splunk peut le suivre sur toute la periode.
    fn fuseau_transmis(&self) -> Option<String> {
        let annee = |t: f64| Some(chrono::DateTime::from_timestamp(t as i64, 0)?.year());
        let ici = annee(now_millis() as f64 / 1000.0)?;
        let de = self.periode.earliest.and_then(annee).unwrap_or(ici);
        let a = self.periode.latest.and_then(annee).unwrap_or(ici);
        fuseau_courant().posix(de.clamp(1970, ici), a.clamp(ici, ici + 10))
    }

    /// Les lignes rendues, et le nombre d'evenements que la source a lus.
    fn demander(
        &self,
        s: &Ailleurs,
        r: &R,
        suite: &[(&str, String)],
        utiles: Option<&Noms>,
        fuseau: Option<String>,
    ) -> Result<(Tab, usize)> {
        let max = MAX_LIGNES.min(self.limite);
        let table = suite.iter().any(|(n, _)| rend_une_table(n));
        let mut requete = format!("search index={}", nomme(&s.source.index));
        match ecrire(r, &s.index).as_str() {
            "*" => {}
            condition => requete += &format!(" {condition}"),
        }
        if suite.iter().any(|(_, a)| a.contains(FOURNISSEUR)) {
            requete += &format!(" | eval {FOURNISSEUR}={}", cite(&s.source.fournisseur));
        }
        for (nom, args) in suite {
            requete += &format!(" | {nom} {args}");
        }
        // Une ligne de plus dit s'il en restait.
        requete += &format!(" | head {}", max + 1);
        let utiles = utiles.filter(|u| !u.is_empty() && u.iter().all(|c| !c.contains('*')));
        if let Some(u) = utiles {
            let mut noms: Vec<String> = u.iter().map(|c| nomme(c)).collect();
            noms.sort();
            requete += &format!(" | fields {}", noms.join(", "));
            if !u.contains("_raw") {
                requete += " | fields - _raw";
            }
        }
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let demande = Demande {
            requete,
            debut: self.periode.earliest.map(ms),
            fin: self.periode.latest.map(ms),
            fuseau,
            tous_les_champs: utiles.is_none() && !table,
        };
        let nom = &s.source.fournisseur;
        self.backend
            .informer(format!("Search sent to '{nom}': {}", demande.requete));
        let mut recu = s
            .client
            .chercher(&demande)
            .map_err(|e| anyhow!("Cannot search '{}': {e:#}", s.index))?;
        for (genre, texte) in recu.messages {
            let texte = format!("[{nom}] {texte}");
            match genre.as_str() {
                "INFO" | "DEBUG" => self.backend.informer(texte),
                _ => self.backend.avertir(texte),
            }
        }
        if recu.lignes.len() > max {
            recu.lignes.truncate(max);
            self.backend.avertir(format!(
                "{}: only the first {max} rows were read. Results may be incomplete: filter the search or narrow the time range.",
                s.index
            ));
        }
        if table {
            return Ok((Tab::de(recu.champs, recu.lignes), recu.evenements));
        }
        for l in &mut recu.lignes {
            l.insert(FOURNISSEUR.into(), Val::txt(nom));
        }
        Ok((Tab::de(Vec::new(), recu.lignes), recu.evenements))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::langage::recherche::analyser;

    #[test]
    fn une_condition_ecrite_se_relit_pareille() {
        for q in [
            "error",
            "\"connection refused\" NOT \"a \\\"b\\\" c:\\\\d\"",
            "status>=500 OR (NOT host=web* user!=\"jean paul\")",
            "\"mon champ\"=\"\" x.y{}=1",
            "CASE(Error) tag=web eventtype=e",
            "a IN (1, 2, \"AND\") \"OR\"",
        ] {
            let r = analyser(q).unwrap().r;
            let ecrit = ecrire(&r, "federated:x");
            let relu = analyser(&ecrit).unwrap().r;
            // Un `Et` d'un seul membre se relit sans lui : la forme ecrite tranche.
            assert_eq!(ecrire(&relu, "federated:x"), ecrit, "{q}");
        }
    }

    #[test]
    fn l_index_federe_ne_part_pas_avec_la_recherche() {
        let ecrit = |q: &str| ecrire(&analyser(q).unwrap().r, "federated:x");
        assert_eq!(ecrit("index=federated:x status=404"), "status=404");
        assert_eq!(ecrit("index=federated:x index=main"), "(NOT *)");
        assert_eq!(ecrit("index!=main"), "*");
    }
}
