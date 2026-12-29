//! Commandes `datamodel` et `from`, et lecture d'un modele par `tstats`.

use super::valeur::{Ligne, Val};
use super::{nu, Moteur, Options, Tab};
use crate::datamodel::{Modele, Modeles, Objet, CHAMPS_DE_BASE};
use anyhow::{anyhow, bail, Result};

/// Un evenement du modele : ses champs simples, qui servent aux contraintes
/// et aux calculs, et ses champs de sortie `Racine.Fils.champ`.
#[derive(Clone)]
struct Rang {
    plat: Ligne,
    sortie: Ligne,
    /// Lignees des objets auxquels il appartient.
    noeuds: Vec<String>,
}

fn rangs(lignes: Vec<Ligne>) -> Vec<Rang> {
    let un = |plat: Ligne| Rang {
        sortie: ["_time", "_raw", "host", "source", "sourcetype", "index"]
            .iter()
            .filter_map(|c| Some((c.to_string(), plat.get(*c)?.clone())))
            .collect(),
        plat,
        noeuds: Vec::new(),
    };
    lignes.into_iter().map(un).collect()
}

fn est_de_base(champ: &str) -> bool {
    CHAMPS_DE_BASE.contains(&champ)
}

impl Moteur<'_> {
    pub(super) fn modeles(&self) -> Modeles {
        self.backend
            .context()
            .map(|c| c.connaissances().modeles.clone())
            .unwrap_or_default()
    }

    /// Rangs de l'objet racine, sans ses calculs. `filtre` : une restriction
    /// de plus, peut-etre vide.
    fn racine(&self, o: &Objet, filtre: &str) -> Result<Vec<Rang>> {
        let requete = match o.parent.as_str() {
            "BaseEvent" => format!("search {} {filtre}", o.filtre()),
            "BaseSearch" if filtre.is_empty() => super::completer(&o.recherche),
            "BaseSearch" => format!("{} | search {filtre}", super::completer(&o.recherche)),
            autre => bail!("Data model objects based on '{autre}' are not supported by urbex."),
        };
        Ok(rangs(self.sous(&requete)?.lignes))
    }

    /// Applique les calculs de l'objet, puis ajoute ses champs a la sortie.
    /// `caches` : garde aussi les champs caches. Un rang hors de l'objet en
    /// recoit aussi les champs, comme dans les resumes de Splunk.
    fn entrer(
        &mut self,
        o: &Objet,
        rangs: &mut [Rang],
        caches: bool,
        membres: &[bool],
    ) -> Result<()> {
        for c in &o.calculs {
            let lignes = rangs.iter_mut().map(|r| std::mem::take(&mut r.plat));
            let tab = Tab::de(Vec::new(), lignes.collect());
            let tab = self.commande(c.commande, &c.arguments, tab, false)?;
            for (r, l) in rangs.iter_mut().zip(tab.lignes) {
                r.plat = l;
            }
        }
        for (r, membre) in rangs.iter_mut().zip(membres) {
            for c in &o.champs {
                if est_de_base(&c.nom) {
                    continue;
                }
                let nom = format!("{}.{}", c.proprietaire, c.nom);
                if c.cache && !caches {
                    r.sortie.remove(&nom);
                } else if let Some(v) = r.plat.get(&c.nom) {
                    r.sortie.insert(nom, v.clone());
                }
            }
            if *membre {
                r.noeuds.push(o.lignee.clone());
            }
        }
        Ok(())
    }

    /// Dit, pour chaque rang, s'il appartient au fils.
    fn appartenance(&self, fils: &Objet, rangs: &[Rang]) -> Result<Vec<bool>> {
        let filtre = super::recherche::analyser(&self.substituer(&fils.filtre())?)?;
        Ok(rangs.iter().map(|r| filtre.accepte(&r.plat)).collect())
    }

    /// Ajoute `is_<fils>` et `is_not_<fils>`, et rend l'appartenance.
    /// `membres` : les rangs qui appartiennent a `o`.
    fn marquer(
        &self,
        o: &Objet,
        fils: &Objet,
        rangs: &mut [Rang],
        membres: &[bool],
    ) -> Result<Vec<bool>> {
        let mut dedans = self.appartenance(fils, rangs)?;
        for (d, m) in dedans.iter_mut().zip(membres) {
            *d &= m;
        }
        for (r, oui) in rangs.iter_mut().zip(&dedans) {
            for (prefixe, v) in [("is_", *oui), ("is_not_", !*oui)] {
                let nom = format!("{}.{prefixe}{}", o.lignee, fils.nom);
                r.sortie.insert(nom, Val::nb(f64::from(u8::from(v))));
            }
        }
        Ok(dedans)
    }

    /// Parcourt tous les descendants d'un objet.
    fn descendre(
        &mut self,
        m: &Modele,
        o: &Objet,
        rangs: &mut [Rang],
        membres: &[bool],
    ) -> Result<()> {
        self.entrer(o, rangs, true, membres)?;
        for fils in m.enfants(o) {
            let dedans = self.marquer(o, fils, rangs, membres)?;
            // Les calculs d'un fils ne sont pas visibles de ses freres.
            let plats: Vec<Ligne> = rangs.iter().map(|r| r.plat.clone()).collect();
            self.descendre(m, fils, rangs, &dedans)?;
            for (r, plat) in rangs.iter_mut().zip(plats) {
                r.plat = plat;
            }
        }
        Ok(())
    }

    /// Evenements d'une racine, avec les champs et l'appartenance de tous ses
    /// descendants.
    pub(super) fn deployer(
        &mut self,
        m: &Modele,
        racine: &Objet,
        lignes: Vec<Ligne>,
    ) -> Result<Vec<Ligne>> {
        let mut rangs = rangs(lignes);
        let tous = vec![true; rangs.len()];
        self.descendre(m, racine, &mut rangs, &tous)?;
        Ok(rangs
            .into_iter()
            .map(|r| {
                let mut l = r.sortie;
                l.insert("nodename".into(), Val::liste(r.noeuds));
                l
            })
            .collect())
    }

    /// Le modele et l'objet racine que nomme `tstats from datamodel=`.
    pub(super) fn racine_de_tstats(&self, source: &str) -> Result<(Modele, Objet)> {
        let (nom, objet) = source.split_once('.').unwrap_or((source, ""));
        let modeles = self.modeles();
        let m = modeles.trouver(nom)?;
        let racine = m
            .racines()
            .find(|o| objet.is_empty() || o.nom == objet)
            .ok_or_else(|| {
                anyhow!(
                    "Error in 'DataModelCache': Invalid or unaccelerable root object for datamodel"
                )
            })?;
        Ok((m.clone(), racine.clone()))
    }

    /// Evenements d'un objet : `Lignee.champ`, ou `champ` si `plat`.
    pub(super) fn evenements_de_l_objet(
        &mut self,
        m: &Modele,
        o: &Objet,
        plat: bool,
        strict: bool,
        filtre: &str,
    ) -> Result<Tab> {
        let chaine = m.chaine(o);
        let mut rangs = self.racine(chaine[0], filtre)?;
        for (i, a) in chaine.iter().enumerate() {
            if i > 0 {
                let dedans = self.appartenance(a, &rangs)?;
                let mut garde = dedans.iter();
                rangs.retain(|_| *garde.next().unwrap());
            }
            let tous = vec![true; rangs.len()];
            self.entrer(a, &mut rangs, !strict, &tous)?;
        }
        let tous = vec![true; rangs.len()];
        for fils in m.enfants(o) {
            self.marquer(o, fils, &mut rangs, &tous)?;
        }
        // Les colonnes suivent l'ordre du modele.
        let mut cols: Vec<String> = Vec::new();
        if strict {
            cols.extend(["_time", "host", "source", "sourcetype"].map(String::from));
            for a in &chaine {
                for c in &a.champs {
                    let nom = format!("{}.{}", c.proprietaire, c.nom);
                    if !cols.contains(&nom) {
                        cols.push(nom);
                    }
                }
            }
            for f in m.enfants(o) {
                cols.extend(["is_", "is_not_"].map(|p| format!("{}.{p}{}", o.lignee, f.nom)));
            }
            cols.push("_raw".into());
            cols.retain(|c| rangs.iter().any(|r| r.sortie.contains_key(c)));
            if plat {
                cols.iter_mut().for_each(|c| *c = sans_lignee(&chaine, c));
            }
        }
        let lignes = rangs.into_iter().map(|r| {
            let mut l: Ligne = r
                .sortie
                .into_iter()
                .map(|(k, v)| match k.rfind('.') {
                    // Un nom de champ peut contenir un point : on retire la
                    // lignee, pas tout ce qui precede le dernier point.
                    Some(_) if plat => (sans_lignee(&chaine, &k), v),
                    _ => (k, v),
                })
                .collect();
            if strict {
                l.remove("index");
            } else {
                for (k, v) in r.plat {
                    let declare = chaine.iter().any(|a| a.champs.iter().any(|c| c.nom == k));
                    if !declare {
                        l.entry(k).or_insert(v);
                    }
                }
            }
            l
        });
        Ok(Tab::de(cols, lignes.collect()))
    }

    /// `datamodel [modele [objet [search|flat]]]`.
    pub(super) fn datamodel(&mut self, args: &str) -> Result<Tab> {
        let o = Options::lire(
            args,
            &["strict_fields", "allow_old_summaries", "summariesonly"],
        );
        let mots: Vec<String> = o.reste.iter().map(|m| nu(m)).collect();
        let modeles = self.modeles();
        let brut =
            |j: &serde_json::Value| Ligne::from([("_raw".to_string(), Val::Txt(j.to_string()))]);
        let erreur = |e: String| anyhow!("Error in 'SearchOperator:datamodel': {e}");
        let Some(nom) = mots.first() else {
            let lignes = modeles.0.values().map(|m| brut(&m.json)).collect();
            return Ok(Tab::de(Vec::new(), lignes));
        };
        let modele = modeles.trouver(nom).map_err(|e| erreur(e.to_string()))?;
        let Some(nom) = mots.get(1) else {
            return Ok(Tab::de(Vec::new(), vec![brut(&modele.json)]));
        };
        let objet = modele
            .objet(nom)
            .ok_or_else(|| erreur(format!("Failed to load object '{nom}'")))?;
        let plat = match mots.get(2).map(String::as_str) {
            Some("search") => false,
            Some("flat") => true,
            _ => return Ok(Tab::de(Vec::new(), vec![brut(&modele.objet_json(objet))])),
        };
        if o.bool("summariesonly", false) && !modele.acceleration {
            return Ok(Tab::default());
        }
        self.evenements_de_l_objet(modele, objet, plat, o.bool("strict_fields", true), "")
    }

    /// `from datamodel:"Modele.Objet"` ou `from lookup:"table"`.
    pub(super) fn depuis(&mut self, args: &str) -> Result<Tab> {
        let (genre, nom) = args
            .trim()
            .split_once(':')
            .ok_or_else(|| anyhow!("Invalid dataset specifier '{args}'."))?;
        let nom = nu(nom.trim());
        match genre.trim().trim_matches('"') {
            "datamodel" => {
                let (m, o) = nom
                    .split_once('.')
                    .ok_or_else(|| anyhow!("Invalid dataset specifier '{args}'."))?;
                self.datamodel(&format!("\"{m}\" \"{o}\" flat"))
            }
            "lookup" => self.inputlookup(&format!("\"{nom}\""), Tab::default()),
            autre => bail!("The dataset type '{autre}' is not supported by urbex."),
        }
    }
}

fn sans_lignee(chaine: &[&Objet], nom: &str) -> String {
    chaine
        .iter()
        .rev()
        .find_map(|o| nom.strip_prefix(&o.lignee)?.strip_prefix('.'))
        .unwrap_or(nom)
        .to_string()
}
