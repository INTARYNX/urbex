//! Commandes qui lisent le serveur plutot que les evenements : `rest`,
//! `loadjob` et `dbinspect`.

use super::temps::{strftime, Pas};
use super::valeur::fixe;
use super::{mots, nu, Ligne, Moteur, Options, Tab, Val};
use crate::backend::{InfoBucket, RefJob, SearchRequest};
use anyhow::{anyhow, bail, Result};
use serde_json::Value;

/// Une valeur JSON en champs : `a.b` pour un objet, plusieurs valeurs pour
/// une liste, 1 ou 0 pour un booleen.
fn aplatir(nom: &str, v: &Value, l: &mut Ligne) {
    let texte = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => u8::from(*b).to_string(),
        v => v.to_string(),
    };
    match v {
        Value::Null => {}
        Value::Object(o) => o
            .iter()
            .for_each(|(k, v)| aplatir(&format!("{nom}.{k}"), v, l)),
        Value::Array(a) if a.is_empty() => {}
        Value::Array(a) => drop(l.insert(nom.into(), Val::liste(a.iter().map(texte).collect()))),
        v => drop(l.insert(nom.into(), Val::Txt(texte(v)))),
    }
}

fn encoder(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || b"-_.~*".contains(&b) => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

impl Moteur<'_> {
    /// `rest <chemin> [count=] [splunk_server=] [timeout=] [strict=]
    /// [parametre=valeur ...]`.
    pub(super) fn rest(&self, args: &str) -> Result<Tab> {
        let mut m = mots(args);
        let chemin = m
            .iter()
            .position(|x| x.starts_with(['/', '"']) || !x.contains('='))
            .map(|i| nu(&m.remove(i)))
            .ok_or_else(|| anyhow!("The required URL for the Splunk platform REST API endpoint is not specified. Specify the URL for the endpoint."))?;
        let o = Options::des_mots(
            m,
            &["splunk_server", "splunk_server_group", "timeout", "strict"],
        );
        let mut adresse = format!("/{}", chemin.trim_start_matches('/'));
        let mut ajouter = |k: &str, v: &str| {
            let lien = if adresse.contains('?') { '&' } else { '?' };
            adresse += &format!("{lien}{}={}", encoder(k), encoder(v));
        };
        let mut compte = chemin.contains("count=");
        for p in &o.reste {
            let (k, v) = p
                .split_once('=')
                .ok_or_else(|| anyhow!("Invalid argument: '{p}'"))?;
            compte |= k == "count";
            ajouter(k, &nu(v));
        }
        if !compte {
            ajouter("count", "0");
        }

        let (serveur, reponse) = self.backend.rest(&adresse)?;
        let vise = o.ou("splunk_server", "*");
        if vise != "local" && !crate::joker::suit_joker(&serveur, &vise) {
            return Ok(Tab::default());
        }
        let corps = match reponse {
            Ok(v) => v,
            Err(etat) => {
                let texte = format!("The REST request on the endpoint URI {adresse} returned HTTP 'status not OK': {etat}.");
                if o.bool("strict", false) {
                    bail!("Error in 'prerest' command: {texte}");
                }
                self.backend.avertir(texte);
                return Ok(Tab::default());
            }
        };
        let entrees = corps["entry"].as_array().into_iter().flatten();
        let lignes = entrees.map(|e| {
            let mut l = Ligne::new();
            let vide = serde_json::Map::new();
            for (k, v) in e["content"].as_object().unwrap_or(&vide) {
                aplatir(k, v, &mut l);
            }
            aplatir("eai:acl", &e["acl"], &mut l);
            for (champ, cle) in [
                ("title", "name"),
                ("id", "id"),
                ("updated", "updated"),
                ("author", "author"),
            ] {
                aplatir(champ, &e[cle], &mut l);
            }
            l.insert("published".into(), Val::txt(""));
            l.insert("splunk_server".into(), Val::txt(serveur.as_str()));
            l
        });
        Ok(Tab::de(Vec::new(), lignes.collect()))
    }

    /// `dbinspect [index=]... [span= | timeformat=] [corruptonly=]`.
    pub(super) fn dbinspect(&self, args: &str) -> Result<Tab> {
        let o = Options::lire(args, &["span", "timeformat", "corruptonly"]);
        let mut index: Vec<String> = o
            .reste
            .iter()
            .filter_map(|m| m.split_once('='))
            .filter(|(k, _)| k.eq_ignore_ascii_case("index"))
            .map(|(_, v)| nu(v).to_lowercase())
            .collect();
        if index.is_empty() {
            index.push("main".into());
        }
        // Ici, `*` couvre aussi les index internes.
        let internes = index.iter().filter(|m| m.starts_with('*'));
        let internes: Vec<String> = internes.map(|m| format!("_{m}")).collect();
        index.extend(internes);
        let abimes = match o.ou("corruptonly", "f").to_lowercase().as_str() {
            "t" | "true" | "1" => true,
            "f" | "false" | "0" => false,
            v => bail!("Error in 'SearchProcessor': Invalid option value. Expecting a 'boolean' for option 'corruptonly'. Instead got '{v}'."),
        };
        let erreur = |t: String| anyhow!("Error in 'DatabaseInspectCommand': {t}");
        let span = o.texte("span");
        let pas = span
            .map(|s| Pas::lire(s).ok_or_else(|| erreur(format!("Invalid value for span:{s}"))))
            .transpose()?
            .map(|p| p.aligne(self.periode.earliest));
        if abimes {
            if pas.is_some() {
                return Err(erreur("Cannot use the \"corruptonly\" option along with either \"cached\", \"span\" or \"bins\" or \"bucketstate\".".into()));
            }
            self.backend.informer("The \"corruptonly\" option will check each of the specified buckets. This search might be slow and will take time.".into());
        }
        let ms = |t: f64| (t * 1000.0).round() as i64;
        let req = SearchRequest {
            indexes: index,
            earliest: self.periode.earliest.map(ms),
            // Les dates d'un bucket se comparent a la seconde, bornes comprises.
            latest: self.periode.latest.map(|t| ms(t) + 999),
            ..Default::default()
        };
        let mut l = self.backend.buckets(&req, abimes)?;
        l.sort_by(|a, b| (&a.index, a.numero, &a.serveur).cmp(&(&b.index, b.numero, &b.serveur)));
        if let Some(pas) = pas {
            return self.buckets_par_tranche(l, &pas);
        }
        l.retain(|b| b.evenements > 0 && (!abimes || b.degat.is_some()));
        let format = o.ou("timeformat", "%m/%d/%Y:%H:%M:%S");
        let nombre = |n: u64| Val::Txt(n.to_string());
        let lignes = l.into_iter().map(|b| {
            let id = [b.index.as_str(), &b.numero.to_string(), &b.guid];
            let mut l = Ligne::from([
                ("bucketId".to_string(), Val::Txt(id.join("~"))),
                (
                    "endEpoch".into(),
                    Val::Txt(b.fin.div_euclid(1000).to_string()),
                ),
                ("eventCount".into(), nombre(b.evenements)),
                ("guId".into(), Val::Txt(b.guid)),
                ("hostCount".into(), nombre(b.distincts[0])),
                ("id".into(), nombre(b.numero)),
                ("index".into(), Val::Txt(b.index)),
                ("path".into(), Val::Txt(b.chemin)),
                (
                    "sizeOnDiskMB".into(),
                    Val::Txt(fixe(b.octets as f64 / 1_048_576.0, 8)),
                ),
                ("sourceCount".into(), nombre(b.distincts[1])),
                ("sourceTypeCount".into(), nombre(b.distincts[2])),
                ("splunk_server".into(), Val::Txt(b.serveur)),
                (
                    "startEpoch".into(),
                    Val::Txt(b.debut.div_euclid(1000).to_string()),
                ),
                ("state".into(), Val::Txt(b.etat)),
                // Un bucket d'urbex garde toujours tous ses fichiers d'index.
                ("tsidxState".into(), Val::txt("full")),
            ]);
            let date = strftime(b.modifie as f64, &format);
            l.extend(date.map(|d| ("modTime".to_string(), Val::Txt(d))));
            l.extend(b.degat.map(|d| ("corruptReason".to_string(), Val::Txt(d))));
            l
        });
        Ok(Tab::de(Vec::new(), lignes.collect()))
    }

    /// Une ligne par tranche de temps, une colonne `<etat>-<numero>` par
    /// bucket ; sa valeur est le rang du bucket. Splunk ne montre qu'un index.
    fn buckets_par_tranche(&self, mut l: Vec<InfoBucket>, pas: &Pas) -> Result<Tab> {
        let Some(index) = l.first().map(|b| b.index.clone()) else {
            return Ok(Tab::default());
        };
        l.retain(|b| b.index == index && b.evenements > 0);
        // Un bucket hot peut encore recevoir des evenements : il n'a pas de fin.
        let bornes = |b: &InfoBucket| {
            let fin = if b.etat == "hot" {
                f64::from(i32::MAX)
            } else {
                b.fin.div_euclid(1000) as f64
            };
            (b.debut.div_euclid(1000) as f64, fin)
        };
        let debut = l.iter().map(|b| bornes(b).0).reduce(f64::min);
        let fin = l.iter().map(|b| bornes(b).1).reduce(f64::max);
        let (Some(debut), Some(fin)) =
            (self.periode.earliest.or(debut), self.periode.latest.or(fin))
        else {
            return Ok(Tab::default());
        };
        let mut dates = vec![pas.plancher(debut)];
        while pas.suivant(dates[dates.len() - 1]) <= fin {
            if dates.len() >= 50_000 {
                bail!("The specified span would result in too many (>50000) rows.");
            }
            dates.push(pas.suivant(dates[dates.len() - 1]));
        }
        // Releve sur Splunk : une borne qui tombe dans une tranche a sa propre
        // ligne ; celle du debut prend la place de la deuxieme tranche.
        let seule = debut != dates[0] && dates.len() == 1;
        if debut != dates[0] && !seule {
            dates[1] = debut;
        }
        let derniere = dates[dates.len() - 1];
        let largeur = |t: f64| pas.suivant(pas.plancher(t)) - pas.plancher(t);
        let couvre = |b: &InfoBucket, t: f64| {
            let (a, z) = bornes(b);
            t <= z && t + largeur(t) > a
        };
        // Le rang ne compte que les buckets qui ont une colonne.
        l.retain(|b| dates.iter().any(|t| couvre(b, *t)));
        let nue = |t: f64| Ligne::from([("_time".to_string(), Val::nb(t))]);
        let remplir = |t: f64| {
            let mut ligne = nue(t);
            ligne.insert("_span".into(), Val::nb(largeur(t)));
            if largeur(t) >= 86400.0 {
                ligne.insert("_spandays".into(), Val::nb((largeur(t) / 86400.0).floor()));
            }
            for (i, b) in l.iter().enumerate().filter(|(_, b)| couvre(b, t)) {
                ligne.insert(format!("{}-{}", b.etat, b.numero), Val::nb(i as f64 + 1.0));
            }
            ligne
        };
        let mut lignes: Vec<Ligne> = dates.iter().copied().map(remplir).collect();
        if seule {
            lignes.push(nue(debut));
        }
        if fin != derniere {
            lignes.push(nue(fin));
        }
        Ok(Tab::de(Vec::new(), lignes))
    }

    /// `loadjob <sid>` ou `loadjob savedsearch="compte:application:nom"`.
    pub(super) fn charger_job(&self, args: &str) -> Result<Tab> {
        const OPTIONS: &[&str] = &[
            "savedsearch",
            "events",
            "job_delegate",
            "artifact_offset",
            "ignore_running",
        ];
        let o = Options::lire(args, OPTIONS);
        if let Some(x) = o.reste.iter().find(|x| x.contains('=')) {
            bail!("Invalid argument: '{x}'");
        }
        let (r, absent) = if let Some(s) = o.texte("savedsearch") {
            let mut m = s.splitn(3, ':');
            let (Some(compte), Some(app), Some(nom)) = (m.next(), m.next(), m.next()) else {
                bail!("Error in 'SearchOperator:loadjob': The savedsearch argument format is invalid. Expecting 'user:application:savedsearch-name'.");
            };
            let r = RefJob::Sauvegardee {
                compte,
                app,
                nom,
                rang: o.nombre("artifact_offset", 0)?,
            };
            let absent = format!("Cannot find artifacts for savedsearch_ident '{s}'.");
            (self.backend.job(&r), absent)
        } else if let Some(sid) = o.reste.first().map(|s| nu(s)) {
            let absent = format!("Cannot find job_id '{sid}'.");
            (self.backend.job(&RefJob::Sid(&sid)), absent)
        } else {
            return Ok(Tab::default());
        };
        let erreur = |t: String| anyhow!("Error in 'SearchOperator:loadjob': {t}");
        let r = r.ok_or_else(|| erreur(absent))?;
        if o.bool("events", false) && r.transformante {
            let sid = o.reste.first().map(|s| nu(s)).unwrap_or_default();
            return Err(erreur(format!(
                "There are no events in the artifacts of job_id '{sid}'."
            )));
        }
        // Un evenement n'impose pas l'ordre de ses colonnes.
        let cols = if r.transformante {
            r.champs.clone()
        } else {
            Vec::new()
        };
        Ok(Tab::de(cols, r.lignes.clone()))
    }
}
