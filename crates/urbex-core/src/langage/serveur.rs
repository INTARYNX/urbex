//! Commandes qui lisent le serveur plutot que les index : `rest` et
//! `loadjob`.

use super::{mots, nu, Ligne, Moteur, Options, Tab, Val};
use crate::backend::RefJob;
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
