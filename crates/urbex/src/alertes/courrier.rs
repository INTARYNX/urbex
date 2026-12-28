//! Action `email` : compose le message et le confie au serveur SMTP.

use super::actions::{Action, Envoi};
use super::conditions::{raison, toujours};
use crate::rendu::{xml, Rendu};
use anyhow::{bail, Context, Result};
use std::time::Duration;
use urbex_core::config::{booleen, duree};
use urbex_core::courriel::{adresse, Liaison, Message, Piece, Serveur};
use urbex_core::langage::temps::strftime;
use urbex_core::langage::Resultat;
use urbex_core::secrets;
use urbex_core::tls::Confiance;

/// Une liste d'adresses, separees par des virgules ou des points-virgules.
fn liste(texte: &str) -> Vec<String> {
    let l = texte.split([',', ';']).map(str::trim);
    l.filter(|x| !x.is_empty()).map(str::to_string).collect()
}

/// `allowedDomainList` : une liste nommee l'emporte sur `allow_all`, et
/// `deny_all` sur tout.
fn permis(adr: &str, domaines: &[String]) -> bool {
    let est = |mot: &str| domaines.iter().any(|d| d.eq_ignore_ascii_case(mot));
    if est("deny_all") {
        return false;
    }
    let mut nommes = domaines
        .iter()
        .filter(|d| !d.eq_ignore_ascii_case("allow_all"))
        .peekable();
    if nommes.peek().is_none() {
        return true;
    }
    let domaine = adresse(adr).ok().and_then(|a| a.rsplit_once('@'));
    domaine.is_some_and(|(_, d)| nommes.any(|n| n.trim_start_matches('@').eq_ignore_ascii_case(d)))
}

/// Nom de ce noeud, tel qu'un en-tete l'admet.
fn nom_d_hote(nom: &str) -> String {
    let n: String = nom
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .collect();
    if n.is_empty() {
        "localhost".into()
    } else {
        n
    }
}

fn serveur(e: &Envoi, a: &Action) -> Result<Serveur> {
    let (tls, starttls) = (a.actif("use_ssl"), a.actif("use_tls"));
    let adresse = a.param("mailserver");
    let (hote, port) = match adresse.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse().with_context(|| format!("mailserver {adresse}"))?,
        ),
        None => (adresse, if tls { 465 } else { 25 }),
    };
    // Le compte de l'administrateur ne suit pas une recherche qui choisit son
    // propre serveur.
    let nom = a.du_systeme("auth_username");
    let compte = if nom.is_empty() || a.remplace("mailserver") {
        None
    } else {
        let secret = secrets::secret(e.app.objets.etc())?;
        let clair = secrets::dechiffrer(&secret, a.du_systeme("auth_password"))
            .context("alert_actions.conf : auth_password")?;
        Some((nom.to_string(), clair))
    };
    let autorite = match a.du_systeme("sslRootCAPath") {
        "" => None,
        p => {
            let p = p.replace("$SPLUNK_HOME", &e.home().to_string_lossy());
            Some(std::fs::read(&p).with_context(|| format!("sslRootCAPath {p}"))?)
        }
    };
    Ok(Serveur {
        hote: hote.trim_matches(['[', ']']).to_string(),
        port,
        liaison: match (tls, starttls) {
            (true, _) => Liaison::Tls,
            (_, true) => Liaison::StartTls,
            _ => Liaison::Claire,
        },
        compte,
        confiance: Confiance {
            autorite,
            verifier: booleen(a.du_systeme("sslVerifyServerCert")),
        },
        delai: Duration::from_secs(duree(a.param("maxtime")).map_or(30, |d| d.clamp(1, 30)) as u64),
        nom: nom_d_hote(&e.app.noeud.nom),
    })
}

/// Colonnes et cellules des resultats joints au corps du message.
fn tableau(r: &Resultat, max: usize) -> (Vec<&str>, Vec<Vec<String>>) {
    let evenements = !r.transformante && r.champs.iter().any(|c| c == "_raw");
    let colonnes: Vec<&str> = if evenements {
        vec!["_time", "host", "source", "sourcetype", "_raw"]
    } else {
        let visibles = r.champs.iter().map(String::as_str);
        visibles
            .filter(|c| !c.starts_with('_') || *c == "_time")
            .collect()
    };
    let cellule = |v: serde_json::Value| match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(t) => t,
        serde_json::Value::Array(l) => {
            let l: Vec<String> = l
                .iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                .collect();
            l.join("\n")
        }
        v => v.to_string(),
    };
    let lignes = r.lignes.iter().take(max);
    let lignes = lignes.map(|l| colonnes.iter().map(|c| cellule(r.json(l, c))).collect());
    let lignes = lignes.collect();
    (colonnes, lignes)
}

fn tableau_texte(r: &Resultat, max: usize) -> String {
    let (colonnes, mut lignes) = tableau(r, max);
    for c in lignes.iter_mut().flatten() {
        *c = c.replace(['\n', '\r', '\t'], " ");
    }
    lignes.insert(0, colonnes.iter().map(|c| c.to_string()).collect());
    let largeurs: Vec<usize> = (0..colonnes.len())
        .map(|i| lignes.iter().map(|l| l[i].chars().count()).max())
        .map(|l| l.unwrap_or(0).min(60))
        .collect();
    let mut out = String::new();
    for l in &lignes {
        let l: Vec<String> = l
            .iter()
            .zip(&largeurs)
            .map(|(c, n)| format!("{c:<n$}"))
            .collect();
        out += l.join("  ").trim_end();
        out.push('\n');
    }
    out
}

const BORD: &str = "border:1px solid #d0d5dd;padding:4px 8px;text-align:left;vertical-align:top";

fn tableau_html(r: &Resultat, max: usize) -> String {
    let (colonnes, lignes) = tableau(r, max);
    let rangee = |balise: &str, l: &mut dyn Iterator<Item = &str>| {
        let l: String = l
            .map(|c| {
                let c = xml(c).replace('\n', "<br>");
                format!("<{balise} style=\"{BORD}\">{c}</{balise}>")
            })
            .collect();
        format!("<tr>{l}</tr>\n")
    };
    let mut out = String::from("<table style=\"border-collapse:collapse;font-size:13px\">\n");
    out += &rangee("th", &mut colonnes.iter().copied());
    for l in &lignes {
        out += &rangee("td", &mut l.iter().map(String::as_str));
    }
    out + "</table>\n"
}

/// Compose le message ; rien si aucun destinataire n'est permis.
fn composer(e: &Envoi, a: &Action) -> Result<Message> {
    let j = e.jetons(a);
    let genre = if toujours(&e.r) { "report" } else { "alert" };
    let domaines = liste(match a.du_systeme("allowedDomainList") {
        "" => a.param("allowedDomainList"),
        d => d,
    });
    let adresses = |nom: &str| -> Vec<String> {
        let l = liste(&j.remplacer(a.param(nom)));
        let (gardees, retirees): (Vec<_>, Vec<_>) =
            l.into_iter().partition(|x| permis(x, &domaines));
        if !retirees.is_empty() {
            tracing::warn!(
                "alerte « {} » : {} adresse(s) hors d'allowedDomainList",
                e.r.nom,
                retirees.len()
            );
        }
        gardees
    };
    let (dest, cc, cci) = (adresses("to"), adresses("cc"), adresses("bcc"));
    if dest.is_empty() && cc.is_empty() && cci.is_empty() {
        bail!("aucun destinataire permis");
    }
    let de = match a.param("from") {
        d if d.contains('@') => d.to_string(),
        d => format!("{d}@{}", nom_d_hote(&e.app.noeud.nom)),
    };
    // `subject` vaut pour les deux genres, sauf si useNSSubject les separe.
    let sujet = if a.actif("useNSSubject") {
        a.param(&format!("subject.{genre}"))
    } else {
        a.param("subject")
    };
    let message = a.param(&format!("message.{genre}"));

    let mut faits: Vec<(&str, String)> = Vec::new();
    if a.actif("include.search") {
        faits.push(("Search", e.r.param("search").to_string()));
    }
    if a.actif("include.trigger") {
        faits.push(("Trigger", raison(&e.r)));
    }
    if a.actif("include.trigger_time") {
        let t = strftime(e.instant as f64, "%Y-%m-%d %H:%M:%S UTC");
        faits.push(("Trigger time", t.unwrap_or_default()));
    }
    // Sans adresse de front, un lien ne menerait qu'a l'API.
    let mut liens: Vec<(&str, String)> = Vec::new();
    if !a.param("hostname").is_empty() {
        if a.actif("include.results_link") {
            liens.push(("View results", e.lien_resultats(a)));
        }
        if a.actif("include.view_link") {
            liens.push(("Edit the search", e.lien_recherche(a)));
        }
    }

    let max = a.param("maxresults").parse().unwrap_or(10_000);
    let r = &e.resultat;
    let dans_le_corps = a.actif("sendresults") && a.actif("inline");
    let (mut texte_res, mut html_res) = (String::new(), String::new());
    if dans_le_corps {
        let brut = match a.param("format") {
            "raw" => Some(Rendu::tranche(r, 0, max).brut()),
            "csv" => Some(Rendu::tranche(r, 0, max).csv()),
            _ => None,
        };
        (texte_res, html_res) = match brut {
            Some(t) => {
                let h = format!("<pre style=\"font-size:13px\">{}</pre>\n", xml(&t));
                (t, h)
            }
            None if r.lignes.is_empty() => ("No results.\n".into(), "<p>No results.</p>\n".into()),
            None => (tableau_texte(r, max), tableau_html(r, max)),
        };
        if r.lignes.len() > max {
            let n = format!("First {max} results of {}.", r.lignes.len());
            texte_res += &format!("{n}\n");
            html_res += &format!("<p>{n}</p>\n");
        }
    }
    let mut pieces = Vec::new();
    let joindre = a.actif("sendcsv") || (a.actif("sendresults") && !a.actif("inline"));
    if joindre && (!r.lignes.is_empty() || a.actif("allow_empty_attachment")) {
        pieces.push(Piece {
            nom: format!("{}.csv", j.remplacer(a.param("reportFileName"))),
            genre: "text/csv; charset=utf-8".into(),
            contenu: Rendu::tranche(r, 0, max).csv().into_bytes(),
        });
    }
    if a.actif("sendpdf") || a.actif("sendpng") {
        tracing::warn!("alerte « {} » : pas de piece PDF ni PNG", e.r.nom);
    }

    let message = j.remplacer(message);
    let pied = j.remplacer(a.param("footer.text"));
    let titre = if genre == "alert" { "Alert" } else { "Report" };
    let mut texte = format!("{message}\n\n{titre}: {}\n", e.r.nom);
    let mut html = format!(
        "<div style=\"font-family:sans-serif;font-size:14px;color:#1d2939\">\n<p>{}</p>\n<p><b>{titre}:</b> {}</p>\n",
        xml(&message).replace('\n', "<br>"),
        xml(&e.r.nom)
    );
    for (nom, v) in &faits {
        texte += &format!("{nom}: {v}\n");
        html += &format!("<p><b>{nom}:</b> {}</p>\n", xml(v).replace('\n', "<br>"));
    }
    for (nom, lien) in &liens {
        texte += &format!("{nom}: {lien}\n");
        html += &format!("<p><a href=\"{}\">{nom}</a></p>\n", xml(lien));
    }
    if dans_le_corps {
        texte += &format!("\n{texte_res}");
        html += &html_res;
    }
    if !pied.is_empty() {
        texte += &format!("\n{pied}\n");
        html += &format!(
            "<p style=\"font-size:12px;color:#667085\">{}</p>\n",
            xml(&pied).replace('\n', "<br>")
        );
    }
    html += "</div>\n";
    Ok(Message {
        de,
        a: dest,
        cc,
        cci,
        sujet: j.remplacer(sujet),
        priorite: a.param("priority").parse().unwrap_or(3),
        texte,
        html: (a.param("content_type") != "plain").then_some(html),
        pieces,
    })
}

pub fn envoyer(e: &Envoi, a: &Action) -> Result<()> {
    let refuses = serveur(e, a)?.envoyer(&composer(e, a)?)?;
    if !refuses.is_empty() {
        bail!("destinataires refuses : {}", refuses.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use urbex_core::langage::{Ligne, Val};

    #[test]
    fn les_domaines_permis_suivent_la_liste() {
        let p = |l: &str| permis("Zoe <a@Exemple.test>", &liste(l));
        for l in ["", "allow_all", "exemple.test", "autre.test, exemple.test"] {
            assert!(p(l), "{l}");
        }
        for l in [
            "deny_all",
            "autre.test",
            "allow_all, autre.test",
            "deny_all, exemple.test",
            "test",
        ] {
            assert!(!p(l), "{l}");
        }
    }

    #[test]
    fn les_resultats_sont_un_tableau_sans_balise_etrangere() {
        let r = Resultat {
            champs: ["host", "_x", "n"].map(String::from).to_vec(),
            lignes: vec![Ligne::from([
                ("host".to_string(), Val::txt("<b>a")),
                ("_x".into(), Val::txt("cache")),
                ("n".into(), Val::Mv(vec!["1".into(), "2".into()])),
            ])],
            transformante: true,
            ..Default::default()
        };
        let h = tableau_html(&r, 10);
        assert!(h.contains("&lt;b&gt;a") && h.contains("1<br>2"));
        assert!(!h.contains("cache") && !h.contains("_x"));
        assert_eq!(tableau_texte(&r, 10), "host  n\n<b>a  1 2\n");
    }
}
