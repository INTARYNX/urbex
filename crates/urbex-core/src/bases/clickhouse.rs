//! ClickHouse, par son interface HTTP, en lecture seule. `readonly=2` refuse les
//! ecritures, et l'interface n'accepte qu'une instruction par requete.

use super::dialecte::{like, nombre, Dialecte, Mesure};
use super::{Base, Classe, Colonne, Connexion, Rangee};
use crate::http::HttpClient;
use crate::langage::Nb;
use crate::tls::Confiance;
use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use std::time::Duration;

/// Attentes d'un port libre, de deux secondes.
const ESSAIS: usize = 90;

pub struct ClickHouse {
    client: HttpClient,
    chemin: String,
}

/// Texte d'un parametre d'adresse.
fn encoder(s: &str) -> String {
    let permis = |c: u8| c.is_ascii_alphanumeric() || b"-_.".contains(&c);
    s.bytes()
        .map(|c| match permis(c) {
            true => (c as char).to_string(),
            false => format!("%{c:02X}"),
        })
        .collect()
}

/// Champ d'une reponse `TabSeparated` ; `None` s'il est nul.
fn lire_champ(v: &str) -> Option<String> {
    if v == "\\N" {
        return None;
    }
    let mut out = String::with_capacity(v.len());
    let mut c = v.chars();
    while let Some(x) = c.next() {
        if x != '\\' {
            out.push(x);
            continue;
        }
        match c.next() {
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some(autre) => out.push(autre),
            None => {}
        }
    }
    Some(out)
}

/// `Nullable(x)` et `LowCardinality(x)` se lisent comme `x`.
fn nu(genre: &str) -> &str {
    for enveloppe in ["Nullable(", "LowCardinality("] {
        if let Some(t) = genre
            .strip_prefix(enveloppe)
            .and_then(|t| t.strip_suffix(')'))
        {
            return nu(t);
        }
    }
    genre
}

fn colonne(nom: &str, genre: &str) -> Colonne {
    let t = nu(genre);
    let famille = t.split('(').next().unwrap_or(t);
    let classe = match famille {
        "Int8" | "Int16" | "Int32" | "Int64" | "Int128" | "Int256" | "UInt8" | "UInt16"
        | "UInt32" | "UInt64" | "UInt128" | "UInt256" => Classe::Entier,
        "Float64" => Classe::Double,
        "Float32" => Classe::Simple,
        "Decimal" => Classe::Decimal,
        "String" | "Enum8" | "Enum16" => Classe::Texte,
        "Date" | "Date32" => Classe::Date,
        "DateTime" | "DateTime64" => Classe::Instant,
        "Bool" => Classe::Booleen,
        _ => Classe::Autre,
    };
    // `Decimal(10, 2)` : deux decimales.
    let echelle = t
        .strip_prefix("Decimal(")
        .and_then(|t| t.strip_suffix(')'))
        .and_then(|t| t.rsplit(',').next()?.trim().parse().ok());
    Colonne {
        echelle: echelle.unwrap_or(0),
        // Une date et heure de ClickHouse est toujours un instant.
        situee: classe == Classe::Instant,
        ..Colonne::new(nom, classe)
    }
}

/// `2026-01-05T10:00:00.5Z` comme PostgreSQL l'ecrit : `2026-01-05 10:00:00.5+00`.
fn dater(v: String) -> String {
    match v.strip_suffix('Z') {
        Some(d) => format!("{}+00", d.replacen('T', " ", 1)),
        None => v,
    }
}

impl ClickHouse {
    pub fn ouvrir(
        c: &Connexion,
        mot_de_passe: &str,
        autorite: Option<&Path>,
        delai: u64,
    ) -> Result<ClickHouse> {
        if [c.utilisateur.as_str(), mot_de_passe]
            .iter()
            .any(|v| v.contains(['\r', '\n']))
        {
            bail!("The user name and password cannot contain a line break.");
        }
        let autorite = autorite
            .map(|f| std::fs::read(f).with_context(|| format!("lecture de {}", f.display())))
            .transpose()?;
        let client = HttpClient {
            host: c.hote.clone(),
            port: c.port.unwrap_or(if c.ssl { 8443 } else { 8123 }),
            token: None,
            entetes: vec![
                ("X-ClickHouse-User".into(), c.utilisateur.clone()),
                ("X-ClickHouse-Key".into(), mot_de_passe.to_string()),
            ],
            timeout: Duration::from_secs(delai.max(1)),
            tls: c.ssl,
            confiance: Confiance {
                autorite,
                verifier: true,
            },
        };
        let base = match c.base.as_str() {
            "" => String::new(),
            b => format!("&database={}", encoder(b)),
        };
        // Dates en ISO et en UTC ; un nom de colonne l'emporte sur un alias.
        let chemin = format!(
            "/?date_time_output_format=iso&session_timezone=UTC&prefer_column_name_to_alias=1\
             &wait_end_of_query=1&max_execution_time={delai}{base}"
        );
        let mut ch = ClickHouse { client, chemin };
        ch.envoyer("SELECT 1", true)?;
        Ok(ch)
    }

    fn envoyer(&mut self, sql: &str, lecture_seule: bool) -> Result<String> {
        let droits = if lecture_seule { "&readonly=2" } else { "" };
        let chemin = format!("{}{droits}", self.chemin);
        let poster = || {
            self.client
                .post(&chemin, "text/plain; charset=utf-8", sql.as_bytes())
        };
        let mut r = poster();
        // Une connexion par requete : sous une rafale, le systeme peut manquer de
        // ports (10048 sous Windows, 99 sous Linux) le temps qu'ils se liberent.
        for _ in 0..ESSAIS {
            let sature = r.as_ref().is_err_and(|e| {
                let e = e.to_string();
                e.contains("os error 10048") || e.contains("os error 99)")
            });
            if !sature {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
            r = poster();
        }
        let r = r?;
        if r.status != 200 {
            let texte = r.body_text();
            // Sans la version, qui n'apprend rien.
            let fin = texte.find(" (version ").unwrap_or(texte.len());
            return Err(anyhow!("{}", texte[..fin].trim()));
        }
        Ok(r.body_text())
    }

    /// Noms, types et lignes d'une requete de lecture.
    fn table(&mut self, sql: &str) -> Result<(Vec<Colonne>, String)> {
        let reponse = self.envoyer(&format!("{sql}\nFORMAT TSVWithNamesAndTypes"), true)?;
        let mut l = reponse.splitn(3, '\n');
        let mut entete = || -> Vec<String> {
            let l = l.next().unwrap_or_default();
            l.split('\t').filter_map(lire_champ).collect()
        };
        let (noms, genres) = (entete(), entete());
        let colonnes = noms
            .iter()
            .zip(&genres)
            .map(|(n, g)| colonne(n, g))
            .collect();
        Ok((colonnes, l.next().unwrap_or_default().to_string()))
    }

    /// Prepare les donnees d'un essai.
    #[cfg(test)]
    pub(crate) fn lot(&mut self, sql: &str) -> Result<()> {
        self.envoyer(sql, false).map(|_| ())
    }
}

impl Base for ClickHouse {
    fn dialecte(&self) -> &'static dyn Dialecte {
        &Langue
    }

    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        let (colonnes, _) = self.table(&format!("SELECT * FROM (\n{sql}\n) AS q LIMIT 0"))?;
        Ok(colonnes)
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        let (colonnes, lignes) = self.table(sql)?;
        let ligne = |l: &str| -> Rangee {
            l.split('\t')
                .zip(&colonnes)
                .map(|(v, c)| {
                    let v = lire_champ(v);
                    match c.classe {
                        Classe::Instant => v.map(dater),
                        _ => v,
                    }
                })
                .collect()
        };
        Ok(lignes.lines().take(max).map(ligne).collect())
    }

    fn ecrire(&mut self, _: &[String]) -> Result<()> {
        bail!("urbex only reads from ClickHouse: dbxoutput is not supported.")
    }
}

pub struct Langue;

impl Langue {
    /// La date et heure comme [`dater`] la rend.
    fn instant_ecrit(&self, nom: &str) -> String {
        format!("concat(toString(toTimeZone({nom}, 'UTC')), '+00')")
    }

    /// Texte d'une colonne, tel qu'urbex le lit ; une valeur vide y est absente.
    fn texte(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        Some(match c.classe {
            Classe::Texte => format!("nullIf(toString({nom}), '')"),
            Classe::Instant => self.instant_ecrit(&nom),
            Classe::Autre | Classe::Convertie => return None,
            _ => format!("toString({nom})"),
        })
    }

    /// La valeur d'une colonne de nombres, et la condition qu'elle soit finie.
    fn valeur(&self, c: &Colonne) -> (String, Option<String>) {
        let nom = self.nom(&c.nom);
        match c.classe {
            // 0.1 sur 4 octets n'est pas 0.1 : urbex compare son ecriture.
            Classe::Simple => {
                let v = format!("toFloat64(toString({nom}))");
                (v, Some(format!("isFinite({nom})")))
            }
            Classe::Double => (nom.clone(), Some(format!("isFinite({nom})"))),
            _ => (nom, None),
        }
    }
}

impl Dialecte for Langue {
    fn nom(&self, s: &str) -> String {
        format!("`{}`", s.replace('\\', "\\\\").replace('`', "\\`"))
    }

    fn litteral(&self, s: &str) -> String {
        format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
    }

    /// Sans fuseau dit, ClickHouse lit un texte dans celui de la colonne.
    fn instant(&self, utc: &str) -> String {
        format!("toDateTime64({}, 3, 'UTC')", self.litteral(utc))
    }

    fn en_texte(&self, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match c.classe {
            Classe::Convertie => None,
            Classe::Instant => Some(self.instant_ecrit(&nom)),
            _ => Some(format!("toString({nom})")),
        }
    }

    fn vrai(&self) -> &'static str {
        "1"
    }

    fn faux(&self) -> &'static str {
        "0"
    }

    fn non(&self, condition: &str) -> String {
        format!("NOT ifNull(({condition}), 0)")
    }

    fn presente(&self, c: &Colonne) -> Option<String> {
        Some(format!("{} IS NOT NULL", self.texte(c)?))
    }

    fn nombre(&self, c: &Colonne, op: &str, n: &Nb, strict: bool) -> Option<String> {
        let ecrit = nombre(n);
        if c.classe == Classe::Decimal {
            // Compare a un flottant, un decimal perdrait sa precision.
            let decimales = ecrit.split_once('.').map_or(0, |d| d.1.len());
            if ecrit.contains(['e', 'E']) || decimales > 20 {
                return None;
            }
            let nom = self.nom(&c.nom);
            return Some(format!(
                "toDecimal256({nom}, 20) {op} toDecimal256('{ecrit}', 20)"
            ));
        }
        let (v, fini) = self.valeur(c);
        let t = format!("{v} {op} {ecrit}");
        let ordre = !matches!(op, "=" | "<>");
        Some(match fini {
            Some(f) if strict && op != "=" => format!("({t} AND {f})"),
            // Pour `search`, `nan` et `inf` sont des textes, ranges apres les
            // nombres ; ClickHouse ne les compare a rien.
            Some(f) if ordre => {
                let l = self.litteral(&ecrit);
                let nom = self.nom(&c.nom);
                format!("if({f}, {t}, toString({nom}) {op} {l})")
            }
            _ => t,
        })
    }

    fn sans_casse(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let l = self.litteral(v);
        match c.classe {
            Classe::Date | Classe::Instant => Some(format!("{} {op} {l}", self.texte(c)?)),
            Classe::Texte | Classe::Booleen if matches!(op, "=" | "<>") => {
                Some(format!("lower({}) {op} {l}", self.texte(c)?))
            }
            _ => None,
        }
    }

    fn motif(&self, c: &Colonne, egal: bool, motif: &str) -> Option<String> {
        let non = if egal { "" } else { "NOT " };
        let l = self.litteral(&like(motif, "%_"));
        Some(format!("lower({}) {non}LIKE {l}", self.texte(c)?))
    }

    fn exacte(&self, c: &Colonne, op: &str, v: &str) -> Option<String> {
        let l = self.litteral(v);
        match c.classe {
            // Sans `nullIf`, un index peut servir.
            Classe::Texte if op == "=" && !v.is_empty() => {
                Some(format!("toString({}) = {l}", self.nom(&c.nom)))
            }
            Classe::Texte | Classe::Booleen | Classe::Date | Classe::Instant => {
                Some(format!("{} {op} {l}", self.texte(c)?))
            }
            _ => None,
        }
    }

    fn cle(&self, c: &Colonne) -> Option<String> {
        self.texte(c)
    }

    fn cle_absente(&self) -> &'static str {
        "CAST(NULL AS Nullable(String))"
    }

    fn mesure(&self, m: Mesure, c: &Colonne) -> Option<String> {
        let nom = self.nom(&c.nom);
        match m {
            Mesure::Compte if c.classe == Classe::Texte => {
                return Some(format!("count({})", self.texte(c)?))
            }
            Mesure::Compte => return Some(format!("count({nom})")),
            Mesure::Distinctes => return Some(format!("uniqExact({})", self.texte(c)?)),
            Mesure::Min | Mesure::Max if matches!(c.classe, Classe::Date | Classe::Instant) => {
                let f = if m == Mesure::Min { "min" } else { "max" };
                let v = format!("{f}({nom})");
                return Some(match c.classe {
                    Classe::Instant => self.instant_ecrit(&v),
                    _ => format!("toString({v})"),
                });
            }
            _ if !c.classe.numerique() => return None,
            _ => {}
        }
        // `nan` et l'infini sont des textes pour urbex : ils ne comptent pas.
        let (v, fini) = self.valeur(c);
        let v = match fini {
            Some(f) => format!("if({f}, {v}, NULL)"),
            None => v,
        };
        Some(match m {
            Mesure::Nombres => format!("count({v})"),
            // Un entier deborderait de sa taille.
            Mesure::Somme if c.classe == Classe::Entier => {
                format!("sum(toDecimal256({v}, 0))")
            }
            Mesure::Somme => format!("sum({v})"),
            Mesure::Decimales => match c.classe {
                Classe::Entier => "0".into(),
                Classe::Decimal => format!(
                    "max(if(position(toString({nom}), '.') > 0, \
                     length(toString({nom})) - position(toString({nom}), '.'), 0))"
                ),
                // L'ecriture d'un flottant ne se compte pas simplement.
                _ => return None,
            },
            Mesure::Carres => format!("sum(toFloat64({v}) * toFloat64({v}))"),
            Mesure::Min => format!("toString(min({v}))"),
            _ => format!("toString(max({v}))"),
        })
    }

    fn texte_ou(&self, c: Option<&Colonne>, sinon: &str) -> String {
        let sinon = self.litteral(sinon);
        match c {
            Some(c) => format!(
                "coalesce(nullIf(toString({}), ''), {sinon})",
                self.nom(&c.nom)
            ),
            None => format!("toString({sinon})"),
        }
    }

    fn epoque(&self, c: &Colonne, decalage: i32) -> Option<String> {
        let nom = self.nom(&c.nom);
        if c.classe.numerique() {
            return Some(format!("floor(toFloat64({nom}) * 1000) / 1000"));
        }
        let (instant, decalage) = match c.classe {
            Classe::Instant => (format!("toDateTime64({nom}, 3)"), 0),
            Classe::Date => (format!("toDateTime64({nom}, 3, 'UTC')"), decalage),
            _ => return None,
        };
        let secondes = format!("toUnixTimestamp64Milli({instant}) / 1000");
        Some(match decalage {
            0 => secondes,
            m => format!("{secondes} - {}", i64::from(m) * 60),
        })
    }

    fn finie(&self, c: &Colonne) -> Option<String> {
        matches!(c.classe, Classe::Double | Classe::Simple)
            .then(|| format!("isFinite({})", self.nom(&c.nom)))
    }

    fn intervalle(&self, c: &Colonne, pas: f64) -> Option<String> {
        let (v, _) = self.valeur(c);
        Some(format!("floor(toFloat64({v}) / {pas} + 1e-9) * {pas}"))
    }

    /// Une requete qui en entoure une autre peut oublier son ordre.
    fn perd_l_ordre(&self) -> bool {
        true
    }

    fn premieres_triees(&self, sql: &str, n: usize) -> String {
        // Une requete deja bornee ne se borne qu'en l'entourant.
        let borne = sql
            .split_whitespace()
            .any(|m| m.eq_ignore_ascii_case("limit"));
        match borne {
            true => format!("SELECT * FROM ({sql}\n) AS q LIMIT {n}"),
            false => format!("{sql}\nLIMIT {n}"),
        }
    }

    fn premieres(&self, de: &str, n: usize) -> String {
        format!("SELECT * FROM {de} LIMIT {n}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_reponse_se_relit_avec_ses_types() {
        assert_eq!(lire_champ("a\\tb\\\\n\\n'").as_deref(), Some("a\tb\\n\n'"));
        assert_eq!(lire_champ("\\N"), None);
        let c = colonne("t", "LowCardinality(Nullable(String))");
        assert_eq!(c.classe, Classe::Texte);
        let c = colonne("m", "Nullable(Decimal(10, 2))");
        assert_eq!((c.classe, c.echelle), (Classe::Decimal, 2));
        let c = colonne("d", "DateTime64(3, \\'Europe/Paris\\')");
        assert_eq!((c.classe, c.situee), (Classe::Instant, true));
        assert_eq!(colonne("a", "Array(String)").classe, Classe::Autre);
        assert_eq!(
            dater("2026-01-05T10:00:00.5Z".into()),
            "2026-01-05 10:00:00.5+00"
        );
        assert_eq!(Langue.nom("a`b"), "`a\\`b`");
        assert_eq!(Langue.litteral("l'x\\"), "'l\\'x\\\\'");
    }
}
