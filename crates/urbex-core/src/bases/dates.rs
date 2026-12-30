//! Dates d'une base rendues a l'heure du serveur (`localTimezoneConversionEnabled`).

use super::dialecte::Dialecte;
use super::objets::Sortie;
use super::{Base, Classe, Colonne, Rangee};
use crate::time::{fuseau_du_serveur, Fuseau};
use anyhow::Result;
use chrono::{Datelike, NaiveDateTime};

/// `2026-01-05 10:00:00.5`, lue dans un fuseau, a l'heure du serveur. Une autre
/// ecriture reste telle quelle.
pub fn convertir(v: String, fuseau: Fuseau) -> String {
    const FORME: &str = "%Y-%m-%d %H:%M:%S";
    let (secondes, fraction) = v.split_at(v.find('.').unwrap_or(v.len()));
    let Ok(d) = NaiveDateTime::parse_from_str(secondes, FORME) else {
        return v;
    };
    let t = crate::time::locale(fuseau.instant(d));
    // Une borne comme 9999-12-31 ne sort pas du calendrier.
    if !(1..=9999).contains(&t.year()) {
        return v;
    }
    format!("{}{fraction}", t.format(FORME))
}

/// Une base dont les dates sans fuseau se lisent a l'heure du serveur.
pub struct Convertie {
    base: Box<dyn Base>,
    fuseau: Fuseau,
}

impl Convertie {
    pub fn new(base: Box<dyn Base>, fuseau: Fuseau) -> Convertie {
        Convertie { base, fuseau }
    }
}

impl Base for Convertie {
    fn dialecte(&self) -> &'static dyn Dialecte {
        self.base.dialecte()
    }

    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        let mut l = self.base.decrire(sql)?;
        for c in l.iter_mut() {
            if c.classe == Classe::Instant && !c.situee {
                c.classe = Classe::Convertie;
            }
        }
        Ok(l)
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        let colonnes = self.decrire(sql)?;
        let mut l = self.base.lire(sql, max)?;
        for (i, _) in colonnes
            .iter()
            .enumerate()
            .filter(|(_, c)| c.classe == Classe::Convertie)
        {
            for v in l.iter_mut().filter_map(|r| r.get_mut(i)) {
                *v = v.take().map(|v| convertir(v, self.fuseau));
            }
        }
        Ok(l)
    }

    fn ecrire(&mut self, textes: &[String]) -> Result<()> {
        self.base.ecrire(textes)
    }

    fn inscrire(&mut self, s: &Sortie, colonnes: &[Colonne], lignes: &[Rangee]) -> Result<()> {
        self.base.inscrire(s, colonnes, lignes)
    }

    fn traduit(&self) -> bool {
        self.base.traduit()
    }
}

/// Date qu'attend une colonne pour un instant en millisecondes. `None` : la
/// colonne n'est pas une date. `fuseau` : celui de la base, sinon du serveur.
pub fn ecrite(ms: i64, c: &Colonne, fuseau: Option<Fuseau>) -> Option<String> {
    let t = chrono::DateTime::from_timestamp_millis(ms)?;
    // Une colonne qui porte son fuseau recoit l'instant en UTC.
    let f = match c.situee {
        true => Fuseau::Fixe(0),
        false => fuseau.unwrap_or_else(fuseau_du_serveur),
    };
    let t = f.date(t);
    match c.classe {
        Classe::Date => Some(t.format("%Y-%m-%d").to_string()),
        Classe::Instant => Some(t.format("%Y-%m-%d %H:%M:%S%.3f").to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_date_change_de_fuseau_dans_les_deux_sens() {
        let paris = Fuseau::lire("Europe/Paris").unwrap();
        // Les tests tournent en UTC.
        let lue = |v: &str| convertir(v.to_string(), paris);
        assert_eq!(
            lue("2026-07-01 01:30:00.123456"),
            "2026-06-30 23:30:00.123456"
        );
        assert_eq!(lue("2026-01-05 10:00:00"), "2026-01-05 09:00:00");
        for v in ["2026-01-05", "infinity", "0044-03-15 10:00:00 BC"] {
            assert_eq!(lue(v), v);
        }
        let ouest = Fuseau::Fixe(-300);
        let borne = "9999-12-31 23:59:59.9";
        assert_eq!(convertir(borne.into(), ouest), borne);

        let ms = 1_782_862_200_123;
        let mut c = Colonne::new("t", Classe::Instant);
        let ecrit = |c: &Colonne| ecrite(ms, c, Some(paris)).unwrap();
        assert_eq!(ecrit(&c), "2026-07-01 01:30:00.123");
        c.situee = true;
        assert_eq!(ecrit(&c), "2026-06-30 23:30:00.123");
        assert_eq!(ecrit(&Colonne::new("j", Classe::Date)), "2026-07-01");
        assert_eq!(ecrite(ms, &Colonne::new("n", Classe::Entier), None), None);
    }
}
