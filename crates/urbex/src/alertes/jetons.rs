//! Variables `$nom$` des messages et des parametres d'action.

use std::collections::BTreeMap;
use urbex_core::langage::temps::strftime;

#[derive(Default)]
pub struct Jetons {
    pub valeurs: BTreeMap<String, String>,
    /// Champs du premier resultat, pour `$result.champ$`.
    pub premier: BTreeMap<String, String>,
    /// Instant du declenchement, pour `$time:format$`.
    pub instant: f64,
}

impl Jetons {
    /// Remplace chaque variable ; une variable inconnue devient vide. Un `$`
    /// qui n'en ouvre pas une reste tel quel.
    pub fn remplacer(&self, texte: &str) -> String {
        let (mut out, mut reste) = (String::new(), texte);
        while let Some(i) = reste.find('$') {
            out += &reste[..i];
            reste = &reste[i + 1..];
            let nom = reste.find('$').map(|j| &reste[..j]);
            match nom.filter(|n| est_un_nom(n)) {
                Some(n) => {
                    out += &self.valeur(n);
                    reste = &reste[n.len() + 1..];
                }
                None => out.push('$'),
            }
        }
        out + reste
    }

    fn valeur(&self, nom: &str) -> String {
        if let Some(champ) = nom.strip_prefix("result.") {
            return self.premier.get(champ).cloned().unwrap_or_default();
        }
        if let Some(format) = nom.strip_prefix("time:") {
            return strftime(self.instant, format).unwrap_or_default();
        }
        self.valeurs.get(nom).cloned().unwrap_or_default()
    }
}

/// Un champ ou un format de date admet des espaces, un autre nom non.
fn est_un_nom(n: &str) -> bool {
    if n.contains(['\n', '\r']) {
        return false;
    }
    n.starts_with("result.")
        || n.starts_with("time:")
        || (n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && n.chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_variables_sont_remplacees_une_seule_fois() {
        let j = Jetons {
            valeurs: BTreeMap::from([
                ("name".into(), "Trop $app$".into()),
                ("app".into(), "web".into()),
            ]),
            premier: BTreeMap::from([("code client".into(), "42".into())]),
            instant: 1_797_724_800.0,
        };
        for (texte, attendu) in [
            ("[$name$] $app$", "[Trop $app$] web"),
            ("$result.code client$ $result.absent$.", "42 ."),
            ("de 5$ a 6$ pour $app$", "de 5$ a 6$ pour web"),
            ("$inconnu$|$time:%Y-%m-%d$|$", "|2026-12-20|$"),
            ("", ""),
        ] {
            assert_eq!(j.remplacer(texte), attendu);
        }
    }
}
