//! Mots d'un evenement, tels que l'index les range.
//!
//! Un mot est une suite de lettres et de chiffres, en minuscules : tout le reste
//! separe. Une recherche ecarte les evenements qui n'ont pas ses mots, puis
//! relit le texte brut de ceux qui restent.

use crate::langage::Nb;

/// Un mot plus long n'est pas indexe : le chercher n'ecarterait que des
/// evenements a tort.
const LONGUEUR_MAX: usize = 40;

/// Mots indexes d'un texte, sans ceux que l'index ignore.
pub fn jetons(texte: &str) -> impl Iterator<Item = String> + '_ {
    texte
        .split(|c: char| !c.is_alphanumeric())
        .filter(|m| !m.is_empty())
        .map(|m| m.chars().flat_map(char::to_lowercase).collect::<String>())
        .filter(|m| m.len() < LONGUEUR_MAX)
}

/// Forme courte des nombres qu'un texte ecrit autrement : `200.0`, `1e3`,
/// `007`. Une valeur de champ est toujours une suite entiere de ces
/// caracteres, car ce qui la borne n'en fait pas partie.
pub fn nombres(texte: &str) -> impl Iterator<Item = String> + '_ {
    texte
        .split(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c)))
        .filter(|s| peut_changer(s))
        .filter_map(|s| {
            let court = Nb::lire(s)?.court();
            (court != s).then_some(court)
        })
}

/// Ecarte vite ce qui n'est pas un nombre, ou s'ecrit deja au plus court.
fn peut_changer(s: &str) -> bool {
    let corps = s.strip_prefix(['-', '+']).unwrap_or(s).as_bytes();
    if !matches!(corps.first(), Some(b'0'..=b'9' | b'.')) {
        return false;
    }
    // Un entier de moins de seize chiffres est exact en virgule flottante.
    let court = !s.starts_with('+') && corps[0] != b'0' && corps.len() < 16;
    !court || corps.iter().any(|c| !c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn les_mots_se_separent_sur_tout_ce_qui_n_est_ni_lettre_ni_chiffre() {
        let l = |t| jetons(t).collect::<Vec<_>>();
        assert_eq!(
            l("status=200 a&b[É_x]"),
            ["status", "200", "a", "b", "é", "x"]
        );
        assert!(l(&"a".repeat(40)).is_empty());
    }

    #[test]
    fn les_nombres_ont_une_forme_courte() {
        let l = nombres("a=200.0 b=200 c=1e3 d=-007 e=1.2.3.4 f=x1 t=12:30.50");
        assert_eq!(l.collect::<Vec<_>>(), ["200", "1000", "-7", "30.5"]);
        // Le tri rapide n'ecarte que ce qui ne donnerait rien.
        for t in "0 -0 00 7 -7 +7 .5 5. -.5 . - + 1e2 1e x e5 inf nan NaN 1x 0x1 12345678901234567 123456789012345 1.0"
            .split(' ')
        {
            let lent = Nb::lire(t).map(|n| n.court()).filter(|c| c != t);
            assert_eq!(nombres(t).next(), lent, "{t}");
        }
    }
}
