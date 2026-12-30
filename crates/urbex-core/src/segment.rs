//! Words of an event, as the index stores them.
//!
//! A word is a sequence of letters and digits, in lower case: everything else
//! separates. A search sets aside the events that do not have its words, then
//! rereads the raw text of those that remain.

use crate::langage::Nb;

/// A longer word is not indexed: searching for it would only set events aside
/// wrongly.
const LONGUEUR_MAX: usize = 40;

/// Indexed words of a text, without those the index ignores.
pub fn jetons(texte: &str) -> impl Iterator<Item = String> + '_ {
    texte
        .split(|c: char| !c.is_alphanumeric())
        .filter(|m| !m.is_empty())
        .map(|m| m.chars().flat_map(char::to_lowercase).collect::<String>())
        .filter(|m| m.len() < LONGUEUR_MAX)
}

/// Short form of the numbers a text writes differently: `200.0`, `1e3`, `007`. A
/// field value is always a whole sequence of these characters, because what bounds
/// it is not part of them.
pub fn nombres(texte: &str) -> impl Iterator<Item = String> + '_ {
    texte
        .split(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c)))
        .filter(|s| peut_changer(s))
        .filter_map(|s| {
            let court = Nb::lire(s)?.court();
            (court != s).then_some(court)
        })
}

/// Quickly sets aside what is not a number, or is already written in its shortest
/// form.
fn peut_changer(s: &str) -> bool {
    let corps = s.strip_prefix(['-', '+']).unwrap_or(s).as_bytes();
    if !matches!(corps.first(), Some(b'0'..=b'9' | b'.')) {
        return false;
    }
    // An integer of fewer than sixteen digits is exact in floating point.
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
        // The quick sort only sets aside what would give nothing.
        for t in "0 -0 00 7 -7 +7 .5 5. -.5 . - + 1e2 1e x e5 inf nan NaN 1x 0x1 12345678901234567 123456789012345 1.0"
            .split(' ')
        {
            let lent = Nb::lire(t).map(|n| n.court()).filter(|c| c != t);
            assert_eq!(nombres(t).next(), lent, "{t}");
        }
    }
}
