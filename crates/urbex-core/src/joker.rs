//! Wildcards of search terms: `*` and `?`.
//!
//! Splunk allows wildcards in search terms: `err*` designates all the words that
//! start with "err", `w?b` the three-letter words starting with "w" and ending with
//! "b".
//!
//! The engine works on already segmented values: a wildcard therefore bears on a
//! word, not on a sentence. This is the same limit as that of full-text search.

/// True if the value matches the wildcard pattern.
///
/// The comparison is case sensitive, like that of extracted fields. The pattern
/// must match the **whole** value.
pub fn suit_joker(valeur: &str, motif: &str) -> bool {
    let motif: Vec<char> = motif.chars().collect();
    let valeur: Vec<char> = valeur.chars().collect();
    compare(&motif, &valeur)
}

/// Compares a value with a wildcard pattern.
///
/// `*` absorbs any number of characters, `?` exactly one. The algorithm backtracks
/// on the last `*` met.
fn compare(motif: &[char], valeur: &[char]) -> bool {
    let mut m = 0usize;
    let mut v = 0usize;
    // Position of the last `*` met and of the character it was absorbing.
    let mut etoile: Option<(usize, usize)> = None;
    while v < valeur.len() {
        if m < motif.len() && (motif[m] == '?' || motif[m] == valeur[v]) {
            m += 1;
            v += 1;
        } else if m < motif.len() && motif[m] == '*' {
            etoile = Some((m, v));
            m += 1;
        } else if let Some((sm, sv)) = etoile {
            // `*` absorbs one more character.
            m = sm + 1;
            v = sv + 1;
            etoile = Some((sm, v));
        } else {
            return false;
        }
    }
    // The trailing `*` can absorb an empty string.
    while m < motif.len() && motif[m] == '*' {
        m += 1;
    }
    m == motif.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_un_motif_a_jokers() {
        assert!(suit_joker("erreur", "err*"));
        assert!(suit_joker("erreur", "*rreur"));
        assert!(suit_joker("erreur", "*rr*"));
        assert!(suit_joker("web", "w?b"));
        assert!(!suit_joker("web", "w?c"));
        assert!(!suit_joker("erreur", "err"));
        assert!(suit_joker("", "*"));
        assert!(suit_joker("abc", "a*c"));
        assert!(!suit_joker("abc", "a*d"));
    }
}
