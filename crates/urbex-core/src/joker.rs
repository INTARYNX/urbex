//! Les jokers des termes de recherche : `*` et `?`.
//!
//! Splunk autorise des jokers dans les termes de recherche : `err*`
//! designe tous les mots qui commencent par « err », `w?b` les mots de
//! trois lettres commencant par « w » et finissant par « b ».
//!
//! Le moteur travaille sur des valeurs deja segmentees : un joker porte
//! donc sur un mot, pas sur une phrase. C'est la meme limite que celle de
//! la recherche plein texte.

/// Vrai si la valeur contient un joker.
pub fn contient_joker(valeur: &str) -> bool {
    valeur.contains('*') || valeur.contains('?')
}

/// Convertit un motif a jokers en expression reguliere.
///
/// Le motif produit n'est **pas ancre** : il sert a reduire les candidats
/// dans l'index, qui cherche une correspondance partielle. L'exactitude est
/// assuree ensuite par `suit_joker`, qui compare la valeur entiere.
///
/// Le moteur d'index de tantivy refuse les ancres `^` et `$` : un motif
/// ancre y serait silencieusement ignore.
///
/// Seuls `*` et `?` gardent leur sens ; le reste est echappe. `err*`
/// devient `err.*`.
pub fn joker_vers_regex(motif: &str) -> String {
    let mut out = String::new();
    for c in motif.chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            _ => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out
}

/// Vrai si la valeur correspond au motif a jokers.
///
/// La comparaison est sensible a la casse, comme celle des champs
/// extraits. Le motif doit correspondre a la valeur **entiere**.
pub fn suit_joker(valeur: &str, motif: &str) -> bool {
    let motif: Vec<char> = motif.chars().collect();
    let valeur: Vec<char> = valeur.chars().collect();
    compare(&motif, &valeur)
}

/// Vrai si la valeur correspond au motif a jokers, sans tenir compte de la
/// casse.
///
/// C'est la regle de la recherche plein texte : l'index est en minuscules.
pub fn suit_joker_sans_casse(valeur: &str, motif: &str) -> bool {
    let motif: Vec<char> = motif.to_lowercase().chars().collect();
    let valeur: Vec<char> = valeur.to_lowercase().chars().collect();
    compare(&motif, &valeur)
}

/// Compare une valeur a un motif a jokers.
///
/// Le `*` absorbe un nombre quelconque de caracteres, le `?` exactement
/// un. L'algorithme revient en arriere sur le dernier `*` rencontre.
fn compare(motif: &[char], valeur: &[char]) -> bool {
    let mut m = 0usize;
    let mut v = 0usize;
    // Position du dernier `*` rencontre et du caractere qu'il absorbait.
    let mut etoile: Option<(usize, usize)> = None;
    while v < valeur.len() {
        if m < motif.len() && (motif[m] == '?' || motif[m] == valeur[v]) {
            m += 1;
            v += 1;
        } else if m < motif.len() && motif[m] == '*' {
            etoile = Some((m, v));
            m += 1;
        } else if let Some((sm, sv)) = etoile {
            // Le `*` absorbe un caractere de plus.
            m = sm + 1;
            v = sv + 1;
            etoile = Some((sm, v));
        } else {
            return false;
        }
    }
    // Les `*` de la fin peuvent absorber une chaine vide.
    while m < motif.len() && motif[m] == '*' {
        m += 1;
    }
    m == motif.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detecte_un_joker() {
        assert!(contient_joker("err*"));
        assert!(contient_joker("w?b"));
        assert!(!contient_joker("erreur"));
    }

    #[test]
    fn convertit_un_motif_en_expression_reguliere() {
        assert_eq!(joker_vers_regex("err*"), "err.*");
        assert_eq!(joker_vers_regex("w?b"), "w.b");
        assert_eq!(joker_vers_regex("a.b"), "a\\.b");
    }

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

    #[test]
    fn compare_sans_tenir_compte_de_la_casse() {
        assert!(suit_joker_sans_casse("Erreur", "err*"));
        assert!(!suit_joker("Erreur", "err*"));
    }
}
