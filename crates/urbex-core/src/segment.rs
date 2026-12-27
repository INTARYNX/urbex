//! Segmentation d'un événement brut en tokens indexables.
//!
//! Splunk découpe une ligne sur des caractères « breakers » : des breakers
//! mineurs (qui séparent les mots d'un terme composé) et des breakers majeurs
//! (qui séparent les mots). Le découpage produit le lexique qui alimente
//! l'index inversé ; la recherche rejoue ensuite un filtrage sur l'événement
//! brut, car un token peut n'apparaître qu'en sous-chaîne.

/// Breakers mineurs : / : = @ . - $ # % \ _ +
pub const MINOR_BREAKERS: &[char] = &['/', ':', '=', '@', '.', '-', '$', '#', '%', '\\', '_', '+'];

/// Breakers majeurs : séparateurs de mots.
pub const MAJOR_BREAKERS: &[char] = &[
    '\r', '\n', '\t', ' ', '[', ']', '<', '>', '(', ')', '{', '}', '|', '!', ';', ',', '\'', '"',
];

fn is_breaker(c: char) -> bool {
    MINOR_BREAKERS.contains(&c) || MAJOR_BREAKERS.contains(&c)
}

/// Découpe un texte en tokens indexables (ordre conservé, doublons conservés).
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if is_breaker(c) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Terme composé « champ::valeur », forme des termes de lexique pour les
/// champs indexés (host::web01). La partie gauche doit être un identifiant.
pub fn compound_term(field: &str, value: &str) -> String {
    format!("{field}::{value}")
}

/// Analyse une ligne « champ=valeur » en paires (champ, valeur).
/// Utilisé par l'extraction index-time de type key/value.
pub fn parse_kv(line: &str, delims: &[char]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut parts: Vec<String> = Vec::new();
    for c in line.chars() {
        // Le signe egal reste dans le segment : il separe la cle de la
        // valeur. Les autres separateurs decoupent les paires.
        if c != '=' && delims.contains(&c) {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    parts.push(cur);
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                out.push((k.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_splits_on_minor_and_major_breakers() {
        // 127.0.0.1 - mm [24/Jun/2016:18:11:03.404 +0200]
        let t = tokenize("127.0.0.1 - mm [24/Jun/2016:18:11:03.404 +0200]");
        assert_eq!(t[0], "127");
        assert!(t.contains(&"0".to_string()));
        assert!(t.contains(&"mm".to_string()));
        assert!(t.contains(&"0200".to_string()));
    }

    #[test]
    fn tokenize_keeps_compound_alnum_tokens() {
        let t = tokenize("status=200 level=error");
        assert_eq!(t, vec!["status", "200", "level", "error"]);
    }

    #[test]
    fn parse_kv_extracts_pairs() {
        let kv = parse_kv("a=1; b=2", &[';', ' ']);
        assert_eq!(kv, vec![("a".into(), "1".into()), ("b".into(), "2".into())]);
    }
}
