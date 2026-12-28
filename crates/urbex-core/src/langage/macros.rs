//! Macros de `macros.conf` et recherches sauvegardees, developpees dans le
//! texte de la recherche avant son decoupage en commandes.

use super::expr::{self, T};
use super::{completer, decouper, mots, nu, sans_commentaires, Ligne, Options, Periode, Val};
use crate::backend::Backend;
use crate::config::booleen;
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeSet;

/// Profondeur maximale de macros imbriquees, celle de Splunk.
const PROFONDEUR: usize = 100;
/// Taille maximale du texte produit par une recherche.
const TAILLE: usize = 1 << 20;

/// Remplace chaque macro entre accents graves, hors des guillemets.
pub(super) fn developper(b: &dyn Backend, texte: &str) -> Result<String> {
    etendre(b, texte, 0, &mut TAILLE.clone())
}

fn etendre(b: &dyn Backend, texte: &str, niveau: usize, reste: &mut usize) -> Result<String> {
    if niveau > PROFONDEUR {
        bail!("Error in 'SearchParser': Reached maximum recursion depth ({PROFONDEUR}) while expanding macros. Check for infinitely recursive macro definitions.");
    }
    let texte = sans_commentaires(texte)?;
    let mut out = String::new();
    let mut suite = texte.as_str();
    while let Some(i) = accent(suite) {
        let apres = &suite[i + 1..];
        let j = accent(apres).ok_or_else(|| {
            anyhow!("Error in 'SearchParser': Missing a closing tick mark for macro expansion.")
        })?;
        out += &suite[..i];
        let corps = remplacer(b, apres[..j].trim())?;
        *reste = reste.checked_sub(corps.len()).ok_or_else(|| {
            anyhow!("Error in 'SearchParser': The expanded macros exceed {TAILLE} characters.")
        })?;
        out += &etendre(b, &corps, niveau + 1, reste)?;
        suite = &apres[j + 1..];
    }
    Ok(out + suite)
}

/// Premier accent grave hors des guillemets.
fn accent(s: &str) -> Option<usize> {
    let mut position = None;
    super::balayer(s, |i, c| {
        if c == '`' && position.is_none() {
            position = Some(i);
        }
    });
    position
}

fn nom_valide(nom: &str) -> Result<()> {
    let permis = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    if nom.is_empty() || !nom.chars().all(permis) {
        bail!("Error in 'SearchParser': The name '{nom}' is invalid. Macro and argument names might only include alphanumerics, '_' and '-'.");
    }
    Ok(())
}

/// Texte d'un appel `nom` ou `nom(arguments)`.
fn remplacer(b: &dyn Backend, appel: &str) -> Result<String> {
    if appel.is_empty() {
        bail!("Error in 'SearchParser': You must provide a macro expression.");
    }
    let invalide = |raison: &str| {
        anyhow!("Error in 'SearchParser': The macro expression '{appel}' is invalid. {raison}")
    };
    let (nom, recus) = match appel.split_once('(') {
        None => (appel, Vec::new()),
        Some((nom, l)) => {
            let l = l
                .strip_suffix(')')
                .ok_or_else(|| invalide("Expected closing ')'."))?;
            nom_valide(nom)?;
            (nom, arguments(l)?)
        }
    };
    nom_valide(nom)?;
    let stanza = match recus.len() {
        0 => nom.to_string(),
        n => format!("{nom}({n})"),
    };
    let conf = b
        .macro_de(&stanza)
        .filter(|m| !m.get("disabled").is_some_and(|v| booleen(v)));
    let Some(conf) = conf else {
        // Splunk livre celle-ci pour commenter une recherche.
        if stanza == "comment(1)" {
            return Ok(String::new());
        }
        bail!("Error in 'SearchParser': The search specifies a macro '{nom}' that cannot be found. Reasons include: the macro name is misspelled, you do not have \"read\" permission for the macro, or the macro has not been shared with this application. Click Settings, Advanced search, Search Macros to view macro information.");
    };
    let cle = |c: &str| conf.get(c).map_or("", |v| v.trim());
    let definition = cle("definition");
    if definition.is_empty() {
        bail!("Error in 'SearchParser': Unable to find a definition for macro '{nom}'. It is expected in the 'definition' conf key.");
    }

    let noms: Vec<&str> = match recus.len() {
        0 => Vec::new(),
        _ => cle("args").split(',').map(str::trim).collect(),
    };
    let nommes = recus.iter().filter(|(n, _)| n.is_some()).count();
    if nommes != 0 && nommes != recus.len() {
        return Err(invalide(
            "All arguments must be named or none can be named.",
        ));
    }
    let attendus: BTreeSet<&str> = noms.iter().copied().collect();
    let donnes: BTreeSet<&str> = recus.iter().filter_map(|(n, _)| n.as_deref()).collect();
    if noms.len() != recus.len() || (nommes != 0 && donnes != attendus) {
        return Err(invalide("The argument list does not match the definition."));
    }
    let valeurs: Vec<(&str, &str)> = recus
        .iter()
        .zip(&noms)
        .map(|((n, v), position)| (n.as_deref().unwrap_or(position), v.as_str()))
        .collect();

    valider(cle("validation"), cle("errormsg"), &valeurs).map_err(|m| {
        anyhow!("Error in 'SearchParser': Encountered the following error while validating macro '{appel}': {m}.")
    })?;
    let texte = substituer(definition, |n| {
        let v = valeurs.iter().find(|(x, _)| *x == n);
        v.map(|(_, v)| v.to_string())
    });
    if !booleen(cle("iseval")) {
        return Ok(texte);
    }
    match expr::analyser(&texte).map(|e| e.calc(&Ligne::new())) {
        Ok(Val::Txt(s)) => Ok(s),
        _ => bail!("Error in 'SearchParser': The definition of macro '{nom}' is expected to be an eval expression that returns a string."),
    }
}

/// Un argument recu : son nom eventuel et sa valeur.
type Argument = (Option<String>, String);

/// Arguments separes par des virgules, hors guillemets et parentheses. Les
/// guillemets disparaissent, comme les parentheses qui entourent tout.
fn arguments(s: &str) -> Result<Vec<Argument>> {
    if s.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut nom = None;
    let mut mot = String::new();
    // Longueur a garder : un blanc final hors guillemets est retire.
    let mut utile = 0;
    let (mut cite, mut echap, mut n) = (false, false, 0i32);
    let finir = |nom: &mut Option<String>, mot: &mut String, utile: &mut usize| {
        mot.truncate(*utile);
        *utile = 0;
        (nom.take(), sans_parentheses(std::mem::take(mot)))
    };
    for c in s.chars() {
        if echap {
            echap = false;
            if c != '"' {
                mot.push('\\');
            }
            mot.push(c);
        } else if c == '\\' {
            echap = true;
            continue;
        } else if c == '"' {
            cite = !cite;
        } else if !cite && n == 0 && c == ',' {
            out.push(finir(&mut nom, &mut mot, &mut utile));
            continue;
        } else if !cite && n == 0 && c == '=' && nom.is_none() {
            let (_, m) = finir(&mut None, &mut mot, &mut utile);
            nom_valide(&m)?;
            nom = Some(m);
            continue;
        } else if !cite && c.is_whitespace() {
            if !mot.is_empty() {
                mot.push(c);
            }
            continue;
        } else {
            if !cite {
                n += i32::from(c == '(') - i32::from(c == ')');
            }
            mot.push(c);
        }
        utile = mot.len();
    }
    out.push(finir(&mut nom, &mut mot, &mut utile));
    Ok(out)
}

fn sans_parentheses(s: String) -> String {
    let mut n = 0;
    let fin = s.char_indices().find(|(_, c)| {
        n += i32::from(*c == '(') - i32::from(*c == ')');
        n == 0
    });
    match fin {
        Some((i, ')')) if i + 1 == s.len() => s[1..i].to_string(),
        _ => s,
    }
}

/// Remplace `$nom$` partout, guillemets compris, en une seule passe : une
/// valeur qui contient `$autre$` reste telle quelle.
fn substituer(texte: &str, valeur: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut suite = texte;
    while let Some(i) = suite.find('$') {
        out += &suite[..i];
        suite = &suite[i + 1..];
        let v = suite
            .find('$')
            .and_then(|j| valeur(&suite[..j]).map(|v| (j, v)));
        match v {
            Some((j, v)) => {
                out += &v;
                suite = &suite[j + 1..];
            }
            None => out.push('$'),
        }
    }
    out + suite
}

/// `validation` : un booleen vrai, ou NULL, accepte les arguments ; un texte
/// est le message du refus. `$x$` y designe la valeur de l'argument.
fn valider(validation: &str, message: &str, valeurs: &[(&str, &str)]) -> Result<(), String> {
    if validation.is_empty() {
        return Ok(());
    }
    let mut ligne = Ligne::new();
    let mut texte = validation.to_string();
    for (n, v) in valeurs {
        let variable = format!("${n}$");
        let mut places = Vec::new();
        super::balayer(&texte, |i, _| {
            if texte[i..].starts_with(&variable) {
                places.push(i);
            }
        });
        for i in places.into_iter().rev() {
            texte.replace_range(i..i + variable.len(), &format!("'{variable}'"));
        }
        ligne.insert(variable, Val::txt(*v).du_champ());
    }
    let invalide = |e| format!("The validation expression is invalid: '{e}'.");
    let e = expr::analyser(&texte).map_err(invalide)?;
    if matches!(expr::typer(&e), Ok(T::Bool)) {
        return if e.vrai(&ligne) {
            Ok(())
        } else {
            Err(message.to_string())
        };
    }
    match e.calc(&ligne) {
        Val::Nul => Ok(()),
        v => Err(v.texte()),
    }
}

/// Commandes d'une recherche, macros et `savedsearch` developpees, et la
/// periode des recherches sauvegardees. `tete` : la recherche commence un
/// pipeline, elle ne prolonge pas des resultats.
pub(super) fn resoudre(
    b: &dyn Backend,
    requete: &str,
    tete: bool,
) -> Result<(Vec<(String, String)>, Periode)> {
    let mut commandes = decouper(&developper(b, requete)?)?;
    let mut periode = Periode {
        earliest: None,
        latest: None,
    };
    let mut tours = 0;
    while tete && commandes.first().is_some_and(|(n, _)| n == "savedsearch") {
        tours += 1;
        if tours > 8 {
            bail!("Error in 'savedsearch' command: Too many nested saved searches.");
        }
        let (texte, p) = sauvegardee(b, &commandes[0].1)
            .map_err(|e| anyhow!("Error in 'savedsearch' command: {e}"))?;
        periode.earliest = periode.earliest.or(p.earliest);
        periode.latest = periode.latest.or(p.latest);
        let mut debut = decouper(&developper(b, &completer(&texte))?)?;
        debut.extend(commandes.drain(1..));
        commandes = debut;
    }
    Ok((commandes, periode))
}

/// Texte et periode de `savedsearch <nom> [variable=valeur ...]`.
fn sauvegardee(b: &dyn Backend, args: &str) -> Result<(String, Periode)> {
    let mut l = mots(args).into_iter();
    let nom = nu(&l
        .next()
        .ok_or_else(|| anyhow!("Usage:  <name> [options]."))?);
    let o = Options::des_mots(l.collect(), &["nosubstitution"]);
    let litterale = o.bool("nosubstitution", false);
    let mut variables = Vec::new();
    for m in &o.reste {
        match m.split_once('=') {
            Some((k, v)) if !litterale => variables.push((k, nu(v))),
            Some((k, v)) => bail!("Invalid argument: '{k}={}'", nu(v)),
            None => bail!("Invalid argument: '{}'", nu(m)),
        }
    }
    let r = b
        .recherche_sauvegardee(&nom)
        .ok_or_else(|| anyhow!("Unable to find saved search named '{nom}'."))?;
    let cle = |c: &str| r.get(c).map_or("", |v| v.trim());
    let periode = Periode::lire(cle("dispatch.earliest_time"), cle("dispatch.latest_time"));
    if litterale {
        return Ok((cle("search").to_string(), periode));
    }
    let variable = |n: &str| {
        !n.is_empty()
            && n.chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    let absente = std::cell::RefCell::new(None);
    let texte = substituer(cle("search"), |n| {
        let v = variables.iter().find(|(k, _)| *k == n);
        if v.is_none() && variable(n) {
            absente.borrow_mut().get_or_insert(n.to_string());
        }
        v.map(|(_, v)| v.clone())
    });
    if let Some(v) = absente.into_inner() {
        bail!("Encountered the following error while building a search for saved search '{nom}': Error while replacing variable name='{v}'. Could not find variable in the argument map.");
    }
    Ok((texte, periode))
}
