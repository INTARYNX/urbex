//! Tables de correspondance (lookups) : stockage CSV, recherche par clé
//! et enrichissement d'événements.
//!
//! Une table de correspondance associe des valeurs : une colonne servant de
//! clé (par exemple une adresse IP) et une ou plusieurs colonnes de valeurs
//! (par exemple le nom d'hôte). Le format d'échange est le CSV, celui des
//! fichiers de lookup de Splunk : une ligne d'en-tête nomme les colonnes,
//! puis une ligne par enregistrement.
//!
//! Le magasin (KvStore) contient plusieurs tables, soit en mémoire, soit dans
//! un répertoire où chaque table est un fichier CSV nommé d'après la table
//! (nom de la table suivi de l'extension .csv).

use crate::event::{Event, FieldValue};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Extension des fichiers CSV qui portent une table.
const CSV_EXTENSION: &str = "csv";

/// Nom de la colonne portant la clé dans une table à deux colonnes.
const COLONNE_CLE: &str = "key";

/// Nom de la colonne portant la valeur dans une table à deux colonnes.
const COLONNE_VALEUR: &str = "value";

/// Une table de correspondance : un nom, des colonnes, des lignes de chaînes.
///
/// Le nombre de valeurs d'une ligne est toujours égal au nombre de colonnes :
/// add_row refuse les lignes de longueur incorrecte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvTable {
    /// Nom de la table (nom de fichier sans extension dans le magasin).
    pub name: String,
    /// En-tête de colonnes.
    pub columns: Vec<String>,
    /// Lignes de valeurs, dans l'ordre de lecture.
    pub rows: Vec<Vec<String>>,
}

impl KvTable {
    /// Crée une table vide.
    pub fn new(name: impl Into<String>) -> KvTable {
        KvTable {
            name: name.into(),
            columns: Vec::new(),
            rows: Vec::new(),
        }
    }

    /// Ajoute une colonne en fin de table.
    ///
    /// Les noms vides et les doublons sont ignorés : une table ne peut pas
    /// contenir deux colonnes de même nom.
    pub fn add_column(&mut self, name: impl Into<String>) {
        let name = name.into();
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        if self.columns.iter().any(|c| c == name) {
            return;
        }
        self.columns.push(name.to_string());
    }

    /// Ajoute une ligne de valeurs.
    ///
    /// Erreur si le nombre de valeurs ne correspond pas au nombre de colonnes.
    pub fn add_row(&mut self, values: Vec<String>) -> Result<()> {
        if values.len() != self.columns.len() {
            bail!(
                "table « {} » : la ligne contient {} valeur(s) mais la table a {} colonne(s)",
                self.name,
                values.len(),
                self.columns.len()
            );
        }
        self.rows.push(values);
        Ok(())
    }

    /// Index de la colonne nommée column, ou None si elle n'existe pas.
    pub fn index_of(&self, column: &str) -> Option<usize> {
        self.columns.iter().position(|c| c == column)
    }

    /// Ligne numéro i, ou None si la ligne n'existe pas.
    pub fn row(&self, i: usize) -> Option<&[String]> {
        self.rows.get(i).map(|r| r.as_slice())
    }

    /// Nombre de lignes de la table.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Vrai si la table ne contient aucune ligne.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Nombre de colonnes de la table.
    pub fn column_count(&self) -> usize {
        self.columns.len()
    }

    /// Rend la table au format CSV : en-tête puis une ligne par enregistrement.
    ///
    /// Les champs contenant une virgule, un guillemet ou un retour à la ligne
    /// sont encadrés par des guillemets doubles ; un guillemet interne est
    /// doublé.
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        if self.columns.is_empty() {
            return out;
        }
        out.push_str(&ligne_csv(&self.columns));
        for row in &self.rows {
            out.push_str(&ligne_csv(row));
        }
        out
    }

    /// Lit une table depuis un contenu CSV.
    ///
    /// La première ligne est l'en-tête de colonnes. Une ligne dont le nombre
    /// de valeurs ne correspond pas à l'en-tête est une erreur.
    pub fn from_csv(name: impl Into<String>, content: &str) -> Result<KvTable> {
        let name = name.into();
        let enregistrements = parse_csv(content)
            .with_context(|| format!("table « {} » : contenu CSV illisible", name))?;
        let Some(en_tete) = enregistrements.first() else {
            bail!("table « {} » : le CSV est vide (en-tête manquant)", name);
        };
        let mut table = KvTable::new(name);
        table.columns = en_tete.clone();
        for (i, ligne) in enregistrements.iter().enumerate().skip(1) {
            if ligne.len() != table.columns.len() {
                bail!(
                    "table « {} » : ligne {} : {} valeur(s) au lieu de {} (en-tête)",
                    table.name,
                    i + 1,
                    ligne.len(),
                    table.columns.len()
                );
            }
            table.rows.push(ligne.clone());
        }
        Ok(table)
    }

    /// Valeur associée à key dans la colonne value_field.
    ///
    /// La recherche est exacte (sensible à la casse) et porte sur la première
    /// ligne qui correspond. None si la table, l'une des colonnes ou la
    /// correspondance est absente.
    pub fn lookup(&self, key_field: &str, value_field: &str, key: &str) -> Option<String> {
        let i_cle = self.index_of(key_field)?;
        let i_valeur = self.index_of(value_field)?;
        self.rows
            .iter()
            .find(|ligne| ligne.get(i_cle).map(|s| s.as_str()) == Some(key))
            .and_then(|ligne| ligne.get(i_valeur).cloned())
    }

    /// Détermine les colonnes de clé et de valeur utilisées par une recherche.
    ///
    /// La colonne de clé est celle nommée key_field si elle existe, sinon la
    /// première colonne. La colonne de valeur est celle nommée value si elle
    /// existe, sinon la première colonne qui n'est pas la colonne de clé.
    pub fn resolve_columns(&self, key_field: &str) -> Option<(usize, usize)> {
        if self.columns.is_empty() {
            return None;
        }
        let i_cle = self.index_of(key_field).unwrap_or(0);
        let i_valeur = self
            .index_of(COLONNE_VALEUR)
            .filter(|i| *i != i_cle)
            .or_else(|| (0..self.columns.len()).find(|i| *i != i_cle))
            .unwrap_or(i_cle);
        Some((i_cle, i_valeur))
    }
}

/// Un magasin de tables de correspondance.
///
/// Les tables sont en mémoire tant qu'aucun chemin n'est associé ; à partir
/// du moment où le magasin est ouvert sur un répertoire, chaque table est
/// écrite dans un fichier CSV nommé d'après elle.
#[derive(Debug, Clone, Default)]
pub struct KvStore {
    tables: BTreeMap<String, KvTable>,
    path: Option<PathBuf>,
}

impl KvStore {
    /// Crée un magasin en mémoire (aucun chemin sur disque).
    pub fn new() -> KvStore {
        KvStore {
            tables: BTreeMap::new(),
            path: None,
        }
    }

    /// Ouvre un répertoire de tables CSV.
    ///
    /// Le répertoire est créé s'il n'existe pas. Chaque fichier X.csv du
    /// répertoire devient la table X ; les autres fichiers sont ignorés.
    pub fn open(path: impl AsRef<Path>) -> Result<KvStore> {
        let path = path.as_ref().to_path_buf();
        fs::create_dir_all(&path).with_context(|| {
            format!(
                "impossible de créer le répertoire des tables « {} »",
                path.display()
            )
        })?;
        let mut store = KvStore {
            tables: BTreeMap::new(),
            path: Some(path.clone()),
        };
        let entrees = fs::read_dir(&path).with_context(|| {
            format!(
                "impossible de lire le répertoire des tables « {} »",
                path.display()
            )
        })?;
        for entree in entrees {
            let entree = entree.with_context(|| {
                format!(
                    "impossible de lire une entrée du répertoire « {} »",
                    path.display()
                )
            })?;
            let fichier = entree.path();
            if !fichier.is_file() {
                continue;
            }
            if fichier.extension().and_then(|e| e.to_str()) != Some(CSV_EXTENSION) {
                continue;
            }
            let Some(nom) = fichier.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let contenu = fs::read_to_string(&fichier).with_context(|| {
                format!("impossible de lire le fichier « {} »", fichier.display())
            })?;
            let table = KvTable::from_csv(nom, &contenu)?;
            store.tables.insert(table.name.clone(), table);
        }
        Ok(store)
    }

    /// Ajoute ou remplace une table.
    ///
    /// La table est écrite sur disque si le magasin a un chemin.
    pub fn put(&mut self, table: KvTable) -> Result<()> {
        if table.name.trim().is_empty() {
            bail!("le nom de la table ne peut pas être vide");
        }
        let nom = table.name.clone();
        self.tables.insert(nom.clone(), table);
        if let Some(dir) = self.path.clone() {
            let table = self
                .tables
                .get(&nom)
                .ok_or_else(|| anyhow::anyhow!("table « {} » introuvable après insertion", nom))?;
            ecrire_table(&dir, &nom, table)?;
        }
        Ok(())
    }

    /// Table nommée name, ou None si elle n'existe pas.
    pub fn get(&self, name: &str) -> Option<&KvTable> {
        self.tables.get(name)
    }

    /// Noms des tables, dans l'ordre alphabétique.
    pub fn names(&self) -> Vec<String> {
        self.tables.keys().cloned().collect()
    }

    /// Toutes les tables, indexées par nom.
    pub fn tables(&self) -> &BTreeMap<String, KvTable> {
        &self.tables
    }

    /// Nombre de tables du magasin.
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    /// Vrai si le magasin ne contient aucune table.
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    /// Répertoire sur disque associé au magasin, s'il y en a un.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Supprime une table et son fichier.
    ///
    /// Retourne true si la table existait, false sinon.
    pub fn remove(&mut self, name: &str) -> Result<bool> {
        if self.tables.remove(name).is_none() {
            return Ok(false);
        }
        if let Some(dir) = &self.path {
            let fichier = dir.join(nom_fichier(name));
            match fs::remove_file(&fichier) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(anyhow::Error::new(e).context(format!(
                        "impossible de supprimer le fichier « {} »",
                        fichier.display()
                    )))
                }
            }
        }
        Ok(true)
    }

    /// Réécrit toutes les tables sur disque.
    ///
    /// Sans chemin associé, l'appel ne fait rien.
    pub fn save(&self) -> Result<()> {
        let Some(dir) = &self.path else {
            return Ok(());
        };
        fs::create_dir_all(dir).with_context(|| {
            format!(
                "impossible de créer le répertoire des tables « {} »",
                dir.display()
            )
        })?;
        for (nom, table) in &self.tables {
            ecrire_table(dir, nom, table)?;
        }
        Ok(())
    }

    /// Valeur associée à key dans la table table.
    ///
    /// None si la table n'existe pas, si les colonnes sont absentes ou si
    /// aucune ligne ne correspond.
    pub fn lookup(
        &self,
        table: &str,
        key_field: &str,
        value_field: &str,
        key: &str,
    ) -> Option<String> {
        self.get(table)?.lookup(key_field, value_field, key)
    }
}

/// Enrichit des événements avec une table de correspondance.
///
/// Pour chaque événement, la valeur du champ key_field est recherchée dans
/// la table ; le résultat est écrit dans output_field. Si le champ de
/// recherche est absent de l'événement, ou si aucune ligne ne correspond, la
/// valeur default_value est écrite à la place ; à défaut de valeur par
/// défaut, le champ de sortie n'est pas créé.
pub fn apply_lookup(
    table: &KvTable,
    key_field: &str,
    output_field: &str,
    events: Vec<Event>,
    default_value: Option<String>,
) -> Vec<Event> {
    let colonnes = table.resolve_columns(key_field);
    events
        .into_iter()
        .map(|evenement| {
            let trouve = colonnes.and_then(|(i_cle, i_valeur)| {
                let cle = evenement.field_text(key_field)?;
                table
                    .rows
                    .iter()
                    .find(|ligne| ligne.get(i_cle).map(|s| s.as_str()) == Some(cle.as_str()))
                    .and_then(|ligne| ligne.get(i_valeur).cloned())
            });
            match trouve {
                Some(valeur) => poser_champ(evenement, output_field, Some(valeur)),
                None => poser_champ(evenement, output_field, default_value.clone()),
            }
        })
        .collect()
}

/// Écrit (ou remplace) un champ d'un événement.
fn poser_champ(evenement: Event, nom: &str, valeur: Option<String>) -> Event {
    match valeur {
        Some(valeur) => {
            let mut champs = evenement.fields.clone();
            champs.insert(nom.to_string(), FieldValue::Str(valeur));
            evenement.with_fields(champs)
        }
        None => evenement,
    }
}

/// Analyse une définition « inline lookup » : table,champ1=valeur1,champ2=valeur2.
///
/// La première paire champ=valeur définit la clé de l'entrée inline : sa
/// valeur est placée dans la colonne key. Les paires suivantes sont des
/// attributs : la première alimente la colonne value, les suivantes créent
/// chacune une colonne supplémentaire nommée d'après le champ.
///
/// Le nom d'un champ peut être encadré par des guillemets doubles s'il
/// contient un espace (table,"champ avec espace"=valeur) ; les valeurs
/// peuvent contenir des espaces et des virgules.
///
/// Erreur explicite si le nom de la table est absent ou si aucune paire
/// champ=valeur n'est fournie.
pub fn parse_inline_lookup(spec: &str) -> Result<KvTable> {
    let segments = separer_spec(spec);
    let nom = segments
        .first()
        .map(|s| decocher(s.trim()))
        .unwrap_or_default();
    if nom.is_empty() {
        bail!(
            "définition de lookup inline « {} » : le nom de la table est absent",
            spec
        );
    }
    let mut paires: Vec<(String, String)> = Vec::new();
    for segment in segments.iter().skip(1) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some(position) = trouver_egal_non_guilleme(segment) else {
            bail!(
                "définition de lookup inline « {} » : segment invalide « {} », le format attendu est « champ=valeur »",
                spec,
                segment
            );
        };
        let champ = decocher(segment[..position].trim());
        if champ.is_empty() {
            bail!(
                "définition de lookup inline « {} » : segment invalide « {} », le nom du champ est vide",
                spec,
                segment
            );
        }
        let valeur = decocher(segment[position + 1..].trim());
        paires.push((champ, valeur));
    }
    if paires.is_empty() {
        bail!(
            "définition de lookup inline « {} » : aucune paire « champ=valeur » fournie",
            spec
        );
    }

    let mut table = KvTable::new(nom);
    table.add_column(COLONNE_CLE);
    table.add_column(COLONNE_VALEUR);
    let cle = paires[0].1.clone();
    // Sans valeur associée, la clé se mappe sur elle-même.
    let valeur = paires.get(1).map(|p| p.1.clone()).unwrap_or_else(|| cle.clone());
    let mut ligne = vec![cle, valeur];
    for (champ, valeur) in paires.iter().skip(2) {
        let mut nom_colonne = champ.clone();
        let mut suffixe = 2;
        while table.columns.iter().any(|c| c == &nom_colonne) {
            nom_colonne = format!("{}_{}", champ, suffixe);
            suffixe += 1;
        }
        table.columns.push(nom_colonne);
        ligne.push(valeur.clone());
    }
    table.rows.push(ligne);
    Ok(table)
}

/// Écrit une table dans le répertoire du magasin (nom de table plus .csv).
fn ecrire_table(dir: &Path, nom: &str, table: &KvTable) -> Result<()> {
    let fichier = dir.join(nom_fichier(nom));
    fs::write(&fichier, table.to_csv()).with_context(|| {
        format!("impossible d'écrire le fichier « {} »", fichier.display())
    })
}

/// Nom de fichier d'une table : nom de la table plus .csv, débarrassé des
/// caractères interdits dans un nom de fichier.
fn nom_fichier(nom: &str) -> String {
    let nettoye: String = nom
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let nettoye = nettoye.trim_matches('.').to_string();
    if nettoye.is_empty() {
        format!("table.{CSV_EXTENSION}")
    } else {
        format!("{nettoye}.{CSV_EXTENSION}")
    }
}

/// Rend une ligne CSV : champs séparés par des virgules, valeurs à besoin
/// encadrées par des guillemets doubles.
fn ligne_csv(valeurs: &[String]) -> String {
    let champs: Vec<String> = valeurs.iter().map(|v| echapper_csv(v)).collect();
    let mut out = champs.join(",");
    out.push('\n');
    out
}

/// Encode une valeur CSV : guillemets doublés à l'intérieur, guillemets
/// extérieurs si la valeur contient une virgule, un guillemet ou un retour
/// à la ligne.
fn echapper_csv(valeur: &str) -> String {
    if !(valeur.contains(',')
        || valeur.contains('"')
        || valeur.contains('\n')
        || valeur.contains('\r'))
    {
        return valeur.to_string();
    }
    let mut out = String::with_capacity(valeur.len() + 2);
    out.push('"');
    for c in valeur.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Analyse un contenu CSV et renvoie ses enregistrements.
///
/// Les champs peuvent être encadrés par des guillemets doubles (un guillemet
/// interne est alors doublé) et contenir des virgules ou des retours à la
/// ligne. Les lignes vides sont ignorées.
fn parse_csv(contenu: &str) -> Result<Vec<Vec<String>>> {
    #[derive(PartialEq)]
    enum Etat {
        Debut,
        Nu,
        Entoure,
        Ferme,
    }

    let caracteres: Vec<char> = contenu.chars().collect();
    let mut enregistrements: Vec<Vec<String>> = Vec::new();
    let mut enregistrement: Vec<String> = Vec::new();
    let mut champ = String::new();
    let mut etat = Etat::Debut;
    let mut i = 0usize;

    while i < caracteres.len() {
        let c = caracteres[i];
        match etat {
            Etat::Debut => match c {
                '"' => {
                    etat = Etat::Entoure;
                    i += 1;
                }
                ',' => {
                    enregistrement.push(String::new());
                    i += 1;
                }
                '\r' | '\n' => {
                    i += if c == '\r' && caracteres.get(i + 1) == Some(&'\n') {
                        2
                    } else {
                        1
                    };
                    // Une ligne entièrement vide est ignorée.
                    if !enregistrement.is_empty() {
                        enregistrement.push(String::new());
                        enregistrements.push(std::mem::take(&mut enregistrement));
                    }
                }
                _ => {
                    champ.push(c);
                    etat = Etat::Nu;
                    i += 1;
                }
            },
            Etat::Nu => match c {
                ',' => {
                    enregistrement.push(std::mem::take(&mut champ));
                    etat = Etat::Debut;
                    i += 1;
                }
                '\r' | '\n' => {
                    i += if c == '\r' && caracteres.get(i + 1) == Some(&'\n') {
                        2
                    } else {
                        1
                    };
                    enregistrement.push(std::mem::take(&mut champ));
                    enregistrements.push(std::mem::take(&mut enregistrement));
                    etat = Etat::Debut;
                }
                '"' => bail!("guillemet inattendu dans un champ non encadré (position {})", i),
                _ => {
                    champ.push(c);
                    i += 1;
                }
            },
            Etat::Entoure => {
                if c == '"' {
                    if caracteres.get(i + 1) == Some(&'"') {
                        champ.push('"');
                        i += 2;
                    } else {
                        etat = Etat::Ferme;
                        i += 1;
                    }
                } else {
                    champ.push(c);
                    i += 1;
                }
            }
            Etat::Ferme => match c {
                ',' => {
                    enregistrement.push(std::mem::take(&mut champ));
                    etat = Etat::Debut;
                    i += 1;
                }
                '\r' | '\n' => {
                    i += if c == '\r' && caracteres.get(i + 1) == Some(&'\n') {
                        2
                    } else {
                        1
                    };
                    enregistrement.push(std::mem::take(&mut champ));
                    enregistrements.push(std::mem::take(&mut enregistrement));
                    etat = Etat::Debut;
                }
                _ => bail!(
                    "caractère inattendu après un champ encadré par des guillemets (position {})",
                    i
                ),
            },
        }
    }

    match etat {
        Etat::Entoure => bail!("guillemet fermant manquant"),
        Etat::Debut => {
            // Fin de fichier sur un champ vide : rien à ajouter.
        }
        Etat::Nu | Etat::Ferme => {
            enregistrement.push(std::mem::take(&mut champ));
            enregistrements.push(enregistrement);
        }
    }
    Ok(enregistrements)
}

/// Découpe une spécification « inline lookup » sur les virgules, en
/// respectant les guillemets doubles.
fn separer_spec(spec: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut courant = String::new();
    let mut entre_guillemets = false;
    for c in spec.chars() {
        match c {
            '"' => {
                entre_guillemets = !entre_guillemets;
                courant.push(c);
            }
            ',' if !entre_guillemets => segments.push(std::mem::take(&mut courant)),
            _ => courant.push(c),
        }
    }
    segments.push(courant);
    segments
}

/// Position du premier signe égal situé hors guillemets.
fn trouver_egal_non_guilleme(segment: &str) -> Option<usize> {
    let mut entre_guillemets = false;
    for (i, c) in segment.char_indices() {
        match c {
            '"' => entre_guillemets = !entre_guillemets,
            '=' if !entre_guillemets => return Some(i),
            _ => {}
        }
    }
    None
}

/// Retire les guillemets doubles encadrants et dédouble les guillemets
/// internes.
fn decocher(texte: &str) -> String {
    let texte = texte.trim();
    if texte.len() >= 2 && texte.starts_with('"') && texte.ends_with('"') {
        let interieur = &texte[1..texte.len() - 1];
        let mut out = String::with_capacity(interieur.len());
        let mut caracteres = interieur.chars().peekable();
        while let Some(c) = caracteres.next() {
            if c == '"' {
                if caracteres.peek() == Some(&'"') {
                    caracteres.next();
                }
                out.push('"');
            } else {
                out.push(c);
            }
        }
        return out;
    }
    texte.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Répertoire temporaire de test, placé dans la cible Cargo (espace de
    /// travail) et nettoyé avant usage.
    fn rep_test(nom: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tests-tmp");
        let dir = base.join(nom);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("création du répertoire de test");
        dir
    }

    fn table_de_test() -> KvTable {
        let mut table = KvTable::new("serveurs");
        table.add_column("ip");
        table.add_column("hote");
        table
            .add_row(vec!["10.0.0.1".to_string(), "web01".to_string()])
            .expect("ligne valide");
        table
            .add_row(vec!["10.0.0.2".to_string(), "web02".to_string()])
            .expect("ligne valide");
        table
    }

    fn evenement(champs: &[(&str, &str)]) -> Event {
        let mut fields = BTreeMap::new();
        for (cle, valeur) in champs {
            fields.insert(cle.to_string(), FieldValue::Str(valeur.to_string()));
        }
        Event {
            time: 1_700_000_000_000,
            index: "main".to_string(),
            host: "hote-source".to_string(),
            source: "src".to_string(),
            sourcetype: "st".to_string(),
            raw: "ligne brute".to_string(),
            fields,
        }
    }

    #[test]
    fn csv_aller_retour_simple() {
        let table = table_de_test();
        let csv = table.to_csv();
        assert_eq!(csv, "ip,hote\n10.0.0.1,web01\n10.0.0.2,web02\n");
        let relue = KvTable::from_csv("serveurs", &csv).expect("lecture CSV");
        assert_eq!(relue.name, "serveurs");
        assert_eq!(relue.columns, vec!["ip".to_string(), "hote".to_string()]);
        assert_eq!(relue.rows.len(), 2);
        assert_eq!(
            relue.row(1),
            Some(&["10.0.0.2".to_string(), "web02".to_string()][..])
        );
        assert_eq!(relue.row(9), None);
    }

    #[test]
    fn csv_valeur_avec_virgule_et_guillemets() {
        let mut table = KvTable::new("citations");
        table.add_column("id");
        table.add_column("texte");
        table
            .add_row(vec![
                "1".to_string(),
                "il dit « bonjour », puis partit".to_string(),
            ])
            .expect("ligne valide");
        let csv = table.to_csv();
        assert_eq!(
            csv,
            "id,texte\n1,\"il dit « bonjour », puis partit\"\n"
        );
        let relue = KvTable::from_csv("citations", &csv).expect("lecture CSV");
        assert_eq!(relue.rows[0][1], "il dit « bonjour », puis partit");
    }

    #[test]
    fn csv_guillemets_doubles_et_lignes_vides() {
        let csv = r#"id,texte

1,"il a dit ""oui"""
2,fin
"#;
        let table = KvTable::from_csv("guillemets", csv).expect("lecture CSV");
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.rows[0][1], "il a dit \"oui\"");
        assert_eq!(table.rows[1][1], "fin");
    }

    #[test]
    fn csv_ligne_avec_mauvais_nombre_de_valeurs_erreur() {
        let csv = "ip,hote\n10.0.0.1,web01,extra\n";
        let err = KvTable::from_csv("serveurs", csv).expect_err("doit échouer");
        assert!(
            err.to_string().contains("ligne 2"),
            "message inattendu : {err}"
        );
    }

    #[test]
    fn ajout_ligne_nombre_de_valeurs_incorrect() {
        let mut table = table_de_test();
        let err = table
            .add_row(vec!["10.0.0.3".to_string()])
            .expect_err("doit échouer");
        assert!(
            err.to_string().contains("1 valeur(s)") && err.to_string().contains("2 colonne(s)"),
            "message inattendu : {err}"
        );
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn colonnes_en_doublon_ignorees() {
        let mut table = KvTable::new("doublons");
        table.add_column("ip");
        table.add_column("ip");
        table.add_column("  ");
        assert_eq!(table.column_count(), 1);
        assert_eq!(table.index_of("ip"), Some(0));
        assert_eq!(table.index_of("inconnue"), None);
    }

    #[test]
    fn lookup_trouve_et_absent() {
        let table = table_de_test();
        assert_eq!(
            table.lookup("ip", "hote", "10.0.0.2"),
            Some("web02".to_string())
        );
        assert_eq!(table.lookup("ip", "hote", "10.0.0.9"), None);
        assert_eq!(table.lookup("ip", "absent", "10.0.0.1"), None);
    }

    #[test]
    fn lookup_store_table_inexistante() {
        let store = KvStore::new();
        assert_eq!(store.lookup("serveurs", "ip", "hote", "10.0.0.1"), None);
        let mut store = KvStore::new();
        store.put(table_de_test()).expect("insertion");
        assert_eq!(
            store.lookup("serveurs", "ip", "hote", "10.0.0.1"),
            Some("web01".to_string())
        );
        assert_eq!(store.lookup("autre", "ip", "hote", "10.0.0.1"), None);
        assert_eq!(store.names(), vec!["serveurs".to_string()]);
    }

    #[test]
    fn store_enregistrement_et_rechargement_depuis_le_disque() {
        let dir = rep_test("rechargement");
        {
            let mut store = KvStore::open(&dir).expect("ouverture du magasin");
            store.put(table_de_test()).expect("insertion");
        }
        assert!(dir.join("serveurs.csv").exists(), "fichier CSV absent");
        let store = KvStore::open(&dir).expect("rechargement du magasin");
        assert_eq!(store.names(), vec!["serveurs".to_string()]);
        let table = store.get("serveurs").expect("table absente");
        assert_eq!(table.len(), 2);
        assert_eq!(table.columns, vec!["ip".to_string(), "hote".to_string()]);
        assert_eq!(
            table.lookup("ip", "hote", "10.0.0.1"),
            Some("web01".to_string())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_repertoire_inexistant_est_cree() {
        let dir = rep_test("creation").join("sous/dossier");
        let store = KvStore::open(&dir).expect("ouverture du magasin");
        assert!(dir.is_dir(), "le répertoire n'a pas été créé");
        assert!(store.is_empty());
        let _ = fs::remove_dir_all(dir.parent().expect("parent"));
    }

    #[test]
    fn store_suppression_de_la_table_et_du_fichier() {
        let dir = rep_test("suppression");
        let mut store = KvStore::open(&dir).expect("ouverture du magasin");
        store.put(table_de_test()).expect("insertion");
        assert!(dir.join("serveurs.csv").exists());
        assert!(
            store.remove("serveurs").expect("suppression"),
            "la table devait exister"
        );
        assert!(!dir.join("serveurs.csv").exists(), "fichier encore présent");
        assert!(store.get("serveurs").is_none());
        assert!(
            !store.remove("serveurs").expect("suppression idempotente"),
            "la table ne doit plus exister"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_save_reecrit_toutes_les_tables() {
        let dir = rep_test("save");
        let mut store = KvStore::open(&dir).expect("ouverture du magasin");
        store.put(table_de_test()).expect("insertion");
        let mut autre = KvTable::new("reseaux");
        autre.add_column("reseau");
        autre
            .add_row(vec!["10.0.0.0/24".to_string()])
            .expect("ligne valide");
        store.put(autre).expect("insertion");
        store.save().expect("écriture sur disque");
        assert!(dir.join("serveurs.csv").exists());
        assert!(dir.join("reseaux.csv").exists());
        let contenu = fs::read_to_string(dir.join("serveurs.csv")).expect("lecture");
        assert!(
            contenu.starts_with("ip,hote\n"),
            "contenu inattendu : {contenu}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_lookup_correspondance() {
        let table = table_de_test();
        let events = vec![
            evenement(&[("ip", "10.0.0.1")]),
            evenement(&[("ip", "10.0.0.2")]),
        ];
        let resultat = apply_lookup(&table, "ip", "hote", events, None);
        assert_eq!(resultat.len(), 2);
        assert_eq!(resultat[0].field_text("hote"), Some("web01".to_string()));
        assert_eq!(resultat[1].field_text("hote"), Some("web02".to_string()));
    }

    #[test]
    fn apply_lookup_sans_correspondance_et_valeur_par_defaut() {
        let table = table_de_test();
        let events = vec![evenement(&[("ip", "10.0.0.9")])];
        let resultat = apply_lookup(&table, "ip", "hote", events, Some("inconnu".to_string()));
        assert_eq!(
            resultat[0].field_text("hote"),
            Some("inconnu".to_string())
        );
    }

    #[test]
    fn apply_lookup_sans_correspondance_laisse_le_champ_absent() {
        let table = table_de_test();
        let events = vec![evenement(&[("ip", "10.0.0.9")])];
        let resultat = apply_lookup(&table, "ip", "hote", events, None);
        assert_eq!(resultat[0].field_text("hote"), None);
    }

    #[test]
    fn apply_lookup_champ_de_recherche_absent_de_l_evenement() {
        let table = table_de_test();
        let events = vec![evenement(&[("autre", "valeur")])];
        let resultat = apply_lookup(&table, "ip", "hote", events, Some("defaut".to_string()));
        assert_eq!(
            resultat[0].field_text("hote"),
            Some("defaut".to_string())
        );
        let events = vec![evenement(&[("autre", "valeur")])];
        let resultat = apply_lookup(&table, "ip", "hote", events, None);
        assert_eq!(resultat[0].field_text("hote"), None);
    }

    #[test]
    fn apply_lookup_utilise_la_table_inline_deux_colonnes() {
        let table = parse_inline_lookup("inline,ip=10.0.0.1,hote=web01").expect("lookup inline");
        let events = vec![evenement(&[("ip", "10.0.0.1")])];
        let resultat = apply_lookup(&table, "ip", "nom_hote", events, None);
        assert_eq!(
            resultat[0].field_text("nom_hote"),
            Some("web01".to_string())
        );
    }

    #[test]
    fn inline_lookup_forme_simple() {
        let table = parse_inline_lookup("table,cle=valeur").expect("lookup inline");
        assert_eq!(table.name, "table");
        assert_eq!(table.columns, vec!["key".to_string(), "value".to_string()]);
        assert_eq!(table.rows.len(), 1);
        assert_eq!(table.rows[0][0], "valeur");
        assert_eq!(table.rows[0][1], "valeur");
    }

    #[test]
    fn inline_lookup_avec_valeurs_espacées_et_attributs() {
        let table = parse_inline_lookup("table,cle=une valeur,attribut=autre chose,zone=paris")
            .expect("lookup inline");
        assert_eq!(table.columns.len(), 3);
        assert_eq!(table.columns[2], "zone");
        assert_eq!(table.rows[0][0], "une valeur");
        assert_eq!(table.rows[0][1], "autre chose");
        assert_eq!(table.rows[0][2], "paris");
    }

    #[test]
    fn inline_lookup_nom_de_champ_entre_guillemets() {
        let table = parse_inline_lookup("table,\"champ avec espace\"=valeur")
            .expect("lookup inline");
        assert_eq!(table.columns.len(), 2);
        assert_eq!(table.rows[0][0], "valeur");
        assert_eq!(table.rows[0][1], "valeur");
    }

    #[test]
    fn inline_lookup_sans_paire_erreur() {
        let err = parse_inline_lookup("table").expect_err("doit échouer");
        assert!(
            err.to_string().contains("champ=valeur"),
            "message inattendu : {err}"
        );
        let err = parse_inline_lookup("").expect_err("doit échouer");
        assert!(
            err.to_string().contains("nom de la table"),
            "message inattendu : {err}"
        );
    }

    #[test]
    fn inline_lookup_segment_invalide_erreur() {
        let err = parse_inline_lookup("table,sansEgal").expect_err("doit échouer");
        assert!(
            err.to_string().contains("segment invalide"),
            "message inattendu : {err}"
        );
    }
}
