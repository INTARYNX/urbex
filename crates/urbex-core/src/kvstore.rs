//! Lookup tables: CSV storage, search by key and enrichment of events.
//!
//! A lookup table associates values: a column serving as key (for example an IP
//! address) and one or more value columns (for example the host name). The exchange
//! format is CSV, that of Splunk's lookup files: a header line names the columns,
//! then one line per record.
//!
//! The store (KvStore) holds several tables, either in memory, or in a directory
//! where each table is a CSV file named after the table (table name followed by the
//! .csv extension).

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Extension of the CSV files that carry a table.
const CSV_EXTENSION: &str = "csv";

/// A lookup table: a name, columns, rows of strings.
///
/// The number of values of a row is always equal to the number of columns: add_row
/// refuses rows of the wrong length.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvTable {
    /// Name of the table (file name without extension in the store).
    pub name: String,
    /// Column header.
    pub columns: Vec<String>,
    /// Rows of values, in reading order.
    pub rows: Vec<Vec<String>>,
}

impl KvTable {
    /// Creates an empty table.
    pub fn new(name: impl Into<String>) -> KvTable {
        KvTable {
            name: name.into(),
            columns: Vec::new(),
            rows: Vec::new(),
        }
    }

    /// Adds a column at the end of the table.
    ///
    /// Empty names and duplicates are ignored: a table cannot hold two columns of the
    /// same name.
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

    /// Adds a row of values.
    ///
    /// Error if the number of values does not match the number of columns.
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

    /// Index of the column named column, or None if it does not exist.
    pub fn index_of(&self, column: &str) -> Option<usize> {
        self.columns.iter().position(|c| c == column)
    }

    /// Row number i, or None if the row does not exist.
    pub fn row(&self, i: usize) -> Option<&[String]> {
        self.rows.get(i).map(|r| r.as_slice())
    }

    /// Number of rows of the table.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// True if the table holds no row.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Number of columns of the table.
    pub fn column_count(&self) -> usize {
        self.columns.len()
    }

    /// Renders the table in CSV format: header then one line per record.
    ///
    /// Fields containing a comma, a quote or a line break are enclosed in double
    /// quotes; an inner quote is doubled.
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

    /// Reads a table from CSV content.
    ///
    /// The first line is the column header. Like Splunk, a row too short is completed
    /// with blanks, and extra values are ignored.
    pub fn from_csv(name: impl Into<String>, content: &str) -> Result<KvTable> {
        let name = name.into();
        let enregistrements = parse_csv(content);
        let Some(en_tete) = enregistrements.first() else {
            bail!("table « {} » : le CSV est vide (en-tête manquant)", name);
        };
        let mut table = KvTable::new(name);
        table.columns = en_tete.clone();
        for ligne in enregistrements.iter().skip(1) {
            let mut ligne = ligne.clone();
            ligne.resize(table.columns.len(), String::new());
            table.rows.push(ligne);
        }
        Ok(table)
    }
}

/// A store of lookup tables.
///
/// Tables are in memory as long as no path is associated; from the moment the store
/// is opened on a directory, each table is written into a CSV file named after it.
#[derive(Debug, Clone, Default)]
pub struct KvStore {
    tables: BTreeMap<String, KvTable>,
    path: Option<PathBuf>,
    /// Directory of the tables read in an application.
    fichiers: BTreeMap<String, PathBuf>,
}

impl KvStore {
    /// Creates an in-memory store (no path on disk).
    pub fn new() -> KvStore {
        KvStore {
            tables: BTreeMap::new(),
            path: None,
            fichiers: BTreeMap::new(),
        }
    }

    /// Opens a directory of CSV tables.
    ///
    /// The directory is created if it does not exist. Each X.csv file of the directory
    /// becomes table X; other files are ignored.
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
            fichiers: BTreeMap::new(),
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
            // An unreadable table does not prevent the others from serving.
            let lue = fs::read(&fichier)
                .map_err(anyhow::Error::from)
                .and_then(|t| KvTable::from_csv(nom, &String::from_utf8_lossy(&t)));
            match lue {
                Ok(table) => drop(store.tables.insert(table.name.clone(), table)),
                Err(e) => tracing::warn!("{} ignore : {e:#}", fichier.display()),
            }
        }
        Ok(store)
    }

    /// Opens the lookup files of the applications:
    /// `etc/apps/<app>/lookups/*.csv`. Tables created by a search go into the `search`
    /// application.
    pub fn des_applications(etc: &Path) -> Result<KvStore> {
        let apps = etc.join("apps");
        let actives = crate::config::applications(etc).into_iter();
        let mut dossiers: Vec<PathBuf> = actives.map(|a| apps.join(a).join("lookups")).collect();
        dossiers.push(etc.join("system/lookups"));
        dossiers.retain(|d| d.is_dir());
        dossiers.sort();
        let mut out = KvStore::new();
        for d in &dossiers {
            for (nom, table) in KvStore::open(d)?.tables {
                out.fichiers.insert(nom.clone(), d.clone());
                out.tables.insert(nom, table);
            }
        }
        out.path = Some(apps.join("search").join("lookups"));
        Ok(out)
    }

    /// File of a table, if the store is on disk.
    pub fn fichier(&self, nom: &str) -> Option<PathBuf> {
        Some(self.dossier(nom)?.join(nom_fichier(nom)))
    }

    /// Directory of the file of a table.
    fn dossier(&self, nom: &str) -> Option<PathBuf> {
        self.fichiers
            .get(nom)
            .cloned()
            .or_else(|| self.path.clone())
    }

    /// Adds or replaces a table.
    ///
    /// The table is written to disk if the store has a path.
    pub fn put(&mut self, table: KvTable) -> Result<()> {
        if table.name.trim().is_empty() {
            bail!("le nom de la table ne peut pas être vide");
        }
        let nom = table.name.clone();
        self.tables.insert(nom.clone(), table);
        if let Some(dir) = self.dossier(&nom) {
            fs::create_dir_all(&dir)?;
            let table = self
                .tables
                .get(&nom)
                .ok_or_else(|| anyhow::anyhow!("table « {} » introuvable après insertion", nom))?;
            ecrire_table(&dir, &nom, table)?;
        }
        Ok(())
    }

    /// Table named name, or None if it does not exist.
    pub fn get(&self, name: &str) -> Option<&KvTable> {
        self.tables.get(name)
    }

    /// Names of the tables, in alphabetical order.
    pub fn names(&self) -> Vec<String> {
        self.tables.keys().cloned().collect()
    }

    /// All the tables, indexed by name.
    pub fn tables(&self) -> &BTreeMap<String, KvTable> {
        &self.tables
    }

    /// Number of tables of the store.
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    /// True if the store holds no table.
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    /// Directory on disk associated with the store, if there is one.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Removes a table and its file.
    ///
    /// Returns true if the table existed, false otherwise.
    pub fn remove(&mut self, name: &str) -> Result<bool> {
        if self.tables.remove(name).is_none() {
            return Ok(false);
        }
        if let Some(dir) = self.dossier(name) {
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

    /// Writes all the tables to disk again.
    ///
    /// Without an associated path, the call does nothing.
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
}

/// Writes a table into the store directory (table name plus .csv).
fn ecrire_table(dir: &Path, nom: &str, table: &KvTable) -> Result<()> {
    let fichier = dir.join(nom_fichier(nom));
    // A stop during the write leaves the old file whole.
    let provisoire = fichier.with_extension("tmp");
    fs::write(&provisoire, table.to_csv())
        .and_then(|()| fs::rename(&provisoire, &fichier))
        .with_context(|| format!("impossible d'écrire le fichier « {} »", fichier.display()))
}

/// File name of a table: table name plus .csv, stripped of the characters forbidden
/// in a file name.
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

/// Renders a CSV line: fields separated by commas, values enclosed in double quotes
/// when needed.
fn ligne_csv(valeurs: &[String]) -> String {
    let champs: Vec<String> = valeurs.iter().map(|v| echapper_csv(v)).collect();
    let mut out = champs.join(",");
    out.push('\n');
    out
}

/// Encodes a CSV value: quotes doubled inside, outer quotes if the value contains a
/// comma, a quote or a line break.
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

/// Parses CSV content and returns its records.
///
/// Fields may be enclosed in double quotes (an inner quote is then doubled) and
/// contain commas or line breaks. Empty lines are ignored.
pub(crate) fn parse_csv(contenu: &str) -> Vec<Vec<String>> {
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
                    // An entirely empty line is ignored.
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
                // Like Splunk, what follows the closing quote is ignored.
                _ => i += 1,
            },
        }
    }

    match etat {
        // End of file on an empty field, or, like Splunk, in a field never closed: nothing
        // to add.
        Etat::Debut | Etat::Entoure => {}
        Etat::Nu | Etat::Ferme => {
            enregistrement.push(std::mem::take(&mut champ));
            enregistrements.push(enregistrement);
        }
    }
    enregistrements
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Temporary test directory, placed in the Cargo target (workspace) and cleaned
    /// before use.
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
        assert_eq!(csv, "id,texte\n1,\"il dit « bonjour », puis partit\"\n");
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
    fn csv_malforme_se_lit_comme_dans_splunk() {
        let csv = "a,b\n1\n2,3,4\n5,x\"y\"z\n\"6\"z,7\n8,\"9";
        let table = KvTable::from_csv("t", csv).expect("lecture CSV");
        assert_eq!(
            table.rows,
            [["1", ""], ["2", "3"], ["5", "x\"y\"z"], ["6", "7"]]
        );
    }

    #[test]
    fn une_table_illisible_n_empeche_pas_les_autres() {
        let dir = rep_test("illisible");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("vide.csv"), "").unwrap();
        fs::write(dir.join("latin.csv"), b"nom\ncaf\xe9\n").unwrap();
        let store = KvStore::open(&dir).expect("ouverture du magasin");
        assert_eq!(store.names(), ["latin"]);
        let _ = fs::remove_dir_all(&dir);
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
        assert_eq!(table.rows[0], ["10.0.0.1", "web01"]);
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
}
