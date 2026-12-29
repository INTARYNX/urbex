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

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Extension des fichiers CSV qui portent une table.
const CSV_EXTENSION: &str = "csv";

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
    /// La première ligne est l'en-tête de colonnes. Comme Splunk, une ligne trop
    /// courte est complétée par des vides, et les valeurs en trop sont ignorées.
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

/// Un magasin de tables de correspondance.
///
/// Les tables sont en mémoire tant qu'aucun chemin n'est associé ; à partir
/// du moment où le magasin est ouvert sur un répertoire, chaque table est
/// écrite dans un fichier CSV nommé d'après elle.
#[derive(Debug, Clone, Default)]
pub struct KvStore {
    tables: BTreeMap<String, KvTable>,
    path: Option<PathBuf>,
    /// Repertoire des tables lues dans une application.
    fichiers: BTreeMap<String, PathBuf>,
}

impl KvStore {
    /// Crée un magasin en mémoire (aucun chemin sur disque).
    pub fn new() -> KvStore {
        KvStore {
            tables: BTreeMap::new(),
            path: None,
            fichiers: BTreeMap::new(),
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
            // Une table illisible n'empeche pas les autres de servir.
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

    /// Ouvre les fichiers de correspondance des applications :
    /// `etc/apps/<app>/lookups/*.csv`. Les tables creees par une recherche
    /// vont dans l'application `search`.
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

    /// Fichier d'une table, si le magasin est sur disque.
    pub fn fichier(&self, nom: &str) -> Option<PathBuf> {
        Some(self.dossier(nom)?.join(nom_fichier(nom)))
    }

    /// Repertoire du fichier d'une table.
    fn dossier(&self, nom: &str) -> Option<PathBuf> {
        self.fichiers
            .get(nom)
            .cloned()
            .or_else(|| self.path.clone())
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
}

/// Écrit une table dans le répertoire du magasin (nom de table plus .csv).
fn ecrire_table(dir: &Path, nom: &str, table: &KvTable) -> Result<()> {
    let fichier = dir.join(nom_fichier(nom));
    // Un arret pendant l'ecriture laisse l'ancien fichier entier.
    let provisoire = fichier.with_extension("tmp");
    fs::write(&provisoire, table.to_csv())
        .and_then(|()| fs::rename(&provisoire, &fichier))
        .with_context(|| format!("impossible d'écrire le fichier « {} »", fichier.display()))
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
                // Comme Splunk, ce qui suit le guillemet fermant est ignoré.
                _ => i += 1,
            },
        }
    }

    match etat {
        // Fin de fichier sur un champ vide, ou, comme Splunk, dans un champ
        // jamais refermé : rien à ajouter.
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
