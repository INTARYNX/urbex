//! Arbre syntaxique de SPL.

use crate::event::FieldValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    And,
    Or,
    Xor,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
    /// Référence à un champ de l'événement.
    Field(String),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    /// Appel de fonction : len(x), if(c,a,b), …
    Call(String, Vec<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    Desc,
}

/// Opérateur d'une contrainte de recherche.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TermOp {
    /// field=valeur
    Eq,
    /// field!=valeur
    Ne,
    /// field>valeur (numérique ou lexicographique)
    Gt,
    Ge,
    Lt,
    Le,
    /// terme nu : recherche plein texte
    Keyword,
}

/// Contrainte de recherche de tête de pipeline.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchTerm {
    pub field: Option<String>,
    pub op: TermOp,
    pub value: String,
    /// Numero de groupe : les termes d'un meme groupe sont cumules (ET), les
    /// groupes sont cumules entre eux (OU). Le AND lie plus fort que le OR.
    pub group: usize,
}

/// Fenetre glissante d'un `streamstats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fenetre {
    /// Nombre d'evenements de la fenetre (`window=5`).
    Evenements(usize),
    /// Duree de la fenetre en millisecondes (`time_window=1h`).
    Duree(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggOp {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    Values,
    Distinct,
    /// dc(field) — comptage de valeurs distinctes
    Dc,
}

#[derive(Debug, Clone)]
pub enum Command {
    Search {
        terms: Vec<SearchTerm>,
    },
    Where(Expr),
    Fields {
        /// Champs a garder (`fields <champs>`).
        keep: Vec<String>,
        /// Champs a retirer (`fields - <champs>`).
        remove: Vec<String>,
    },
    Rename {
        mapping: Vec<(String, String)>,
    },
    Eval {
        assignments: Vec<(String, Expr)>,
    },
    Stats {
        aggs: Vec<(String, AggOp, Option<String>)>,
        by: Vec<String>,
        /// Contraintes supplementaires (`WHERE ...`) : seuls les evenements
        /// qui les satisfont sont agreges.
        where_terms: Option<Vec<SearchTerm>>,
    },
    Sort {
        fields: Vec<(String, SortDir)>,
        limit: Option<usize>,
    },
    Head {
        count: usize,
        offset: usize,
    },
    Tail(usize),
    Regex {
        field: String,
        pattern: String,
    },
    Dedup {
        fields: Vec<String>,
        keep_last: bool,
    },
    Table {
        fields: Vec<String>,
    },
    /// Remplit les champs absents d'une valeur.
    FillNull {
        value: Expr,
        fields: Vec<String>,
    },
    /// Recherche de correspondance dans une table KV.
    ///
    /// `lookup table champ AS sortie`
    Lookup {
        table: String,
        field: String,
        output: String,
    },
    /// Lit une table KV et produit un evenement par ligne.
    InputLookup {
        table: String,
    },
    /// Ecrit le flux courant dans une table KV.
    OutputLookup {
        table: String,
        key: Option<String>,
    },
    /// Ajoute le flux courant a un index (index de resume).
    ///
    /// `collect index=<index>` ; le flux traverse la commande inchange.
    Collect {
        index: String,
    },
    /// Formate les resultats en un seul champ `search`, pour une
    /// sous-recherche : `( ( champ="valeur" AND ... ) OR ... )`.
    Format {
        mvsep: String,
        /// Nombre de resultats formates ; 0 signifie sans limite.
        maxresults: usize,
        row_prefix: String,
        column_prefix: String,
        column_separator: String,
        column_end: String,
        row_separator: String,
        row_end: String,
        emptystr: String,
    },
    /// Statistiques temporelles sur un data model.
    ///
    /// `tstats count FROM datamodel=Web WHERE ... BY ... span=1h`
    TStats {
        aggs: Vec<(String, AggOp, Option<String>)>,
        /// Data model source (`FROM datamodel=...`).
        from: Option<String>,
        /// Contraintes supplementaires (`WHERE ...`).
        where_terms: Vec<SearchTerm>,
        /// Regroupement (`BY ...`).
        by: Vec<String>,
        /// Largeur des seaux de temps (`span=1h`).
        span: Option<String>,
    },
    /// Classement des valeurs les plus frequentes.
    ///
    /// `top status` compte les occurrences de `status` et les classe par
    /// ordre decroissant ; `rare status` les classe par ordre croissant.
    Top {
        field: String,
        /// Second niveau de regroupement (`top status by host`).
        by: Option<String>,
        /// Nombre de lignes conservees.
        limit: usize,
        /// true pour `rare` : les valeurs les moins frequentes d'abord.
        rare: bool,
    },
    /// Pivote les resultats en tableau : une ligne par valeur de x, une
    /// colonne par valeur de y.
    ///
    /// `xyseries [grouped=bool] <x> <y> <donnee>[,<donnee>...] [sep=...]`
    XySeries {
        x_field: String,
        y_name_field: String,
        y_data_fields: Vec<String>,
        sep: String,
        grouped: bool,
    },
    /// Tableau de contingence : compte les evenements par paire de valeurs.
    ///
    /// `crosstab <champ_ligne> <champ_colonne>`
    Crosstab {
        row_field: String,
        column_field: String,
    },
    /// Histogramme : `chart status by host`.
    ///
    /// Les lignes produites sont celles de `stats` ; le rendu graphique
    /// n'est pas dans le perimetre.
    Chart {
        aggs: Vec<(String, AggOp, Option<String>)>,
        by: Vec<String>,
    },
    /// Decoupe les valeurs d'un champ en intervalles de largeur fixee :
    /// `bin _time span=1h`, `bin taille span=100`.
    Bin {
        /// Champ a decouper.
        field: String,
        /// Largeur de l'intervalle : une duree (`1h`) ou un nombre (`100`).
        span: String,
    },
    /// Histogramme temporel : `timechart span=1h count by host`.
    ///
    /// Comme `chart`, mais les evenements sont regroupes par seaux de
    /// temps. Toutes les combinaisons seau x serie sont produites : une
    /// serie absente d'un seau y vaut zero.
    TimeChart {
        aggs: Vec<(String, AggOp, Option<String>)>,
        by: Vec<String>,
        /// Largeur des seaux de temps (`span=1h`). Vide : le pas est choisi
        /// d'apres l'etendue des donnees et `bins`.
        span: String,
        /// Nombre de series conservees (`limit=10`).
        limit: Option<usize>,
        /// Nombre maximal de seaux quand le pas est automatique.
        bins: Option<usize>,
    },
    /// `metadata type=hosts|sources|sourcetypes [index=...]`.
    Metadata {
        field: String,
        indexes: Vec<String>,
    },
    /// Serie de temps synthetique : `gentimes start=... end=... span=1h`.
    ///
    /// Comme chez Splunk, c'est une commande generatrice : le flux courant
    /// est remplace par la serie produite.
    GenTimes {
        /// Borne basse (`start=`). Par defaut, le premier instant du flux.
        start: Option<String>,
        /// Borne haute (`end=`). Par defaut, le dernier instant du flux.
        end: Option<String>,
        /// Largeur des seaux (`span=` ou `increment=`).
        span: Option<String>,
    },
    /// Extrait des champs d'un evenement grace aux groupes nommes d'une
    /// expression reguliere : `rex _raw "(?<utilisateur>\w+)@(?<domaine>\w+)"`.
    Rex {
        field: String,
        pattern: String,
    },
    /// Developpe un champ multi-valeur : un evenement par valeur.
    ///
    /// `mvexpand <champ> [limit=N]` ; limit=0 (defaut) signifie sans limite.
    Mvexpand {
        field: String,
        limit: Option<usize>,
    },
    /// Rejoue la recherche pour chaque valeur d'un champ :
    /// `map host over [search ... | stats values(host) AS host]`.
    Map {
        /// Champ sur lequel la recherche est rejouee.
        field: String,
        /// Sous-recherche qui fournit les valeurs.
        pipeline: Box<Pipeline>,
    },
    /// Ajoute les resultats d'une sous-recherche au flux courant.
    Append {
        pipeline: Box<Pipeline>,
    },
    /// Comme `append`, mais seuls les champs presents dans tous les jeux de
    /// resultats sont conserves.
    Union {
        pipelines: Vec<Pipeline>,
    },
    /// Execute plusieurs sous-recherches et en fusionne les resultats.
    MultiSearch {
        pipelines: Vec<Pipeline>,
    },
    /// Jointure interne du flux courant avec une sous-recherche.
    Join {
        pipeline: Box<Pipeline>,
        /// Champ de jointure.
        field: String,
    },
    /// Convertit des valeurs de champs (fonctions de `convert`).
    ///
    /// `convert [timeformat="..."] (<fonction>(<champ>) [AS <champ>])...`
    Convert {
        timeformat: Option<String>,
        /// (fonction, champ source, alias de sortie eventuel).
        conversions: Vec<(String, String, Option<String>)>,
    },
    /// Joint les resultats avec eux-memes sur un ou plusieurs champs.
    ///
    /// `selfjoin [overwrite=bool] [max=N] [keepsingle=bool] <champ>...`
    Selfjoin {
        fields: Vec<String>,
        overwrite: bool,
        /// Nombre maximal d autres resultats joints ; 0 = sans limite.
        max: usize,
        keepsingle: bool,
    },
    /// Extrait les segments d'un chemin dans des champs numerotes :
    /// `spath uri` produit `uri1`, `uri2`, …
    Spath {
        field: String,
    },
    /// Regroupe les evenements qui partagent les memes valeurs de champ.
    Transaction {
        /// Conditions de regroupement (champ, valeur).
        conditions: Vec<(String, String)>,
        /// Duree maximale d'une transaction (`maxspan`).
        maxspan: Option<String>,
    },
    /// Genere des evenements synthetiques : `makeresults count=5 statut=ok`.
    MakeResults {
        count: usize,
        fields: Vec<(String, FieldValue)>,
    },
    /// Statistiques calculees sur l'ensemble du resultat et reportees sur
    /// chaque evenement : `eventstats avg(duree)`.
    EventStats {
        aggs: Vec<(String, AggOp, Option<String>)>,
    },
    /// Statistiques cumulatives le long du flux : `streamstats count by host`.
    ///
    /// Avec une fenetre, les statistiques ne portent plus que sur les
    /// derniers evenements : `streamstats window=5 count by host`.
    StreamStats {
        aggs: Vec<(String, AggOp, Option<String>)>,
        by: Vec<String>,
        /// Fenetre glissante, si elle est demandee.
        window: Option<Fenetre>,
    },
    /// Restreint le flux aux evenements d'un data model.
    DataModel {
        name: String,
    },
    /// Ajoute les tags de l'evenement.
    Tags,
}

#[derive(Debug, Clone, Default)]
pub struct Pipeline {
    pub commands: Vec<Command>,
}

impl Command {
    /// Nom de la commande, comme ecrit dans la requete.
    pub fn name(&self) -> &'static str {
        match self {
            Command::Search { .. } => "search",
            Command::Where(_) => "where",
            Command::Fields { .. } => "fields",
            Command::Rename { .. } => "rename",
            Command::Eval { .. } => "eval",
            Command::Stats { .. } => "stats",
            Command::Sort { .. } => "sort",
            Command::Head { .. } => "head",
            Command::Tail(_) => "tail",
            Command::Regex { .. } => "regex",
            Command::Rex { .. } => "rex",
            Command::Dedup { .. } => "dedup",
            Command::Mvexpand { .. } => "mvexpand",
            Command::Table { .. } => "table",
            Command::FillNull { .. } => "fillnull",
            Command::Lookup { .. } => "lookup",
            Command::InputLookup { .. } => "inputlookup",
            Command::OutputLookup { .. } => "outputlookup",
            Command::Collect { .. } => "collect",
            Command::Format { .. } => "format",
            Command::TStats { .. } => "tstats",
            Command::DataModel { .. } => "datamodel",
            Command::Tags => "tags",
            Command::Metadata { .. } => "metadata",
            Command::Top { .. } => "top",
            Command::Chart { .. } => "chart",
            Command::XySeries { .. } => "xyseries",
            Command::Crosstab { .. } => "crosstab",
            Command::Bin { .. } => "bin",
            Command::TimeChart { .. } => "timechart",
            Command::GenTimes { .. } => "gentimes",
            Command::MakeResults { .. } => "makeresults",
            Command::EventStats { .. } => "eventstats",
            Command::StreamStats { .. } => "streamstats",
            Command::Spath { .. } => "spath",
            Command::Transaction { .. } => "transaction",
            Command::Append { .. } => "append",
            Command::Union { .. } => "union",
            Command::MultiSearch { .. } => "multisearch",
            Command::Join { .. } => "join",
            Command::Selfjoin { .. } => "selfjoin",
            Command::Convert { .. } => "convert",
            Command::Map { .. } => "map",
        }
    }
}
