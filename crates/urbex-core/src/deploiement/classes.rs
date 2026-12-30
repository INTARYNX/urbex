//! `serverclass.conf` : les classes, leurs applications et leurs clients.
//!
//! Trois niveaux, du plus large au plus precis : `[global]`,
//! `[serverClass:<classe>]` et `[serverClass:<classe>:app:<application>]`.

use super::xml;
use crate::config::{booleen, ConfFile};
use anyhow::{bail, Context, Result};
use fancy_regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Ce qu'un client dit de lui, et d'ou il appelle.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Machine {
    pub nom: String,
    pub ip: String,
    pub dns: String,
    pub hote: String,
    pub guid: String,
    /// `linux-x86_64`, `windows-x64`…
    pub systeme: String,
}

/// Un motif de Splunk : une expression reguliere ou `.` est un point et `*`
/// n'importe quoi, sur la valeur entiere et sans casse.
fn motif(m: &str) -> Result<Regex> {
    let (mut out, mut echappe) = (String::from("(?i)^(?:"), false);
    for c in m.trim().chars() {
        match c {
            '.' if !echappe => out += "\\.",
            '*' if !echappe => out += ".*",
            c => out.push(c),
        }
        echappe = c == '\\' && !echappe;
    }
    out += ")$";
    Regex::new(&out).with_context(|| format!("invalid pattern '{m}'"))
}

fn suit(l: &[Regex], v: &str) -> bool {
    !v.is_empty() && l.iter().any(|r| r.is_match(v).unwrap_or(false))
}

/// Filtre d'un niveau, herite de celui du dessus quand il ne dit rien.
#[derive(Debug, Clone, Default)]
struct Filtre {
    /// `filterType = blacklist` : tout le monde, sauf.
    ouvert: bool,
    blanche: Vec<Regex>,
    noire: Vec<Regex>,
    systemes: Vec<Regex>,
}

impl Filtre {
    fn laisse(&self, m: &Machine) -> bool {
        let dans = |l: &[Regex]| {
            [&m.nom, &m.ip, &m.dns, &m.hote, &m.guid]
                .iter()
                .any(|v| suit(l, v))
        };
        let (blanche, noire) = (dans(&self.blanche), dans(&self.noire));
        let choisi = match self.ouvert {
            true => blanche || !noire,
            false => blanche && !noire,
        };
        choisi && (self.systemes.is_empty() || suit(&self.systemes, &m.systeme))
    }
}

/// Une cle a l'un des niveaux donnes, du plus precis au plus large.
fn valeur<'a>(conf: &'a ConfFile, niveaux: &[&str], cle: &str) -> Option<&'a str> {
    let l = niveaux.iter().filter_map(|s| conf.get(s, cle));
    l.map(str::trim).find(|v| !v.is_empty())
}

/// Entrees d'une liste d'un niveau ; `None` s'il n'en dit rien.
fn liste(conf: &ConfFile, stanza: &str, nom: &str, home: &Path) -> Result<Option<Vec<Regex>>> {
    let Some(cles) = conf.stanzas.get(stanza) else {
        return Ok(None);
    };
    let prefixe = format!("{nom}.");
    let mut dite = false;
    let mut l = Vec::new();
    for (k, v) in cles {
        let Some(n) = k.strip_prefix(&prefixe) else {
            continue;
        };
        if v.trim().is_empty() {
            continue;
        }
        if n.bytes().all(|c| c.is_ascii_digit()) {
            dite = true;
            l.push(motif(v)?);
        } else if n == "from_pathname" {
            dite = true;
            let dit = |s: &str| conf.get(stanza, &format!("{prefixe}{s}"));
            for v in d_un_fichier(&home.join(v.trim()), dit)? {
                l.push(motif(&v)?);
            }
        }
    }
    Ok(dite.then_some(l))
}

/// `from_pathname` : une valeur par ligne, ou une colonne d'un CSV.
fn d_un_fichier<'a>(f: &Path, dit: impl Fn(&str) -> Option<&'a str>) -> Result<Vec<String>> {
    let texte = std::fs::read_to_string(f).with_context(|| f.display().to_string())?;
    let texte = texte.trim_start_matches('\u{feff}');
    let Some(champ) = dit("select_field") else {
        let l = texte.lines().map(str::trim).filter(|l| !l.is_empty());
        return Ok(l.map(str::to_string).collect());
    };
    let mut lignes = texte.lines().filter(|l| !l.trim().is_empty()).map(cellules);
    let mut entete = None;
    let mut colonne = |c: &str| -> Result<usize> {
        if let Ok(n) = c.trim().parse::<usize>() {
            return n.checked_sub(1).context("field numbers start at 1");
        }
        let e: &Vec<String> = entete.get_or_insert_with(|| lignes.next().unwrap_or_default());
        let n = e.iter().position(|x| x == c.trim());
        n.with_context(|| format!("{}: no field '{c}'", f.display()))
    };
    let choix = colonne(champ)?;
    let garde = match (dit("where_field"), dit("where_equals")) {
        (Some(c), Some(v)) => {
            let l: Result<Vec<Regex>> = v.split(',').map(motif).collect();
            Some((colonne(c)?, l?))
        }
        (None, None) => None,
        _ => bail!("where_field and where_equals go together"),
    };
    Ok(lignes
        .filter(|l| {
            garde
                .as_ref()
                .is_none_or(|(n, m)| l.get(*n).is_some_and(|v| suit(m, v)))
        })
        .filter_map(|l| l.get(choix).cloned())
        .filter(|v| !v.is_empty())
        .collect())
}

/// Cellules d'une ligne de CSV.
fn cellules(ligne: &str) -> Vec<String> {
    let (mut l, mut c, mut dedans) = (Vec::new(), String::new(), false);
    let mut suite = ligne.chars().peekable();
    while let Some(x) = suite.next() {
        match x {
            '"' if dedans && suite.peek() == Some(&'"') => {
                suite.next();
                c.push('"');
            }
            '"' => dedans = !dedans,
            ',' if !dedans => l.push(std::mem::take(&mut c)),
            x => c.push(x),
        }
    }
    l.push(c);
    l.into_iter().map(|c| c.trim().to_string()).collect()
}

/// Ce que le client fait d'une application recue.
#[derive(Debug, Clone, PartialEq)]
pub struct Reglages {
    pub relancer: bool,
    pub relancer_web: bool,
    pub recharger: bool,
    pub relancer_si_besoin: bool,
    /// `enabled`, `disabled` ou `noop`.
    pub etat: String,
    /// Chemins de l'application laisses tels quels chez le client.
    pub exclus: Vec<String>,
}

impl Reglages {
    fn lire(conf: &ConfFile, niveaux: &[&str]) -> Result<Reglages> {
        let oui = |cle: &str| valeur(conf, niveaux, cle).is_some_and(booleen);
        let etat = valeur(conf, niveaux, "stateOnClient").unwrap_or("enabled");
        let etat = etat.to_ascii_lowercase();
        if !matches!(etat.as_str(), "enabled" | "disabled" | "noop") {
            bail!("stateOnClient must be enabled, disabled or noop");
        }
        let exclus = valeur(conf, niveaux, "excludeFromUpdate").unwrap_or_default();
        Ok(Reglages {
            relancer: oui("restartSplunkd"),
            relancer_web: oui("restartSplunkWeb"),
            recharger: oui("issueReload"),
            relancer_si_besoin: oui("restartIfNeeded"),
            etat,
            exclus: exclus
                .split(',')
                .map(|e| e.trim().trim_start_matches("$app_root$").trim_matches('/'))
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect(),
        })
    }

    /// Attributs d'une reponse, avec les noms de Splunk.
    fn attributs(&self) -> String {
        format!(
            "restartSplunkd=\"{}\" restartSplunkWeb=\"{}\" stateOnClient=\"{}\" \
             issueReload=\"{}\" restartIfNeeded=\"{}\" excludeFromUpdate=\"{}\"",
            self.relancer,
            self.relancer_web,
            self.etat,
            self.recharger,
            self.relancer_si_besoin,
            xml(&self.exclus.join(","))
        )
    }
}

#[derive(Debug, Clone)]
pub struct Application {
    pub nom: String,
    /// Son dossier sur le serveur.
    pub dossier: PathBuf,
    pub reglages: Reglages,
    filtre: Filtre,
}

#[derive(Debug, Clone)]
pub struct Classe {
    pub nom: String,
    pub depot: PathBuf,
    pub reglages: Reglages,
    pub applications: Vec<Application>,
    filtre: Filtre,
    /// Ou le client installe, et ou il telecharge.
    vers: String,
    source: String,
}

impl Classe {
    pub fn laisse(&self, m: &Machine) -> bool {
        self.filtre.laisse(m)
    }
}

/// Tout ce que ce serveur distribue.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Faux sans `serverclass.conf`, ou avec `[global] disabled`.
    pub actif: bool,
    pub depot: PathBuf,
    pub classes: Vec<Classe>,
}

const VERS: &str = "$SPLUNK_HOME/etc/apps";
const SOURCE: &str = "$deploymentServerUri$/services/streams/deployment?name=$tenantName$:$serverClassName$:$appName$";

/// `[serverClass:a]` rend `(a, None)`, `[serverClass:a:app:b]` `(a, Some(b))`.
pub fn stanza_de(nom: &str) -> Option<(&str, Option<&str>)> {
    let reste = nom.strip_prefix("serverClass:")?;
    Some(match reste.split_once(":app:") {
        Some((c, a)) => (c, Some(a)),
        None => (reste, None),
    })
}

/// Applications d'un depot.
pub fn depot(dossier: &Path) -> Vec<String> {
    let l = std::fs::read_dir(dossier).into_iter().flatten().flatten();
    let mut noms: Vec<String> = l
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| super::nom_valide(n) && !n.starts_with("_splunk"))
        .collect();
    noms.sort();
    noms
}

impl Plan {
    /// Lit `serverclass.conf`. Une erreur garde le plan precedent : un client
    /// retire ce qui n'est plus dans sa liste.
    pub fn lire(conf: &ConfFile, etc: &Path) -> Result<Plan> {
        let home = etc.parent().unwrap_or(Path::new("."));
        let chemin = |v: &str| match v.strip_prefix("$SPLUNK_HOME/etc") {
            // `--etc` peut etre ailleurs que sous SPLUNK_HOME.
            Some(r) => etc.join(r.trim_start_matches('/')),
            None => home.join(v.replace("$SPLUNK_HOME", &home.to_string_lossy())),
        };
        let defaut = "$SPLUNK_HOME/etc/deployment-apps";
        let mut stanzas: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for s in conf.noms() {
            match stanza_de(s) {
                Some((c, None)) => drop(stanzas.entry(c).or_default()),
                Some((c, Some(a))) => stanzas.entry(c).or_default().push(a),
                None => {}
            }
        }
        let dite = conf.stanzas.contains_key("global") || !stanzas.is_empty();
        let mut plan = Plan {
            actif: dite && !conf.get("global", "disabled").is_some_and(booleen),
            depot: chemin(valeur(conf, &["global"], "repositoryLocation").unwrap_or(defaut)),
            classes: Vec::new(),
        };
        let commun = filtre(conf, "global", &Filtre::default(), home, false)?;
        for (nom, apps) in stanzas {
            let s = format!("serverClass:{nom}");
            // Une application peut etre rangee sous une classe non declaree.
            if !super::nom_valide(nom) {
                bail!("[{s}]: invalid server class name");
            }
            let classe = classe(conf, nom, &apps, &commun, home, |v| {
                chemin(v.unwrap_or(defaut))
            });
            plan.classes.push(classe.with_context(|| format!("[{s}]"))?);
        }
        Ok(plan)
    }

    /// Ce que cette machine doit avoir, classe par classe.
    pub fn pour(&self, m: &Machine) -> Vec<(&Classe, Vec<&Application>)> {
        let classes = self.classes.iter().filter(|c| c.laisse(m));
        classes
            .map(|c| {
                let l = c.applications.iter().filter(|a| a.filtre.laisse(m));
                (c, l.collect())
            })
            .collect()
    }

    /// La reponse a l'appel d'une machine. `somme` rend celle du paquet d'une
    /// application, ou `None` si elle n'est plus la.
    pub fn reponse(&self, m: &Machine, somme: impl Fn(&Application) -> Option<u64>) -> String {
        let mut x = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<deployResponse restartSplunkd=\"false\" \
             restartSplunkWeb=\"false\" stateOnClient=\"enabled\" issueReload=\"false\" \
             repositoryLocation=\"{VERS}\" endpoint=\"{SOURCE}\">\n"
        );
        for (c, apps) in self.pour(m) {
            let l: Vec<_> = apps
                .iter()
                .filter_map(|a| Some((a, somme(a)?)))
                .map(|(a, n)| {
                    format!(
                        "    <app name=\"{}\" checksum=\"{n}\" {}/>\n",
                        xml(&a.nom),
                        a.reglages.attributs()
                    )
                })
                .collect();
            if l.is_empty() {
                continue;
            }
            x += &format!(
                "  <serverClass name=\"{}\" {} repositoryLocation=\"{}\" endpoint=\"{}\">\n",
                xml(&c.nom),
                c.reglages.attributs(),
                xml(&c.vers),
                xml(&c.source)
            );
            l.iter().for_each(|l| x += l);
            x += "  </serverClass>\n";
        }
        x + "</deployResponse>\n"
    }
}

/// Le filtre d'un niveau. Donner l'une des deux listes remplace les deux ; au
/// niveau d'une application, `machineTypesFilter` les remplace aussi.
fn filtre(
    conf: &ConfFile,
    stanza: &str,
    dessus: &Filtre,
    home: &Path,
    application: bool,
) -> Result<Filtre> {
    let mut f = dessus.clone();
    if let Some(t) = valeur(conf, &[stanza], "filterType") {
        f.ouvert = match t.to_ascii_lowercase().as_str() {
            "whitelist" => false,
            "blacklist" => true,
            _ => bail!("filterType must be whitelist or blacklist"),
        };
    }
    let lire = |nom: &str| liste(conf, stanza, nom, home);
    let (blanche, noire) = (lire("whitelist")?, lire("blacklist")?);
    let systemes = valeur(conf, &[stanza], "machineTypesFilter").filter(|_| stanza != "global");
    if blanche.is_some() || noire.is_some() || (application && systemes.is_some()) {
        f.blanche = blanche.unwrap_or_default();
        f.noire = noire.unwrap_or_default();
    }
    if let Some(s) = systemes {
        let l = s.split(',').filter(|s| !s.trim().is_empty()).map(motif);
        f.systemes = l.collect::<Result<_>>()?;
    }
    Ok(f)
}

fn classe(
    conf: &ConfFile,
    nom: &str,
    apps: &[&str],
    commun: &Filtre,
    home: &Path,
    chemin: impl Fn(Option<&str>) -> PathBuf,
) -> Result<Classe> {
    let s = format!("serverClass:{nom}");
    let niveaux = [s.as_str(), "global"];
    let filtre_c = filtre(conf, &s, commun, home, false)?;
    let ici = chemin(valeur(conf, &niveaux, "repositoryLocation"));
    let mut applications = Vec::new();
    for a in apps {
        let sa = format!("{s}:app:{a}");
        let reglages = Reglages::lire(conf, &[&sa, &s, "global"])?;
        let filtre = filtre(conf, &sa, &filtre_c, home, true).with_context(|| format!("[{sa}]"))?;
        if valeur(conf, &[&sa], "appFile").is_some() {
            bail!("[{sa}]: appFile is not supported, the app must be a folder");
        }
        let noms = match *a {
            "*" => depot(&ici),
            a if super::nom_valide(a) => vec![a.to_string()],
            _ => bail!("[{sa}]: invalid app name"),
        };
        applications.extend(noms.into_iter().map(|nom| Application {
            dossier: ici.join(&nom),
            nom,
            reglages: reglages.clone(),
            filtre: filtre.clone(),
        }));
    }
    let dit = |cle: &str, defaut: &str| valeur(conf, &niveaux, cle).unwrap_or(defaut).to_string();
    Ok(Classe {
        nom: nom.to_string(),
        reglages: Reglages::lire(conf, &niveaux)?,
        applications,
        filtre: filtre_c,
        vers: dit("targetRepositoryLocation", VERS),
        source: dit("endpoint", SOURCE),
        depot: ici,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_conf;

    fn machine(nom: &str, ip: &str) -> Machine {
        Machine {
            nom: nom.into(),
            ip: ip.into(),
            dns: format!("{nom}.essai.org"),
            hote: nom.to_uppercase(),
            guid: "AB-1".into(),
            systeme: "linux-x86_64".into(),
        }
    }

    fn plan(texte: &str) -> Result<Plan> {
        Plan::lire(&parse_conf(texte), Path::new("/s/etc"))
    }

    fn vues(texte: &str, m: &Machine) -> Vec<String> {
        let p = plan(texte).unwrap();
        let l = p.pour(m).into_iter();
        l.flat_map(|(c, a)| a.into_iter().map(|a| format!("{}/{}", c.nom, a.nom)))
            .collect()
    }

    #[test]
    fn les_motifs_sont_ceux_de_splunk() {
        for (m, v, oui) in [
            ("10.1.1.*", "10.1.1.7", true),
            ("10.1.1.*", "10x1.1.7", false),
            ("*.Essai.org", "web.essai.ORG", true),
            ("web", "web01", false),
            (r"web\d+", "web01", true),
            (r"a\.b", "a.b", true),
            ("web|db", "db", true),
            ("web|db", "dbx", false),
        ] {
            assert_eq!(motif(m).unwrap().is_match(v).unwrap(), oui, "{m} {v}");
        }
    }

    #[test]
    fn les_listes_se_combinent_selon_le_type_de_filtre() {
        let app = "[serverClass:c:app:a]\n";
        let vu = |regles: &str, m: &Machine| {
            !vues(&format!("[serverClass:c]\n{regles}\n{app}"), m).is_empty()
        };
        let (web, db) = (machine("web", "10.0.0.1"), machine("db", "10.0.0.2"));
        // Rien, blanche seule, les deux.
        assert!(!vu("", &web));
        assert!(vu("whitelist.3 = web", &web) && !vu("whitelist.3 = web", &db));
        assert!(!vu("whitelist.0 = *\nblacklist.0 = web", &web));
        let ouvert = "filterType = blacklist\nblacklist.0 = 10.*\nwhitelist.0 = ab-1";
        assert!(vu(ouvert, &web));
        assert!(!vu("filterType = blacklist\nblacklist.0 = 10.*", &web));
        assert!(vu("filterType = blacklist", &web));
        // Le systeme s'ajoute.
        assert!(!vu(
            "whitelist.0 = *\nmachineTypesFilter = windows-*, darwin",
            &web
        ));
        assert!(vu(
            "whitelist.0 = *\nmachineTypesFilter = windows-*, linux-*",
            &web
        ));
    }

    #[test]
    fn un_niveau_herite_ou_remplace_les_deux_listes() {
        let web = machine("web", "10.0.0.1");
        let c = "[global]\nwhitelist.0 = *\nblacklist.0 = web\n[serverClass:c]\n";
        assert!(vues(&format!("{c}[serverClass:c:app:a]\n"), &web).is_empty());
        let c = format!("{c}whitelist.0 = w*\n");
        assert_eq!(vues(&format!("{c}[serverClass:c:app:a]\n"), &web), ["c/a"]);
        // Depuis Splunk 9.4.3, une liste noire seule n'ouvre a personne.
        for (regle, vu) in [
            ("blacklist.0 = zz", false),
            ("blacklist.0 = zz\nfilterType = blacklist", true),
            ("machineTypesFilter = linux-*", false),
            ("machineTypesFilter = linux-*\nwhitelist.0 = *", true),
            ("restartSplunkd = 1", true),
        ] {
            let l = vues(&format!("{c}[serverClass:c:app:a]\n{regle}\n"), &web);
            assert_eq!(!l.is_empty(), vu, "{regle}");
        }
    }

    #[test]
    fn la_liste_vient_aussi_d_un_fichier() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-deploiement/listes");
        std::fs::create_dir_all(d.join("etc")).unwrap();
        std::fs::write(d.join("noms.txt"), "web\n\ndb*\n").unwrap();
        std::fs::write(
            d.join("parc.csv"),
            "nom,\"role, vu\"\nweb,front\n\"db\",base\n",
        )
        .unwrap();
        let vu = |regles: &str, nom: &str| {
            let t = format!("[serverClass:c]\n{regles}\n[serverClass:c:app:a]\n");
            let p = Plan::lire(&parse_conf(&t), &d.join("etc"))?;
            Ok::<_, anyhow::Error>(!p.pour(&machine(nom, "1.1.1.1")).is_empty())
        };
        let txt = "whitelist.from_pathname = noms.txt";
        assert!(vu(txt, "web").unwrap() && vu(txt, "db7").unwrap() && !vu(txt, "x").unwrap());
        let csv = "whitelist.from_pathname = parc.csv\nwhitelist.select_field = nom\n\
                   whitelist.where_field = role, vu\nwhitelist.where_equals = FR*, z";
        assert!(vu(csv, "web").unwrap() && !vu(csv, "db").unwrap());
        let numero = "whitelist.from_pathname = parc.csv\nwhitelist.select_field = 1";
        assert!(vu(numero, "db").unwrap());
        assert!(vu("whitelist.from_pathname = absent", "web").is_err());
    }

    #[test]
    fn les_reglages_descendent_et_la_reponse_se_lit() {
        let p = plan(
            "[global]\nrestartSplunkd = true\nexcludeFromUpdate = $app_root$/local, bin/x\n\
             [serverClass:c&d]\n",
        );
        assert!(p.is_err(), "un nom qui sort des regles");
        let p = plan(
            "[global]\nrestartSplunkd = true\nexcludeFromUpdate = $app_root$/local, bin/x\n\
             [serverClass:c]\nwhitelist.0 = *\nstateOnClient = noop\n\
             [serverClass:c:app:a]\nrestartSplunkd = false\n[serverClass:c:app:parti]\n",
        )
        .unwrap();
        assert!(p.actif);
        let a = &p.classes[0].applications[0];
        assert_eq!(a.dossier, Path::new("/s/etc/deployment-apps/a"));
        assert!(!a.reglages.relancer && p.classes[0].reglages.relancer);
        assert_eq!(a.reglages.exclus, ["local", "bin/x"]);
        let r = p.reponse(&machine("web", ""), |a| (a.nom == "a").then_some(7));
        let x = roxmltree::Document::parse(&r).unwrap();
        let apps: Vec<_> = x.descendants().filter(|n| n.has_tag_name("app")).collect();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].attribute("checksum"), Some("7"));
        assert_eq!(apps[0].attribute("stateOnClient"), Some("noop"));
        // Sans fichier, ou coupe : ce serveur ne distribue rien.
        assert!(!plan("").unwrap().actif);
        assert!(
            !plan("[global]\ndisabled = 1\n[serverClass:c]\n")
                .unwrap()
                .actif
        );
        for faux in [
            "[serverClass:c]\nwhitelist.0 = (\n",
            "[serverClass:c]\nfilterType = x\n",
            "[serverClass:c:app:../x]\n",
            "[serverClass:c]\nstateOnClient = x\n",
            "[serverClass:c:app:a]\nappFile = a.tgz\n",
        ] {
            assert!(plan(faux).is_err(), "{faux}");
        }
    }
}
