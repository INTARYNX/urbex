//! Entrees `[WinEventLog://<journal>]` : les journaux d'evenements de Windows.
//!
//! Un evenement arrive en XML. Il est livre tel quel (`renderXml`), ou sous
//! la forme classique de Splunk : une date, des lignes `Cle=valeur`, puis
//! `Message=` jusqu'a la fin. Tout ce qui ne parle pas a Windows est ici ;
//! `windows.rs` lit les journaux.

#[cfg(windows)]
mod windows;

use super::{Commun, Stanza};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Local, TimeZone};
use fancy_regex::Regex;

/// Un journal a suivre.
#[derive(Debug, Clone)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Journal {
    pub commun: Commun,
    /// `Application`, `Microsoft-Windows-Sysmon/Operational`...
    pub canal: String,
    /// Rien que ce qui arrive apres le demarrage.
    nouveaux: bool,
    xml: bool,
    /// Cherche le nom des comptes.
    comptes: bool,
    /// `host` est la machine d'origine de l'evenement.
    host_d_origine: bool,
    omis: Vec<String>,
    garder: Vec<Filtre>,
    jeter: Vec<Filtre>,
}

/// Une ligne de `whitelist` ou de `blacklist`.
#[derive(Debug, Clone)]
enum Filtre {
    /// Des numeros d'evenements, bornes comprises.
    Numeros(Vec<(u32, u32)>),
    /// Toutes les expressions doivent convenir.
    Champs(Vec<(String, Regex)>),
}

/// Cles permises dans un filtre.
const CLES: [&str; 19] = [
    "Category",
    "CategoryString",
    "ComputerName",
    "EventCode",
    "EventType",
    "Keywords",
    "LogName",
    "Message",
    "OpCode",
    "RecordNumber",
    "Sid",
    "SidType",
    "SourceName",
    "TaskCategory",
    "Type",
    "User",
    "$TimeGenerated",
    "$Timestamp",
    "$XmlRegex",
];

impl Filtre {
    fn lire(v: &str) -> Result<Filtre> {
        if v.starts_with(|c: char| c.is_ascii_digit()) {
            let borne = |t: &str| {
                t.trim()
                    .parse::<u32>()
                    .map_err(|_| anyhow!("numero invalide '{t}'"))
            };
            let bornes = v.split(',').filter(|m| !m.trim().is_empty()).map(|m| {
                let (a, b) = m.split_once('-').unwrap_or((m, m));
                Ok((borne(a)?, borne(b)?))
            });
            return Ok(Filtre::Numeros(bornes.collect::<Result<_>>()?));
        }
        let mut champs = Vec::new();
        let mut reste = v.trim();
        while !reste.is_empty() {
            let (cle, suite) = reste
                .split_once('=')
                .ok_or_else(|| anyhow!("cle=regex attendu dans '{reste}'"))?;
            let cle = cle.trim();
            let Some(cle) = CLES.iter().find(|c| c.eq_ignore_ascii_case(cle)) else {
                bail!("cle inconnue '{cle}'");
            };
            let suite = suite.trim_start();
            // Le premier caractere delimite l'expression.
            let d = suite
                .chars()
                .next()
                .ok_or_else(|| anyhow!("{cle} : vide"))?;
            let (expr, suite) = suite[d.len_utf8()..]
                .split_once(d)
                .ok_or_else(|| anyhow!("{cle} : {d} final absent"))?;
            champs.push((cle.to_string(), Regex::new(expr)?));
            reste = suite.trim_start();
        }
        Ok(Filtre::Champs(champs))
    }

    fn convient(&self, e: &Evenement) -> bool {
        match self {
            Filtre::Numeros(l) => l.iter().any(|(a, b)| (*a..=*b).contains(&e.numero)),
            Filtre::Champs(l) => l
                .iter()
                .all(|(cle, r)| r.is_match(&e.champ(cle)).unwrap_or(false)),
        }
    }

    /// Vrai si le filtre lit autre chose que le XML brut.
    fn textes(&self) -> bool {
        matches!(self, Filtre::Champs(l) if l.iter().any(|(c, _)| c != "$XmlRegex"))
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Journal {
    pub(super) fn lire(s: &Stanza, commun: Commun, canal: &str) -> Result<Journal> {
        let mut connues: Vec<String> = [
            "start_from",
            "current_only",
            "renderXml",
            "evt_resolve_ad_obj",
            "evt_exclude_fields",
            "suppress_text",
            "suppress_sourcename",
            "suppress_keywords",
            "suppress_type",
            "suppress_task",
            "suppress_opcode",
            // Reglages de vitesse, sans objet ici.
            "batch_size",
            "checkpointInterval",
            "use_threads",
            "thread_wait_time_msec",
            "use_old_eventlog_api",
        ]
        .map(String::from)
        .to_vec();
        let canal = canal.trim();
        if canal.is_empty() {
            bail!("inputs.conf [{}] : journal absent", s.nom);
        }
        let mut filtres = [Vec::new(), Vec::new()];
        for (liste, nom) in filtres.iter_mut().zip(["whitelist", "blacklist"]) {
            for n in 0..10 {
                let cle = match n {
                    0 => nom.to_string(),
                    n => format!("{nom}{n}"),
                };
                if let Some(v) = s.v(&cle) {
                    let f = Filtre::lire(v)
                        .map_err(|e| anyhow!("inputs.conf [{}] : {cle} : {e:#}", s.nom))?;
                    liste.push(f);
                }
                connues.push(cle);
            }
        }
        let connues: Vec<&str> = connues.iter().map(String::as_str).collect();
        s.verifier(&connues);
        let nouveaux = s.vrai("current_only", false);
        if s.v("start_from") == Some("newest") {
            if nouveaux {
                bail!(
                    "inputs.conf [{}] : start_from = newest exclut current_only",
                    s.nom
                );
            }
            tracing::warn!(
                "inputs.conf [{}] : start_from = newest, lu du plus ancien au plus recent",
                s.nom
            );
        }
        let mut omis: Vec<String> = s
            .v("evt_exclude_fields")
            .unwrap_or_default()
            .split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        for (cle, champ) in [
            ("suppress_text", "Message"),
            ("suppress_sourcename", "SourceName"),
            ("suppress_keywords", "Keywords"),
            ("suppress_type", "Type"),
            ("suppress_task", "TaskCategory"),
            ("suppress_opcode", "OpCode"),
        ] {
            if s.vrai(cle, false) {
                omis.push(champ.to_string());
            }
        }
        let [garder, jeter] = filtres;
        Ok(Journal {
            canal: canal.to_string(),
            nouveaux,
            xml: s.vrai("renderXml", false),
            comptes: s.vrai("evt_resolve_ad_obj", false),
            host_d_origine: commun.host == "WinEventLogForwardHost",
            commun,
            omis,
            garder,
            jeter,
        })
    }

    /// Vrai s'il faut demander a Windows les textes d'un evenement : c'est ce
    /// qui coute le plus.
    fn textes(&self) -> bool {
        !self.xml || self.garder.iter().chain(&self.jeter).any(Filtre::textes)
    }

    fn garde(&self, e: &Evenement) -> bool {
        (self.garder.is_empty() || self.garder.iter().any(|f| f.convient(e)))
            && !self.jeter.iter().any(|f| f.convient(e))
    }

    fn sorte(&self) -> &'static str {
        if self.xml {
            "XmlWinEventLog"
        } else {
            "WinEventLog"
        }
    }

    /// Nom du fichier qui garde la position dans le journal.
    fn repere(&self) -> String {
        // Un `/` ou un caractere interdit devient `%2F`.
        let nom: String = self
            .canal
            .chars()
            .map(|c| match c {
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '%' => {
                    format!("%{:02X}", c as u32)
                }
                c => c.to_string(),
            })
            .collect();
        format!("{nom}.xml")
    }
}

/// Un evenement, lu dans son XML.
#[derive(Debug, Clone, Default, PartialEq)]
struct Evenement {
    /// En millisecondes.
    temps: i64,
    canal: String,
    source: String,
    numero: u32,
    niveau: u32,
    /// Nom du niveau, dans la langue de Windows.
    genre: String,
    machine: String,
    sid: String,
    /// Nom et sorte du compte, si `evt_resolve_ad_obj`.
    compte: Option<(String, i32)>,
    tache: String,
    categorie: String,
    operation: String,
    enregistrement: String,
    mots_cles: String,
    message: String,
    xml: String,
}

/// Remplace ce que XML 1.0 interdit et que Windows laisse passer.
fn nettoyer(xml: &str) -> String {
    let permis = |c: u32| matches!(c, 9 | 10 | 13) || c >= 32;
    let xml: String = xml
        .chars()
        .map(|c| if permis(c as u32) { c } else { ' ' })
        .collect();
    let refs = regex::Regex::new(r"&#(?:x([0-9A-Fa-f]+)|([0-9]+));").unwrap();
    refs.replace_all(&xml, |c: &regex::Captures| {
        let n = match (c.get(1), c.get(2)) {
            (Some(h), _) => u32::from_str_radix(h.as_str(), 16).ok(),
            (_, d) => d.and_then(|d| d.as_str().parse().ok()),
        };
        match n.filter(|n| permis(*n)).and_then(char::from_u32) {
            Some(_) => c[0].to_string(),
            None => " ".to_string(),
        }
    })
    .into_owned()
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Evenement {
    /// Lit un XML, avec ou sans les textes (`RenderingInfo`).
    fn lire(xml: &str) -> Result<Evenement> {
        let propre;
        let doc = match roxmltree::Document::parse(xml) {
            Ok(d) => d,
            Err(_) => {
                propre = nettoyer(xml);
                roxmltree::Document::parse(&propre)?
            }
        };
        let enfant = |n: roxmltree::Node<'_, '_>, nom: &str| {
            n.children()
                .find(|c| c.has_tag_name(nom) || c.tag_name().name() == nom)
                .map(|c| c.id())
        };
        let racine = doc.root_element();
        let noeud = |id| doc.get_node(id).unwrap();
        let systeme = enfant(racine, "System")
            .map(noeud)
            .ok_or_else(|| anyhow!("System absent"))?;
        let rendu = enfant(racine, "RenderingInfo").map(noeud);
        let sous = |nom: &str| enfant(systeme, nom).map(noeud);
        let attribut = |nom: &str, a: &str| {
            sous(nom)
                .and_then(|n| n.attribute(a).map(str::to_string))
                .unwrap_or_default()
        };
        let texte = |nom: &str| {
            let t = sous(nom).and_then(|n| n.text().map(str::trim));
            t.unwrap_or_default().to_string()
        };
        let affiche = |nom: &str| {
            let t = rendu.and_then(|r| enfant(r, nom)).map(noeud);
            let t = t.and_then(|n| n.text().map(str::trim));
            t.filter(|t| !t.is_empty()).map(str::to_string)
        };
        let nombre = |nom: &str| texte(nom).parse::<u32>().unwrap_or(0);
        let niveau = nombre("Level");
        let mots: Vec<&str> = rendu
            .and_then(|r| enfant(r, "Keywords"))
            .map(noeud)
            .into_iter()
            .flat_map(|k| k.children())
            .filter_map(|k| k.text().map(str::trim))
            .filter(|t| !t.is_empty())
            .collect();
        // Une tache ou une operation sans nom garde son numero.
        let ou_numero = |affiche: Option<String>, numero: String, zero: &str| {
            affiche.unwrap_or(match numero.as_str() {
                "" | "0" => zero.to_string(),
                _ => numero,
            })
        };
        let source = affiche("Provider").unwrap_or_else(|| {
            match attribut("Provider", "EventSourceName").as_str() {
                "" => attribut("Provider", "Name"),
                s => s.to_string(),
            }
        });
        Ok(Evenement {
            temps: DateTime::parse_from_rfc3339(&attribut("TimeCreated", "SystemTime"))
                .map_or_else(|_| crate::time::now_millis(), |t| t.timestamp_millis()),
            canal: texte("Channel"),
            source,
            numero: nombre("EventID"),
            niveau,
            genre: affiche("Level").unwrap_or_else(|| {
                match niveau {
                    1 => "Critical",
                    2 => "Error",
                    3 => "Warning",
                    5 => "Verbose",
                    _ => "Information",
                }
                .to_string()
            }),
            machine: texte("Computer"),
            sid: attribut("Security", "UserID"),
            compte: None,
            tache: texte("Task"),
            categorie: ou_numero(affiche("Task"), texte("Task"), "None"),
            operation: ou_numero(affiche("Opcode"), texte("Opcode"), "Info"),
            enregistrement: texte("EventRecordID"),
            mots_cles: match mots.is_empty() {
                true => "None".to_string(),
                false => mots.join(", "),
            },
            message: affiche("Message").unwrap_or_else(|| sans_description(racine)),
            xml: xml.to_string(),
        })
    }

    /// Date locale, au format de Splunk.
    fn date(&self) -> String {
        Local
            .timestamp_millis_opt(self.temps)
            .single()
            .map(|t| t.format("%m/%d/%Y %I:%M:%S %p").to_string())
            .unwrap_or_default()
    }

    fn champ(&self, cle: &str) -> String {
        match cle {
            "Category" => self.tache.clone(),
            "CategoryString" | "TaskCategory" => self.categorie.clone(),
            "ComputerName" => self.machine.clone(),
            "EventCode" => self.numero.to_string(),
            "EventType" => self.niveau.to_string(),
            "Keywords" => self.mots_cles.clone(),
            "LogName" => self.canal.clone(),
            "Message" => self.message.clone(),
            "OpCode" => self.operation.clone(),
            "RecordNumber" => self.enregistrement.clone(),
            "Sid" => self.sid.clone(),
            "SidType" => match &self.compte {
                Some((_, sorte)) => sorte.to_string(),
                None => "0".to_string(),
            },
            "SourceName" => self.source.clone(),
            "Type" => self.genre.clone(),
            "User" => match &self.compte {
                Some((nom, _)) => nom.clone(),
                None => "NOT_TRANSLATED".to_string(),
            },
            "$TimeGenerated" | "$Timestamp" => self.date(),
            "$XmlRegex" => self.xml.clone(),
            _ => String::new(),
        }
    }

    /// La forme classique, dans l'ordre des lignes de Splunk.
    fn texte(&self, omis: &[String]) -> String {
        let mut out = self.date();
        for cle in [
            "LogName",
            "SourceName",
            "EventCode",
            "EventType",
            "Type",
            "ComputerName",
            "User",
            "Sid",
            "SidType",
            "TaskCategory",
            "OpCode",
            "RecordNumber",
            "Keywords",
            "Message",
        ] {
            let compte = matches!(cle, "User" | "Sid" | "SidType");
            if (compte && self.sid.is_empty()) || omis.iter().any(|o| o.eq_ignore_ascii_case(cle)) {
                continue;
            }
            out += &format!("\n{cle}={}", self.champ(cle));
        }
        out.replace("\r\n", "\n").trim_end().to_string()
    }
}

/// Message d'un evenement dont le programme n'est pas installe : ses valeurs.
fn sans_description(racine: roxmltree::Node) -> String {
    let valeurs: Vec<&str> = racine
        .children()
        .filter(|n| matches!(n.tag_name().name(), "EventData" | "UserData"))
        .flat_map(|n| n.descendants())
        .filter(|n| n.is_text())
        .filter_map(|n| n.text().map(str::trim))
        .filter(|t| !t.is_empty())
        .collect();
    let mut m = "No description found for this event on this computer.".to_string();
    if !valeurs.is_empty() {
        m += &format!(" Event data: {}", valeurs.join("; "));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::super::essais::{dossier, lire};
    use super::*;

    const XML: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
        <System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{5}'/>\
        <EventID Qualifiers='1'>4624</EventID><Version>2</Version><Level>0</Level>\
        <Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>\
        <TimeCreated SystemTime='2024-02-03T04:05:06.789123400Z'/><EventRecordID>12</EventRecordID>\
        <Channel>Security</Channel><Computer>pc.example</Computer><Security/></System>\
        <EventData><Data Name='LogonType'>5</Data><Data Name='Vide'></Data><Data>a &amp; b</Data></EventData>\
        RENDU</Event>";
    const RENDU: &str = "<RenderingInfo Culture='en-US'><Message>Logged on.\r\n\r\nLogon Type:\t\t5</Message>\
        <Level>Information</Level><Task>Logon</Task><Opcode>Info</Opcode><Channel>Security</Channel>\
        <Provider>Microsoft Windows security auditing.</Provider>\
        <Keywords><Keyword>Audit Success</Keyword></Keywords></RenderingInfo>";

    fn journaux(nom: &str, inputs: &str) -> Vec<Journal> {
        lire(&dossier(nom).join("etc"), inputs).journaux
    }

    #[test]
    fn la_forme_classique_est_celle_de_splunk() {
        let mut e = Evenement::lire(&XML.replace("RENDU", RENDU)).unwrap();
        assert_eq!(e.temps, 1_706_933_106_789);
        let suite = "LogName=Security\nSourceName=Microsoft Windows security auditing.\n\
             EventCode=4624\nEventType=0\nType=Information\nComputerName=pc.example\n";
        let fin = "TaskCategory=Logon\nOpCode=Info\nRecordNumber=12\nKeywords=Audit Success\n";
        let message = "Message=Logged on.\n\nLogon Type:\t\t5";
        assert_eq!(e.texte(&[]), format!("{}\n{suite}{fin}{message}", e.date()));
        e.sid = "S-1-5-18".into();
        let texte = e.texte(&["Message".into()]);
        assert!(texte.ends_with(&format!(
            "{suite}User=NOT_TRANSLATED\nSid=S-1-5-18\nSidType=0\n{}",
            fin.trim_end()
        )));
        e.compte = Some(("SYSTEM".into(), 5));
        assert!(e
            .texte(&[])
            .contains("User=SYSTEM\nSid=S-1-5-18\nSidType=5"));
    }

    #[test]
    fn un_evenement_sans_texte_garde_ses_valeurs() {
        let e = Evenement::lire(&XML.replace("RENDU", "")).unwrap();
        assert_eq!(e.source, "Microsoft-Windows-Security-Auditing");
        assert_eq!(
            (e.categorie.as_str(), e.mots_cles.as_str()),
            ("12544", "None")
        );
        assert!(e.message.ends_with("Event data: 5; a & b"), "{}", e.message);
        // Windows laisse passer des caracteres que XML interdit.
        let e = Evenement::lire(&XML.replace("a &amp; b", "a\u{1}b&#x2;c&#65;")).unwrap();
        assert!(e.message.ends_with("5; a b cA"), "{}", e.message);
        assert!(Evenement::lire("<Event/>").is_err());
    }

    #[test]
    fn les_filtres_suivent_les_regles_de_splunk() {
        let e = Evenement::lire(&XML.replace("RENDU", RENDU)).unwrap();
        for (filtres, garde) in [
            ("", true),
            ("whitelist = 4,100-200", false),
            ("whitelist = 4, 4600-4700", true),
            // Une ligne suffit ; dans une ligne, tout doit convenir.
            ("whitelist = 1\nwhitelist3 = 4624", true),
            (
                "whitelist = EventCode=%^4624$% Message=\"Type:\\s+5\"",
                true,
            ),
            (
                "whitelist = EventCode=%^4624$% Message=\"Type:\\s+3\"",
                false,
            ),
            ("whitelist = eventcode=/^46/", true),
            ("blacklist1 = $XmlRegex='<Data Name=.LogonType.>5<'", false),
            ("whitelist = 4624\nblacklist = Type=%Info%", false),
            ("blacklist = User=%x%", true),
        ] {
            let j = journaux("filtres", &format!("[WinEventLog://Security]\n{filtres}\n"));
            assert_eq!(j[0].garde(&e), garde, "{filtres}");
        }
        for faux in [
            "whitelist = 4-x",
            "blacklist = Inconnu=%a%",
            "blacklist = Type=%a",
            "blacklist = Type",
            "whitelist = Type=%(%",
            "start_from = newest\ncurrent_only = 1",
        ] {
            let l = journaux("filtres", &format!("[WinEventLog://Security]\n{faux}\n"));
            assert!(l.is_empty(), "{faux}");
        }
    }

    #[test]
    fn les_reglages_communs_viennent_de_la_stanza_globale() {
        let l = journaux(
            "journaux",
            "[default]\nindex = tout\n[WinEventLog]\nrenderXml = 1\nindex = win\n\
             [WinEventLog://A/B]\nrenderXml = 0\nsuppress_text = 1\n\
             [WinEventLog://ForwardedEvents]\nhost = WinEventLogForwardHost\n\
             [WinEventLog://X]\ndisabled = 1\n[WinEventLog://]\n",
        );
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].xml, l[0].textes()), (false, true));
        assert_eq!(l[0].omis, ["Message"]);
        assert_eq!(l[0].repere(), "A%2FB.xml");
        assert_eq!(l[0].commun.index.as_deref(), Some("win"));
        assert_eq!((l[1].xml, l[1].textes()), (true, false));
        assert!(l[1].host_d_origine);
    }
}
