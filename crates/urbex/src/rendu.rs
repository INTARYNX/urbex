//! Rendu des resultats de recherche en CSV, XML et JSON, dans les formes
//! relevees sur Splunk 10.9. L'API et la ligne de commande le partagent.

use serde_json::{json, Value};
use urbex_core::langage::{Ligne, Resultat, MAX_EVENEMENTS};

/// Ce que l'on rend : une tranche d'un resultat.
pub struct Rendu<'a> {
    r: &'a Resultat,
    lignes: &'a [Ligne],
    debut: usize,
    /// Un export date en `2026-12-27 16:00:29.000 GMT` et limite les colonnes
    /// CSV d'une recherche d'evenements ; les autres rendus suivent l'ISO 8601.
    export: bool,
}

/// Avertissements et informations d'une recherche, dans la forme du job.
pub fn messages(r: &Resultat) -> Vec<Value> {
    let tronque = r.tronque.then(|| {
        format!(
            "Resultat partiel : seuls les {MAX_EVENEMENTS} evenements les plus recents sont pris en compte."
        )
    });
    let avis = tronque.iter().chain(&r.avis).map(|t| ("WARN", t));
    avis.chain(r.infos.iter().map(|t| ("INFO", t)))
        .map(|(genre, texte)| json!({ "type": genre, "text": texte }))
        .collect()
}

impl<'a> Rendu<'a> {
    pub fn tranche(r: &'a Resultat, debut: usize, nombre: usize) -> Rendu<'a> {
        let a = debut.min(r.lignes.len());
        let b = debut.saturating_add(nombre).min(r.lignes.len());
        Rendu {
            r,
            lignes: &r.lignes[a..b],
            debut,
            export: false,
        }
    }

    pub fn export(r: &'a Resultat) -> Rendu<'a> {
        Rendu {
            r,
            lignes: &r.lignes,
            debut: 0,
            export: true,
        }
    }

    fn valeur(&self, l: &Ligne, champ: &str) -> Value {
        let date = (self.export && champ == "_time").then(|| self.r.date_d_export(l));
        date.flatten()
            .map_or_else(|| self.r.json(l, champ), Value::from)
    }

    fn objet(&self, l: &Ligne) -> Value {
        l.keys()
            .map(|c| (c.clone(), self.valeur(l, c)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    pub fn json(&self) -> Value {
        json!({
            "preview": false,
            "init_offset": self.debut,
            "messages": messages(self.r),
            "fields": self.r.champs.iter().map(|n| json!({ "name": n })).collect::<Vec<_>>(),
            "results": self.lignes.iter().map(|l| self.objet(l)).collect::<Vec<_>>(),
            "highlighted": {},
        })
    }

    /// Un objet JSON par ligne, comme l'export de Splunk, qui ne donne les
    /// messages que d'une recherche sans resultat.
    pub fn json_lignes(&self) -> String {
        if self.lignes.is_empty() {
            let messages = messages(self.r);
            if messages.is_empty() {
                return "{\"preview\":false,\"lastrow\":true}\n".into();
            }
            let o = json!({ "preview": false, "messages": messages, "lastrow": true });
            return format!("{o}\n");
        }
        let mut out = String::new();
        for (i, l) in self.lignes.iter().enumerate() {
            let mut o = json!({ "preview": false, "offset": i, "result": self.objet(l) });
            if i + 1 == self.lignes.len() {
                o["lastrow"] = true.into();
            }
            out += &format!("{o}\n");
        }
        out
    }

    /// Texte brut des evenements.
    pub fn brut(&self) -> String {
        self.lignes
            .iter()
            .filter_map(|l| l.get("_raw"))
            .map(|v| v.texte() + "\n")
            .collect()
    }

    pub fn csv(&self) -> String {
        let champs = &self.r.champs;
        let evenements = self.export && !self.r.transformante && champs.iter().any(|c| c == "_raw");
        let colonnes: Vec<&str> = if evenements {
            [
                "_serial",
                "_time",
                "source",
                "sourcetype",
                "host",
                "index",
                "splunk_server",
                "_raw",
            ]
            .into_iter()
            .filter(|c| *c == "_serial" || champs.iter().any(|x| x == c))
            .collect()
        } else {
            champs.iter().map(String::as_str).collect()
        };
        if colonnes.is_empty() {
            return String::new();
        }
        let mut out = colonnes
            .iter()
            .map(|c| cellule(c))
            .collect::<Vec<_>>()
            .join(",")
            + "\n";
        for (i, l) in self.lignes.iter().enumerate() {
            let valeurs: Vec<String> = colonnes
                .iter()
                .map(|c| match self.valeur(l, c) {
                    Value::Null if *c == "_serial" => i.to_string(),
                    Value::Null => String::new(),
                    v => cellule(&textes(&v).join("\n")),
                })
                .collect();
            out += &(valeurs.join(",") + "\n");
        }
        out
    }

    pub fn xml(&self) -> String {
        let mut out =
            String::from("<?xml version='1.0' encoding='UTF-8'?>\n<results preview='0'>\n<meta>\n");
        if self.r.champs.is_empty() {
            out += "<fieldOrder />\n";
        } else {
            out += "<fieldOrder>\n";
            for c in &self.r.champs {
                out += &format!("<field>{}</field>\n", xml(c));
            }
            out += "</fieldOrder>\n";
        }
        out += "</meta>\n";
        // Splunk ne les donne qu'a l'export.
        let messages = messages(self.r);
        if self.export && !messages.is_empty() {
            out += "<messages>\n";
            for m in &messages {
                let [genre, texte] = ["type", "text"].map(|c| xml(m[c].as_str().unwrap_or("")));
                out += &format!("  <msg type=\"{genre}\">{texte}</msg>\n");
            }
            out += "</messages>\n\n";
        }
        for (i, l) in self.lignes.iter().enumerate() {
            out += &format!("\t<result offset='{}'>\n", self.debut + i);
            for c in &self.r.champs {
                let v = self.valeur(l, c);
                if v.is_null() {
                    continue;
                }
                let textes = textes(&v);
                if c == "_raw" {
                    let brut = xml(&textes.join("\n"));
                    out += &format!("\t\t<field k='_raw'><v xml:space='preserve' trunc='0'>{brut}</v></field>\n");
                    continue;
                }
                out += &format!("\t\t<field k='{}'>\n", xml(c));
                for t in textes {
                    out += &format!("\t\t\t<value><text>{}</text></value>\n", xml(&t));
                }
                out += "\t\t</field>\n";
            }
            out += "\t</result>\n";
        }
        out + "</results>\n"
    }
}

/// Une valeur de resultat est un texte ou une liste de textes.
fn textes(v: &Value) -> Vec<String> {
    match v {
        Value::Array(l) => l.iter().flat_map(textes).collect(),
        Value::String(t) => vec![t.clone()],
        v => vec![v.to_string()],
    }
}

/// Splunk met entre guillemets tout ce qui n'est pas purement
/// alphanumerique, texte vide compris.
fn cellule(t: &str) -> String {
    if !t.is_empty() && t.bytes().all(|c| c.is_ascii_alphanumeric()) {
        t.to_string()
    } else {
        format!("\"{}\"", t.replace('"', "\"\""))
    }
}

/// Echappe un texte pour le XML ; les caracteres de controle y sont interdits.
pub fn xml(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&apos;",
            c if c < ' ' && !"\t\n\r".contains(c) => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use urbex_core::backend::{Backend, SearchRequest};
    use urbex_core::event::Event;
    use urbex_core::langage::{executer, Periode};

    struct Un;
    impl Backend for Un {
        fn search(&self, _: &SearchRequest) -> anyhow::Result<Vec<Event>> {
            Ok(vec![Event {
                time: 1_797_810_127_700,
                index: "splcompat".into(),
                host: "web-01".into(),
                source: "/var/log/web.log".into(),
                sourcetype: "compat:kv".into(),
                raw: "status=404 msg=\"commande 3 ok\"".into(),
                fields: Default::default(),
            }])
        }
    }

    fn jouer(q: &str) -> Resultat {
        executer(
            &Un,
            &urbex_core::langage::completer(q),
            Periode::lire("", ""),
            10,
        )
        .unwrap()
    }

    // Les textes attendus sont ceux de Splunk.
    #[test]
    fn csv_comme_splunk() {
        let r = jouer(
            r#"| makeresults | eval a=0.5,b=-3,c="",d="a b",f="a_b",g="A9",h="1e5",m=split("p q"," ") | table a b c d f g h m n"#,
        );
        assert_eq!(
            Rendu::export(&r).csv(),
            "a,b,c,d,f,g,h,m,n\n\"0.5\",\"-3\",\"\",\"a b\",\"a_b\",A9,1e5,\"p\nq\",\n"
        );
        assert_eq!(Rendu::export(&jouer("| makeresults count=0")).csv(), "");
        let r = jouer("search index=splcompat | eval z=1");
        assert_eq!(
            Rendu::export(&r).csv(),
            "\"_serial\",\"_time\",source,sourcetype,host,index,\"splunk_server\",\"_raw\"\n\
             0,\"2026-12-20 23:42:07.700 GMT\",\"/var/log/web.log\",\"compat:kv\",\"web-01\",splcompat,urbex,\
             \"status=404 msg=\"\"commande 3 ok\"\"\"\n"
        );
    }

    #[test]
    fn xml_comme_splunk() {
        let r = jouer(r#"| makeresults | eval a="x,\"y\" <b>", m=split("p q"," ") | table a m"#);
        assert_eq!(
            Rendu::export(&r).xml(),
            "<?xml version='1.0' encoding='UTF-8'?>\n<results preview='0'>\n<meta>\n<fieldOrder>\n<field>a</field>\n\
             <field>m</field>\n</fieldOrder>\n</meta>\n\t<result offset='0'>\n\t\t<field k='a'>\n\
             \t\t\t<value><text>x,&quot;y&quot; &lt;b&gt;</text></value>\n\t\t</field>\n\t\t<field k='m'>\n\
             \t\t\t<value><text>p</text></value>\n\t\t\t<value><text>q</text></value>\n\t\t</field>\n\t</result>\n</results>\n"
        );
        let vide = Rendu::export(&jouer("| makeresults count=0")).xml();
        assert!(
            vide.contains("<meta>\n<fieldOrder />\n</meta>\n</results>"),
            "{vide}"
        );
        let ev = Rendu::export(&jouer("search index=splcompat")).xml();
        assert!(
            ev.contains("<field k='_raw'><v xml:space='preserve' trunc='0'>status=404 msg=&quot;"),
            "{ev}"
        );
    }

    #[test]
    fn json_comme_splunk() {
        let r = jouer("| makeresults count=2 | eval a=1 | table a");
        assert_eq!(
            Rendu::export(&r).json_lignes(),
            "{\"offset\":0,\"preview\":false,\"result\":{\"a\":\"1\"}}\n\
             {\"lastrow\":true,\"offset\":1,\"preview\":false,\"result\":{\"a\":\"1\"}}\n"
        );
        let vide = jouer("| makeresults count=0");
        assert_eq!(
            Rendu::export(&vide).json_lignes(),
            "{\"preview\":false,\"lastrow\":true}\n"
        );
        let j = Rendu::tranche(&r, 1, 5).json();
        assert_eq!(
            (
                j["init_offset"].as_u64(),
                j["results"].as_array().unwrap().len()
            ),
            (Some(1), 1)
        );
        let mut muette = jouer("| makeresults count=0");
        muette.avis.push("peer <1>".into());
        muette.infos.push("vu".into());
        let attendus =
            json!([{ "type": "WARN", "text": "peer <1>" }, { "type": "INFO", "text": "vu" }]);
        let e = Rendu::export(&muette);
        assert_eq!(Rendu::tranche(&muette, 0, 5).json()["messages"], attendus);
        let ligne: Value = serde_json::from_str(&e.json_lignes()).unwrap();
        assert_eq!(ligne["messages"], attendus);
        assert!(e.xml().contains(
            "</meta>\n<messages>\n  <msg type=\"WARN\">peer &lt;1&gt;</msg>\n  <msg type=\"INFO\">vu</msg>\n</messages>\n"
        ));
        assert!(!Rendu::tranche(&muette, 0, 5).xml().contains("<msg"));
        // Une tranche hors du resultat est vide.
        assert!(Rendu::tranche(&r, 9, usize::MAX).json()["results"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}
