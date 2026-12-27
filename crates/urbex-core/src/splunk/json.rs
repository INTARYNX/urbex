//! JSON et XML lus comme `spath`, sans perdre l'ecriture des nombres ni
//! l'ordre des cles.

#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Nul,
    Bool(bool),
    Num(String),
    Txt(String),
    Tab(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn lire(s: &str) -> Option<J> {
        let mut l = Lecteur {
            s: s.as_bytes(),
            src: s,
            i: 0,
        };
        let v = l.valeur(0)?;
        l.blancs();
        (l.i == s.len()).then_some(v)
    }

    pub fn ecrire(&self) -> String {
        let q = |s: &str| serde_json::Value::from(s).to_string();
        match self {
            J::Nul => "null".into(),
            J::Bool(b) => b.to_string(),
            J::Num(n) => n.clone(),
            J::Txt(s) => q(s),
            J::Tab(l) => format!(
                "[{}]",
                l.iter().map(J::ecrire).collect::<Vec<_>>().join(",")
            ),
            J::Obj(o) => format!(
                "{{{}}}",
                o.iter()
                    .map(|(k, v)| format!("{}:{}", q(k), v.ecrire()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }

    /// Texte d'une valeur extraite : un texte perd ses guillemets.
    pub fn texte(&self) -> String {
        match self {
            J::Txt(s) => s.clone(),
            v => v.ecrire(),
        }
    }

    /// Valeurs designees par un chemin `a.b{}.c`, `a{0}`.
    pub fn chemin<'a>(&'a self, chemin: &str) -> Vec<&'a J> {
        let mut noeuds = vec![self];
        for etape in etapes(chemin) {
            noeuds = noeuds
                .into_iter()
                .flat_map(|n| match (&etape, n) {
                    (Etape::Cle(k), J::Obj(o)) => o
                        .iter()
                        .filter(|(c, _)| c == k)
                        .map(|(_, v)| v)
                        .collect::<Vec<_>>(),
                    (Etape::Tous, J::Tab(l)) => l.iter().collect(),
                    (Etape::Rang(i), J::Tab(l)) => l.get(*i).into_iter().collect(),
                    _ => Vec::new(),
                })
                .collect();
        }
        noeuds
    }

    pub fn affecter(&mut self, chemin: &str, valeur: J, ajouter: bool) {
        let mut n = self;
        for etape in etapes(chemin) {
            n = match (etape, n) {
                (Etape::Cle(k), J::Obj(o)) => {
                    let i = match o.iter().position(|(c, _)| *c == k) {
                        Some(i) => i,
                        None => {
                            o.push((k, J::Obj(Vec::new())));
                            o.len() - 1
                        }
                    };
                    &mut o[i].1
                }
                (Etape::Rang(i), J::Tab(l)) if i < l.len() => &mut l[i],
                _ => return,
            };
        }
        match n {
            J::Tab(l) if ajouter => l.push(valeur),
            n => *n = valeur,
        }
    }

    /// Champs `a.b`, `l{}.c` d'un document, dans l'ordre de lecture.
    pub fn aplatir(&self) -> Vec<(String, String)> {
        fn aller(v: &J, nom: String, out: &mut Vec<(String, String)>) {
            match v {
                J::Obj(o) => {
                    for (k, v) in o {
                        let n = if nom.is_empty() {
                            k.clone()
                        } else {
                            format!("{nom}.{k}")
                        };
                        aller(v, n, out);
                    }
                }
                J::Tab(l) => l.iter().for_each(|v| aller(v, format!("{nom}{{}}"), out)),
                v => out.push((nom, v.texte())),
            }
        }
        let mut out = Vec::new();
        aller(self, String::new(), &mut out);
        out
    }
}

enum Etape {
    Cle(String),
    Tous,
    Rang(usize),
}

fn etapes(chemin: &str) -> Vec<Etape> {
    let mut out = Vec::new();
    for morceau in chemin.split('.') {
        let (nom, mut reste) = morceau.split_at(morceau.find('{').unwrap_or(morceau.len()));
        if !nom.is_empty() {
            out.push(Etape::Cle(nom.to_string()));
        }
        while let Some(fin) = reste.find('}') {
            out.push(match reste[1..fin].parse() {
                Ok(i) => Etape::Rang(i),
                Err(_) => Etape::Tous,
            });
            reste = &reste[fin + 1..];
        }
    }
    out
}

struct Lecteur<'a> {
    s: &'a [u8],
    src: &'a str,
    i: usize,
}

impl Lecteur<'_> {
    fn blancs(&mut self) {
        while self.s.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }

    fn prend(&mut self, c: u8) -> bool {
        self.blancs();
        let ok = self.s.get(self.i) == Some(&c);
        self.i += usize::from(ok);
        ok
    }

    fn texte(&mut self) -> Option<String> {
        let debut = self.i;
        self.i += 1;
        while *self.s.get(self.i)? != b'"' {
            self.i += if self.s[self.i] == b'\\' { 2 } else { 1 };
        }
        self.i += 1;
        serde_json::from_str(self.src.get(debut..self.i)?).ok()
    }

    fn valeur(&mut self, niveau: usize) -> Option<J> {
        if niveau > 100 {
            return None;
        }
        self.blancs();
        match *self.s.get(self.i)? {
            b'"' => self.texte().map(J::Txt),
            b'{' => {
                self.i += 1;
                let mut o = Vec::new();
                if self.prend(b'}') {
                    return Some(J::Obj(o));
                }
                loop {
                    self.blancs();
                    if self.s.get(self.i) != Some(&b'"') {
                        return None;
                    }
                    let k = self.texte()?;
                    self.prend(b':').then_some(())?;
                    o.push((k, self.valeur(niveau + 1)?));
                    if self.prend(b'}') {
                        return Some(J::Obj(o));
                    }
                    self.prend(b',').then_some(())?;
                }
            }
            b'[' => {
                self.i += 1;
                let mut l = Vec::new();
                if self.prend(b']') {
                    return Some(J::Tab(l));
                }
                loop {
                    l.push(self.valeur(niveau + 1)?);
                    if self.prend(b']') {
                        return Some(J::Tab(l));
                    }
                    self.prend(b',').then_some(())?;
                }
            }
            _ => {
                let debut = self.i;
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c))
                {
                    self.i += 1;
                }
                match &self.src[debut..self.i] {
                    "null" => Some(J::Nul),
                    "true" => Some(J::Bool(true)),
                    "false" => Some(J::Bool(false)),
                    n => super::valeur::Nb::lire(n).map(|_| J::Num(n.to_string())),
                }
            }
        }
    }
}

/// Champs d'un document XML : `r.a` pour le texte, `r.a{@id}` pour un
/// attribut.
pub fn xml(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pile: Vec<String> = Vec::new();
    let decode = |t: &str| {
        t.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    };
    let attribut = regex::Regex::new(r#"([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap();
    let mut r = s;
    while let Some(i) = r.find('<') {
        let texte = r[..i].trim();
        if !texte.is_empty() && !pile.is_empty() {
            out.push((pile.join("."), decode(texte)));
        }
        let Some(f) = r[i..].find('>') else { break };
        let balise = &r[i + 1..i + f];
        r = &r[i + f + 1..];
        if balise.starts_with(['?', '!']) {
            continue;
        }
        if balise.starts_with('/') {
            pile.pop();
            continue;
        }
        let nom = balise.split([' ', '/', '\n', '\t']).next().unwrap_or("");
        pile.push(nom.to_string());
        for c in attribut.captures_iter(&balise[nom.len()..]) {
            let v = c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str());
            out.push((format!("{}{{@{}}}", pile.join("."), &c[1]), decode(v)));
        }
        if balise.ends_with('/') {
            pile.pop();
        }
    }
    out
}
