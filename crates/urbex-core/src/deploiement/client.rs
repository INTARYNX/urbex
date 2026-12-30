//! Le client d'un serveur de deploiement, Splunk ou urbex : il demande a
//! chaque tour quelles applications avoir, installe, met a jour et retire.
//!
//! Il ne touche qu'aux applications qu'il a lui-meme posees. Une reponse
//! illisible, une panne ou un refus ne changent rien.

use super::paquet::{self, nom_permis};
use super::{encoder, nom_valide, xml, APPEL, BILAN, BONJOUR, CLIENT};
use crate::config::{booleen, ecrire_stanza, guid_neuf, load_conf, ConfTree, ServerSettings};
use crate::entrees::Arret;
use crate::http::{HttpClient, HttpResponse};
use crate::tls::Confiance;
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const STANZA: &str = "deployment-client";

/// `deploymentclient.conf`.
#[derive(Debug, Clone)]
pub struct Reglages {
    pub serveur: HttpClient,
    pub nom: String,
    pub hote: String,
    pub guid: String,
    pub periode: Duration,
    etc: PathBuf,
    /// Applications posees, gardees d'un demarrage a l'autre.
    etat: PathBuf,
}

impl Reglages {
    /// `None` sans serveur de deploiement.
    pub fn lire(
        arbre: &ConfTree,
        etc: &Path,
        data: &Path,
        serveur: &ServerSettings,
        guid: &str,
    ) -> Result<Option<Reglages>> {
        let conf = arbre.merged(CLIENT);
        let v = |cle: &str| {
            let v = conf.valeur(STANZA, cle).map(str::trim);
            v.filter(|v| !v.is_empty())
        };
        if v("disabled").is_some_and(booleen) {
            return Ok(None);
        }
        let uri = conf
            .noms()
            .filter(|s| s.starts_with("target-broker:"))
            .find_map(|s| conf.get(s, "targetUri"));
        let Some(uri) = uri.map(str::trim).filter(|u| !u.is_empty()) else {
            return Ok(None);
        };
        let home = etc.parent().unwrap_or(Path::new("."));
        let mut confiance = serveur.confiance()?;
        for cle in ["caCertFile", "sslRootCAPath"] {
            if let Some(p) = v(cle) {
                let p = p.replace("$SPLUNK_HOME", &home.to_string_lossy());
                confiance.autorite =
                    Some(std::fs::read(&p).with_context(|| format!("{CLIENT}: {cle} {p}"))?);
            }
        }
        if let Some(b) = v("sslVerifyServerCert") {
            confiance.verifier = booleen(b);
        }
        let periode = match v("phoneHomeIntervalInSecs") {
            None => 60.0,
            Some(n) => n
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n > 0.0)
                .ok_or_else(|| anyhow!("{CLIENT}: invalid phoneHomeIntervalInSecs '{n}'"))?,
        };
        let mut client = HttpClient::from_url(uri)
            .with_context(|| format!("{CLIENT}: targetUri"))?
            .with_confiance(&confiance);
        client.entetes = vec![("Accept-Encoding".into(), "gzip".into())];
        let nom = v("clientName").unwrap_or(guid);
        ensure!(
            !nom.contains(|c: char| c.is_control()),
            "{CLIENT}: invalid clientName"
        );
        Ok(Some(Reglages {
            serveur: client,
            nom: nom.to_string(),
            hote: serveur.nom.clone(),
            guid: guid.to_string(),
            periode: Duration::from_secs_f64(periode.clamp(1.0, 86_400.0)),
            etc: etc.to_path_buf(),
            etat: data.join("deployment/client.json"),
        }))
    }
}

/// Le systeme, nomme comme par Splunk.
fn systeme() -> String {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "windows-x64".into(),
        ("macos", a) => format!("darwin-{a}"),
        (os, a) => format!("{os}-{a}"),
    }
}

/// Une application posee par ce client.
#[derive(Debug, Clone, PartialEq)]
struct Posee {
    classe: String,
    somme: String,
    etat: String,
    dossier: PathBuf,
    relancer: bool,
}

/// Une application que le serveur demande.
#[derive(Debug, Clone, PartialEq)]
struct Voulue {
    posee: Posee,
    exclus: Vec<String>,
    source: String,
}

/// Lit une reponse `deployResponse`. Tout y est verifie avant d'agir.
fn lire_reponse(texte: &str, etc: &Path) -> Result<BTreeMap<String, Voulue>> {
    let doc = roxmltree::Document::parse(texte).context("unreadable deployment list")?;
    let racine = doc.root_element();
    ensure!(
        racine.has_tag_name("deployResponse"),
        "unexpected answer <{}>",
        racine.tag_name().name()
    );
    let mut out: BTreeMap<String, Voulue> = BTreeMap::new();
    for c in racine.children().filter(|n| n.has_tag_name("serverClass")) {
        let classe = c.attribute("name").unwrap_or_default();
        for a in c.children().filter(|n| n.has_tag_name("app")) {
            let v = |cle: &str| [a, c, racine].iter().find_map(|n| n.attribute(cle));
            let oui = |cle: &str| v(cle).is_some_and(booleen);
            let nom = a.attribute("name").unwrap_or_default();
            ensure!(
                nom_valide(nom) && nom_permis(nom),
                "invalid app name '{nom}'"
            );
            let somme = a.attribute("checksum").unwrap_or_default();
            ensure!(!somme.is_empty(), "the app '{nom}' has no checksum");
            let relancer = oui("restartSplunkd") || oui("issueReload");
            if let Some(deja) = out.get_mut(nom) {
                // Dans plusieurs classes : une seule installation.
                deja.posee.relancer |= relancer;
                continue;
            }
            let vers = v("repositoryLocation").unwrap_or("$SPLUNK_HOME/etc/apps");
            let exclus = v("excludeFromUpdate").unwrap_or_default().split(',');
            let source = v("endpoint").unwrap_or(
                "$deploymentServerUri$/services/streams/deployment?name=$tenantName$:$serverClassName$:$appName$",
            );
            out.insert(
                nom.to_string(),
                Voulue {
                    posee: Posee {
                        classe: classe.to_string(),
                        somme: somme.to_string(),
                        etat: v("stateOnClient").unwrap_or("enabled").to_string(),
                        dossier: destination(vers, etc)?.join(nom),
                        relancer,
                    },
                    exclus: exclus
                        .map(|e| e.trim().trim_start_matches("$app_root$").trim_matches('/'))
                        .filter(|e| !e.is_empty())
                        .map(str::to_string)
                        .collect(),
                    source: source
                        .replace("$tenantName$", "default")
                        .replace("$serverClassName$", &encoder(classe))
                        .replace("$appName$", &encoder(nom)),
                },
            );
        }
    }
    Ok(out)
}

/// Le dossier que designe le serveur, comme `acceptSplunkHome` : sous
/// `$SPLUNK_HOME/etc` seulement.
fn destination(vers: &str, etc: &Path) -> Result<PathBuf> {
    let reste = vers.strip_prefix("$SPLUNK_HOME/etc/").unwrap_or_default();
    let sur = Path::new(reste)
        .components()
        .all(|c| matches!(c, Component::Normal(n) if n.to_str().is_some_and(nom_permis)));
    ensure!(
        !reste.is_empty() && sur,
        "the server asks to install in '{vers}', outside $SPLUNK_HOME/etc"
    );
    Ok(etc.join(reste))
}

/// Copie un fichier ou un dossier.
fn copier(de: &Path, vers: &Path) -> Result<()> {
    if !de.is_dir() {
        if let Some(d) = vers.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::copy(de, vers).with_context(|| de.display().to_string())?;
        return Ok(());
    }
    std::fs::create_dir_all(vers)?;
    for e in std::fs::read_dir(de)? {
        let e = e?;
        copier(&e.path(), &vers.join(e.file_name()))?;
    }
    Ok(())
}

/// Renomme un dossier. Sous Windows, un script qui finit le retient un peu.
fn deplacer(de: &Path, vers: &Path) -> Result<()> {
    let mut essais = 25;
    loop {
        match std::fs::rename(de, vers) {
            Err(_) if essais > 0 => essais -= 1,
            r => return r.with_context(|| format!("{} is in use", de.display())),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Un dossier qui s'efface avec sa variable.
struct Atelier(PathBuf);

impl Drop for Atelier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = self.0.parent().map(std::fs::remove_dir);
    }
}

pub struct Client {
    reglages: Reglages,
    posees: BTreeMap<String, Posee>,
    /// Session ouverte.
    connexion: Option<String>,
}

impl Client {
    pub fn new(reglages: Reglages) -> Client {
        let posees = lire_etat(&reglages.etat).unwrap_or_else(|e| {
            tracing::error!("{} : {e:#}", reglages.etat.display());
            BTreeMap::new()
        });
        Client {
            reglages,
            posees,
            connexion: None,
        }
    }

    /// Suit le serveur jusqu'a l'arret. Rend vrai quand une application
    /// demande de redemarrer.
    pub fn suivre(&mut self, arret: &Arret) -> bool {
        let r = &self.reglages;
        let uri = format!("{}:{}", r.serveur.host, r.serveur.port);
        tracing::info!("serveur de deploiement {uri}, sous le nom {}", r.nom);
        let mut panne = String::new();
        loop {
            match self.tour() {
                Ok(true) => return true,
                Ok(false) => {
                    if !panne.is_empty() {
                        tracing::info!("serveur de deploiement {uri} : de nouveau joint");
                    }
                    panne.clear();
                }
                Err(e) => {
                    self.connexion = None;
                    let e = format!("{e:#}");
                    // La meme panne n'est dite qu'une fois.
                    if e != panne {
                        tracing::warn!("serveur de deploiement {uri} : {e}");
                    }
                    panne = e;
                }
            }
            if !arret.dormir(self.reglages.periode) {
                return false;
            }
        }
    }

    fn poster(&self, chemin: &str, corps: &str) -> Result<HttpResponse> {
        let genre = "text/xml; charset=UTF-8";
        let r = self
            .reglages
            .serveur
            .post(chemin, genre, corps.as_bytes())?;
        match r.status {
            200 => Ok(r),
            401 => bail!(
                "it wants a signature this forwarder cannot make: on a Splunk 10 server, set \
                 requireAuthentication = false in [broker:broker] and [streams:deployment] of restmap.conf"
            ),
            n => bail!("answer {n} to {chemin}: {}", r.body_text().trim()),
        }
    }

    /// Une reponse en XML ; Splunk la compresse a l'occasion.
    fn demander(&self, chemin: &str, corps: &str) -> Result<String> {
        const MAX: u64 = 64 << 20;
        let r = self.poster(chemin, corps)?;
        if !r.body.starts_with(&[0x1f, 0x8b]) {
            return Ok(r.body_text());
        }
        let mut texte = String::new();
        flate2::read::MultiGzDecoder::new(r.body.as_slice())
            .take(MAX)
            .read_to_string(&mut texte)
            .context("unreadable answer")?;
        Ok(texte)
    }

    fn connecter(&self) -> Result<String> {
        let r = &self.reglages;
        let version = crate::VERSION;
        let parts = [
            &r.nom,
            &r.hote,
            "urbex",
            &systeme(),
            "0",
            version,
            &r.guid,
            "urbex_forwarder",
            &r.hote,
            "none",
            "none",
            "none",
        ];
        let chemin = parts.map(encoder).join("/");
        let texte = self.demander(&format!("/services/broker/connect/{chemin}"), "")?;
        let doc = roxmltree::Document::parse(&texte).context("unreadable answer")?;
        let id = doc.root_element().text().unwrap_or_default().trim();
        ensure!(!id.is_empty(), "it refused the connection: {texte}");
        let id = id.to_string();
        self.abonner(&id, BONJOUR)?;
        let bonjour = self.publier(&id, Some((BONJOUR, "<handshake/>")))?;
        ensure!(
            bonjour.iter().any(|t| t.contains("<status>ok</status>")),
            "it did not answer the handshake: is it a deployment server?"
        );
        self.abonner(&id, APPEL)?;
        Ok(id)
    }

    fn abonner(&self, id: &str, canal: &str) -> Result<()> {
        let r = &self.reglages;
        let canal = format!("{canal}/reply/{}/{}", r.hote, r.nom);
        let chemin = format!(
            "/services/broker/channel/subscribe/{}/{}",
            encoder(id),
            encoder(&canal)
        );
        self.poster(&chemin, "").map(drop)
    }

    /// Publie un message et rend ceux qui attendaient ce client.
    fn publier(&self, id: &str, message: Option<(&str, &str)>) -> Result<Vec<String>> {
        let corps = match message {
            Some((canal, texte)) => format!(
                "<messages>\n  <publish channel=\"{canal}\">{}</publish>\n</messages>",
                xml(texte)
            ),
            None => "<messages/>".into(),
        };
        let corps = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{corps}\n");
        let chemin = format!("/services/broker/phonehome/{}", encoder(id));
        let texte = self.demander(&chemin, &corps)?;
        let doc = roxmltree::Document::parse(&texte).context("unreadable answer")?;
        let racine = doc.root_element();
        let etat = racine.attribute("status").unwrap_or_default();
        ensure!(etat == "ok", "it forgot this client ({etat})");
        let l = racine.children().filter(|n| n.has_tag_name("message"));
        Ok(l.filter_map(|n| n.text().map(str::to_string)).collect())
    }

    /// Un tour : la liste, puis ce qu'elle change.
    fn tour(&mut self) -> Result<bool> {
        let appel = "<phonehome token=\"default\" />";
        // Un serveur qui a redemarre a oublie la session.
        let mut lus = None;
        if let Some(id) = &self.connexion {
            lus = self.publier(id, Some((APPEL, appel))).ok();
        }
        let lus = match lus {
            Some(l) => l,
            None => {
                self.connexion = None;
                let id = self.connecter()?;
                let l = self.publier(&id, Some((APPEL, appel)))?;
                self.connexion = Some(id);
                l
            }
        };
        let Some(texte) = lus.iter().rfind(|t| t.contains("<deployResponse")) else {
            return Ok(false);
        };
        let voulues = lire_reponse(texte, &self.reglages.etc)?;
        let (bilan, relancer) = self.appliquer(&voulues);
        if !bilan.is_empty() {
            let texte = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metrics>\n{}</metrics>\n",
                bilan.concat()
            );
            let id = self.connexion.as_deref().unwrap_or_default();
            if let Err(e) = self.publier(id, Some((BILAN, &texte))) {
                tracing::warn!("bilan du deploiement non transmis : {e:#}");
            }
        }
        Ok(relancer)
    }

    /// Met les applications posees en accord avec la liste.
    fn appliquer(&mut self, voulues: &BTreeMap<String, Voulue>) -> (Vec<String>, bool) {
        let (mut bilan, mut relancer) = (Vec::new(), false);
        let mut noter = |nom: &str, p: &Posee, action: &str, r: &Result<()>| {
            let (etat, raison) = match r {
                Ok(()) => ("ok", String::new()),
                Err(e) => ("failed", format!("{e:#}").replace(['\'', '\n'], " ")),
            };
            bilan.push(format!(
                "  <metric>scName={}, appName={}, fqname={}, event={action}, status={etat}, \
                 reason='{}', checksum={}</metric>\n",
                xml(&p.classe),
                xml(nom),
                xml(&p.dossier.to_string_lossy()),
                xml(&raison),
                xml(&p.somme),
            ));
        };
        let parties: Vec<String> = self
            .posees
            .iter()
            .filter(|(n, p)| voulues.get(*n).is_none_or(|v| v.posee.dossier != p.dossier))
            .map(|(n, _)| n.clone())
            .collect();
        for nom in parties {
            let p = self.posees[&nom].clone();
            let r = self.retirer(&p);
            noter(&nom, &p, "uninstall", &r);
            match r {
                Ok(()) => {
                    tracing::info!("application {nom} retiree");
                    relancer |= p.relancer;
                    self.posees.remove(&nom);
                    self.garder();
                }
                Err(e) => tracing::error!("application {nom} non retiree : {e:#}"),
            }
        }
        for (nom, v) in voulues {
            if let Some(p) = self.posees.get_mut(nom) {
                if p.somme == v.posee.somme && p.etat == v.posee.etat && p.dossier.is_dir() {
                    // Le reglage qui servira a la retirer.
                    p.relancer = v.posee.relancer;
                    p.classe = v.posee.classe.clone();
                    continue;
                }
            }
            let r = self.telecharger(v);
            noter(
                nom,
                &v.posee,
                "download",
                &r.as_ref().map(drop).map_err(redire),
            );
            let octets = match r {
                Ok(o) => o,
                Err(e) => {
                    tracing::error!("application {nom} non telechargee : {e:#}");
                    continue;
                }
            };
            let r = self.poser(v, &octets);
            noter(nom, &v.posee, "install", &r);
            match r {
                Ok(()) => {
                    tracing::info!("application {nom} installee");
                    relancer |= v.posee.relancer;
                    if !v.posee.relancer {
                        tracing::info!("{nom} servira au prochain demarrage du forwarder");
                    }
                    self.posees.insert(nom.clone(), v.posee.clone());
                    self.garder();
                }
                Err(e) => tracing::error!("application {nom} non installee : {e:#}"),
            }
        }
        (bilan, relancer)
    }

    fn telecharger(&self, v: &Voulue) -> Result<Vec<u8>> {
        let r = match v.source.strip_prefix("$deploymentServerUri$") {
            Some(chemin) => self.poster(chemin, "")?,
            None => {
                let mut c = HttpClient::from_url(&v.source)?;
                let ici = &self.reglages.serveur;
                c.confiance = Confiance::clone(&ici.confiance);
                c.entetes = ici.entetes.clone();
                let reste = v.source.split_once("://").map_or("", |(_, r)| r);
                let chemin = reste.find('/').map_or("/", |n| &reste[n..]);
                c.get(chemin)?
            }
        };
        ensure!(r.status == 200, "answer {}", r.status);
        Ok(r.body)
    }

    fn atelier(&self) -> Result<Atelier> {
        // Sur le disque des applications : y passer est un renommage.
        let d = self.reglages.etc.join(".deployment").join(guid_neuf());
        std::fs::create_dir_all(&d)?;
        Ok(Atelier(d))
    }

    fn poser(&self, v: &Voulue, octets: &[u8]) -> Result<()> {
        let (atelier, posee) = (self.atelier()?, &v.posee.dossier);
        let neuve = atelier.0.join("neuve");
        paquet::ouvrir(octets, &v.posee.somme, &neuve)?;
        for e in &v.exclus {
            let sur = e.split('/').all(|p| p != ".." && nom_permis(p));
            ensure!(sur, "invalid excludeFromUpdate '{e}'");
            let (ici, la) = (posee.join(e), neuve.join(e));
            if !ici.exists() {
                continue;
            }
            match la.is_dir() {
                true => std::fs::remove_dir_all(&la)?,
                false if la.exists() => std::fs::remove_file(&la)?,
                false => {}
            }
            copier(&ici, &la)?;
        }
        if v.posee.etat != "noop" {
            let conf = neuve.join("local/app.conf");
            let mut cles = match conf.is_file() {
                true => load_conf(&conf)?
                    .stanzas
                    .remove("install")
                    .unwrap_or_default(),
                false => BTreeMap::new(),
            };
            cles.insert("state".into(), v.posee.etat.clone());
            ecrire_stanza(&conf, "install", Some(&cles))?;
        }
        if let Some(d) = posee.parent() {
            std::fs::create_dir_all(d)?;
        }
        let ancienne = atelier.0.join("ancienne");
        let connue = posee.is_dir();
        if connue {
            deplacer(posee, &ancienne)?;
        }
        if let Err(e) = deplacer(&neuve, posee) {
            if connue {
                deplacer(&ancienne, posee)?;
            }
            return Err(e);
        }
        Ok(())
    }

    fn retirer(&self, p: &Posee) -> Result<()> {
        if !p.dossier.is_dir() {
            return Ok(());
        }
        let atelier = self.atelier()?;
        deplacer(&p.dossier, &atelier.0.join("retiree"))
    }

    fn garder(&self) {
        let f = &self.reglages.etat;
        let ecrire = || -> Result<()> {
            let l: serde_json::Map<String, serde_json::Value> = self
                .posees
                .iter()
                .map(|(n, p)| {
                    let v = json!({
                        "serverclass": p.classe,
                        "checksum": p.somme,
                        "state": p.etat,
                        "path": p.dossier,
                        "restart": p.relancer,
                    });
                    (n.clone(), v)
                })
                .collect();
            if let Some(d) = f.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = f.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec_pretty(&l)?)?;
            Ok(std::fs::rename(&tmp, f)?)
        };
        if let Err(e) = ecrire() {
            tracing::error!("{} : {e:#}", f.display());
        }
    }
}

fn redire(e: &anyhow::Error) -> anyhow::Error {
    anyhow!("{e:#}")
}

fn lire_etat(f: &Path) -> Result<BTreeMap<String, Posee>> {
    let texte = match std::fs::read(f) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e.into()),
    };
    let l: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&texte)?;
    l.into_iter()
        .map(|(n, v)| {
            let t = |cle: &str| v[cle].as_str().unwrap_or_default().to_string();
            ensure!(!t("path").is_empty(), "'{n}' has no path");
            let p = Posee {
                classe: t("serverclass"),
                somme: t("checksum"),
                etat: t("state"),
                dossier: t("path").into(),
                relancer: v["restart"] == true,
            };
            Ok((n, p))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_reponse_d_un_splunk_10_se_lit() {
        let t = r#"<?xml version="1.0" encoding="UTF-8"?>
<deployResponse restartSplunkd="false" restartSplunkWeb="false" stateOnClient="enabled" issueReload="false" excludeFromUpdate="local" repositoryLocation="$SPLUNK_HOME/etc/apps" endpoint="$deploymentServerUri$/services/streams/deployment?name=$tenantName$:$serverClassName$:$appName$">
  <serverClass name="linux">
    <app name="autre" checksum="5840491018389506507" stateOnClient="disabled"/>
  </serverClass>
  <serverClass name="deux mots" restartSplunkd="true">
    <app name="autre" checksum="5840491018389506507"/>
    <app name="lit" checksum="64" restartSplunkd="false"/>
    <app name="x" checksum="65" excludeFromUpdate=""/>
  </serverClass>
</deployResponse>"#;
        let l = lire_reponse(t, Path::new("/s/etc")).unwrap();
        assert_eq!(l.len(), 3);
        let a = &l["autre"];
        assert_eq!(
            (a.posee.classe.as_str(), a.posee.etat.as_str()),
            ("linux", "disabled")
        );
        assert!(a.posee.relancer && !l["lit"].posee.relancer && l["x"].posee.relancer);
        assert_eq!(a.posee.dossier, Path::new("/s/etc/apps/autre"));
        assert_eq!((a.exclus.len(), l["x"].exclus.len()), (1, 0));
        assert_eq!(
            l["lit"].source,
            "$deploymentServerUri$/services/streams/deployment?name=default:deux%20mots:lit"
        );
        for faux in [
            t.replace("\"lit\"", "\"../lit\""),
            t.replace("$SPLUNK_HOME/etc/apps", "/etc"),
            t.replace("$SPLUNK_HOME/etc/apps", "$SPLUNK_HOME/etc/../bin"),
            t.replace(" checksum=\"64\"", ""),
            "<html/>".into(),
        ] {
            assert!(lire_reponse(&faux, Path::new("/s/etc")).is_err(), "{faux}");
        }
    }
}
