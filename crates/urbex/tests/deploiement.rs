//! Le serveur de deploiement face au client des forwarders.

use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use urbex_core::config::{ConfTree, ServerSettings};
use urbex_core::deploiement::client::{Client, Reglages};
use urbex_core::entrees::Arret;

const AUTH: &str = "Authorization: Basic YWRtaW46ZXNzYWktbG9jYWw=\r\n"; // admin:essai-local

struct Serveur {
    etc: PathBuf,
    port: u16,
    enfant: Child,
}

impl Drop for Serveur {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

fn ecrire(f: PathBuf, texte: &str) {
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, texte).unwrap();
}

fn attendre(mut condition: impl FnMut() -> bool) -> bool {
    let debut = Instant::now();
    while debut.elapsed() < Duration::from_secs(30) {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn dossier(nom: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-deploiement")
        .join(nom);
    let _ = std::fs::remove_dir_all(&d);
    d
}

impl Serveur {
    fn demarrer(rep: &Path) -> Serveur {
        let premier = !rep.join("etc").exists();
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ecoute.local_addr().unwrap().port();
        drop(ecoute);
        let etc = rep.join("etc");
        let livre = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/system/default");
        for f in std::fs::read_dir(livre).unwrap().flatten() {
            let texte = std::fs::read_to_string(f.path()).unwrap();
            ecrire(etc.join("system/default").join(f.file_name()), &texte);
        }
        let local = etc.join("system/local");
        ecrire(
            local.join("server.conf"),
            "[sslConfig]\nenableSplunkdSSL = false\n",
        );
        if premier {
            ecrire(
                local.join("user-seed.conf"),
                "[user_info]\nUSERNAME = admin\nPASSWORD = essai-local\n",
            );
        }
        ecrire(
            local.join("web.conf"),
            &format!("[settings]\nmgmtHostPort = 127.0.0.1:{port}\n"),
        );
        ecrire(local.join("inputs.conf"), "[http]\ndisabled = 1\n");
        let enfant = Command::new(env!("CARGO_BIN_EXE_urbex"))
            .args(["start", "--etc"])
            .arg(&etc)
            .arg("--data")
            .arg(rep.join("data"))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(rep.join("journal.txt")).unwrap())
            .spawn()
            .unwrap();
        let s = Serveur { etc, port, enfant };
        assert!(
            attendre(|| TcpStream::connect(("127.0.0.1", port)).is_ok()),
            "le serveur n'a pas demarre"
        );
        s
    }

    fn brut(&self, methode: &str, chemin: &str, tetes: &str, corps: &[u8]) -> (u16, String) {
        let mut f = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        f.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let tete = format!(
            "{methode} {chemin} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{tetes}Content-Length: {}\r\n\r\n",
            corps.len()
        );
        f.write_all(tete.as_bytes()).unwrap();
        f.write_all(corps).unwrap();
        let mut o = Vec::new();
        f.read_to_end(&mut o).unwrap();
        let t = String::from_utf8_lossy(&o).into_owned();
        let code = t.split_whitespace().nth(1).unwrap().parse().unwrap();
        let corps = t.split_once("\r\n\r\n").unwrap().1.to_string();
        (code, corps)
    }

    /// Appel de l'API par l'administrateur.
    fn api(&self, methode: &str, chemin: &str, corps: &str) -> (u16, Value) {
        let lien = if chemin.contains('?') { '&' } else { '?' };
        let chemin = format!("/services/deployment/server/{chemin}{lien}output_mode=json");
        let tetes = format!("{AUTH}Content-Type: application/x-www-form-urlencoded\r\n");
        let (code, t) = self.brut(methode, &chemin, &tetes, corps.as_bytes());
        (
            code,
            serde_json::from_str(&t).unwrap_or_else(|e| panic!("{e} : {t}")),
        )
    }

    fn ok(&self, methode: &str, chemin: &str, corps: &str) -> Value {
        let (code, v) = self.api(methode, chemin, corps);
        assert_eq!(code / 100, 2, "{chemin} {corps} : {v}");
        v["entry"][0]["content"].clone()
    }

    fn depot(&self, f: &str, texte: &str) {
        ecrire(self.etc.join("deployment-apps").join(f), texte);
    }
}

/// Un client dans un fil ; il s'arrete avec sa variable, ou quand une
/// application demande un redemarrage.
struct Machine {
    etc: PathBuf,
    arret: Arret,
    fil: Option<std::thread::JoinHandle<bool>>,
}

impl Machine {
    fn nouvelle(rep: &Path, port: u16) -> Machine {
        let etc = rep.join("etc");
        ecrire(
            etc.join("system/local/deploymentclient.conf"),
            &format!(
                "[deployment-client]\nclientName = caisse 1/a\nphoneHomeIntervalInSecs = 1\n\
                 [target-broker:deploymentServer]\ntargetUri = http://127.0.0.1:{port}\n"
            ),
        );
        let mut m = Machine {
            etc,
            arret: Arret::default(),
            fil: None,
        };
        m.lancer();
        m
    }

    fn lancer(&mut self) {
        let arbre = ConfTree::load_etc(&self.etc).unwrap();
        let s = ServerSettings {
            nom: "caisse-1".into(),
            ..ServerSettings::default()
        };
        let data = self.etc.parent().unwrap().join("data");
        let r = Reglages::lire(&arbre, &self.etc, &data, &s, "GUID-1").unwrap();
        let mut c = Client::new(r.expect("un serveur de deploiement"));
        let arret = self.arret.clone();
        self.fil = Some(std::thread::spawn(move || c.suivre(&arret)));
    }

    fn lire(&self, f: &str) -> String {
        std::fs::read_to_string(self.etc.join("apps").join(f)).unwrap_or_default()
    }

    fn redemarrage(&mut self) -> bool {
        attendre(|| self.fil.as_ref().is_some_and(|f| f.is_finished()))
            && self.fil.take().unwrap().join().unwrap()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.arret.demander();
        if let Some(f) = self.fil.take() {
            let _ = f.join();
        }
    }
}

#[test]
fn une_application_se_distribue_se_met_a_jour_et_se_retire() {
    let rep = dossier("complet");
    let s = Serveur::demarrer(&rep.join("serveur"));
    s.depot("lit/default/inputs.conf", "[monitor:///tmp/a]\n");
    s.depot("lit/local/regle.conf", "[a]\nb = 1\n");
    s.depot("autre/default/x.conf", "[x]\n");

    // Sans classe, le protocole est ferme et la machine n'y perd rien.
    let connexion = "/services/broker/connect/n/h/b/linux-x86_64/8089/10/G/uf/h";
    assert_eq!(s.brut("POST", connexion, "", b"").0, 404);
    let mut m = Machine::nouvelle(&rep.join("machine"), s.port);
    ecrire(m.etc.join("apps/a_moi/default/app.conf"), "[ui]\n");

    // Une classe, deux applications, dont une qui relance.
    s.ok(
        "POST",
        "serverclasses",
        "name=caisses&whitelist.0=caisse*&whitelist.1=zz",
    );
    assert_eq!(s.api("POST", "serverclasses", "name=caisses").0, 409);
    let c = s.ok("POST", "serverclasses/caisses", "whitelist.0=CAISSE*");
    assert_eq!(
        (&c["whitelist-size"], &c["whitelist.0"]),
        (&1.into(), &"CAISSE*".into())
    );
    s.ok(
        "POST",
        "applications/lit",
        "serverclass=caisses&restartSplunkd=1",
    );
    assert!(m.redemarrage(), "l'application demande un redemarrage");
    assert_eq!(m.lire("lit/default/inputs.conf"), "[monitor:///tmp/a]\n");
    assert!(m.lire("lit/local/app.conf").contains("state = enabled"));
    let l = s.api("GET", "clients", "").1;
    let c = &l["entry"][0]["content"];
    assert_eq!(c["clientName"], "caisse 1/a", "{l}");
    assert_eq!(c["hostname"], "caisse-1");
    assert_eq!(c["applications"]["lit"]["result"], "Ok", "{c}");
    assert_eq!(c["serverClasses"].as_object().unwrap().len(), 1);

    // Relancee, elle ne retelecharge rien, et suit la suite.
    ecrire(m.etc.join("apps/lit/local/temoin"), "garde");
    m.lancer();
    s.ok(
        "POST",
        "applications/autre",
        "serverclass=caisses&stateOnClient=disabled",
    );
    assert!(attendre(|| m
        .lire("autre/local/app.conf")
        .contains("disabled")));
    assert_eq!(m.lire("lit/local/temoin"), "garde");

    // Une mise a jour laisse ce que la classe exclut.
    s.ok(
        "POST",
        "applications/lit",
        "serverclass=caisses&restartSplunkd=0&excludeFromUpdate=%24app_root%24%2Flocal",
    );
    s.depot("lit/default/inputs.conf", "[monitor:///tmp/b]\n");
    s.ok("POST", "config/_reload", "");
    assert!(attendre(|| m
        .lire("lit/default/inputs.conf")
        .contains("/tmp/b")));
    assert_eq!(m.lire("lit/local/temoin"), "garde");

    // Une configuration refusee ne change rien.
    for (chemin, corps) in [
        ("serverclasses/caisses", "whitelist.0=("),
        ("serverclasses/caisses", "zob=1"),
        ("serverclasses", "name=a%2Fb"),
        ("applications/absente", "serverclass=caisses"),
        ("applications/lit", "serverclass=absente"),
    ] {
        assert_eq!(s.api("POST", chemin, corps).0, 400, "{chemin} {corps}");
    }
    assert_eq!(
        s.ok("GET", "serverclasses/caisses", "")["whitelist.0"],
        "CAISSE*"
    );

    // Retiree de la classe, puis plus de classe du tout.
    s.ok("POST", "applications/autre", "serverclass=caisses&unmap=1");
    assert!(attendre(|| !m.etc.join("apps/autre").exists()));
    assert!(m.etc.join("apps/lit").is_dir());
    assert_eq!(s.api("DELETE", "serverclasses/caisses", "").0, 200);
    assert!(attendre(|| !m.etc.join("apps/lit").exists()));
    assert!(m.etc.join("apps/a_moi").is_dir());
    assert!(
        attendre(|| !m.etc.join(".deployment").exists()),
        "le dossier de travail reste"
    );

    // Oubliee, la machine se reconnecte seule.
    assert_eq!(s.api("DELETE", "clients/GUID-1", "").0, 200);
    let vue = || s.api("GET", "clients", "").1["paging"]["total"] == 1;
    assert!(attendre(vue));
}

#[test]
fn les_droits_et_une_archive_deposee() {
    let rep = dossier("droits");
    let mut s = Serveur::demarrer(&rep);
    let chemin = "/services/deployment/server/clients";
    assert_eq!(s.brut("GET", chemin, "", b"").0, 401);

    // Une archive va dans le depot, pas dans les applications d'ici.
    let mut tar = Vec::new();
    for (nom, texte) in [
        ("neuve/default/app.conf", "[ui]\n"),
        ("neuve/local/a.conf", "[n]\n"),
    ] {
        let mut h = [0u8; 512];
        h[..nom.len()].copy_from_slice(nom.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{:011o}", texte.len()).as_bytes());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].fill(b' ');
        let somme: u32 = h.iter().map(|o| u32::from(*o)).sum();
        h[148..155].copy_from_slice(format!("{somme:06o}\0").as_bytes());
        tar.extend(h);
        tar.extend(texte.as_bytes());
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.extend([0; 1024]);
    let deposer = |suite: &str| {
        let c = format!("/services/deployment/server/upload?output_mode=json{suite}");
        s.brut("POST", &c, AUTH, &tar)
    };
    let (code, t) = deposer("");
    assert_eq!(code, 200, "{t}");
    assert!(s
        .etc
        .join("deployment-apps/neuve/default/app.conf")
        .is_file());
    assert!(!s.etc.join("apps/neuve").exists());
    assert_eq!(deposer("").0, 409);
    s.depot("neuve/local/a.conf", "[garde]\n");
    assert_eq!(deposer("&update=1").0, 200);
    let lu = std::fs::read_to_string(s.etc.join("deployment-apps/neuve/local/a.conf"));
    assert_eq!(lu.unwrap(), "[garde]\n");
    let l = s.api("GET", "applications", "").1;
    assert_eq!(l["entry"][0]["name"], "neuve");
    assert_eq!(
        l["entry"][0]["content"]["serverclasses"],
        serde_json::json!([])
    );

    // Une signature exigee mais non verifiable ferme la distribution.
    s.ok("POST", "serverclasses", "name=c&whitelist.0=*");
    let connexion = "/services/broker/connect/n/h/b/linux-x86_64/8089/10/G/uf/h";
    let (code, t) = s.brut("POST", connexion, "", b"");
    assert_eq!(code, 200);

    // Les machines et leurs echecs survivent a un redemarrage du serveur.
    s.ok("POST", "applications/neuve", "serverclass=c");
    let id = t.split_once("connection_").unwrap().1;
    let id = id.split_once('<').unwrap().0;
    let echec = "<messages><publish channel=\"deploymentServer/phoneHome/default/metrics\">\
        &lt;metrics>&lt;metric>scName=c, appName=neuve, event=install, status=fail, \
        reason='disque plein, vraiment', checksum=1&lt;/metric>&lt;/metrics></publish></messages>";
    let appel = format!("/services/broker/phonehome/connection_{id}");
    assert_eq!(s.brut("POST", &appel, "", echec.as_bytes()).0, 200);
    let registre = rep.join("data/deployment/clients.json");
    assert!(attendre(
        || std::fs::read_to_string(&registre).is_ok_and(|t| t.contains("disque plein"))
    ));
    drop(s);
    s = Serveur::demarrer(&rep);
    let l = s.api("GET", "clients", "").1;
    let fait = &l["entry"][0]["content"]["applications"]["neuve"];
    assert_eq!(fait["result"], "Fail", "{l}");
    assert_eq!(fait["failedReason"], "disque plein, vraiment");
    ecrire(
        s.etc.join("system/local/server.conf"),
        "[sslConfig]\nenableSplunkdSSL = false\n[deployment]\npass4SymmKey = secret\n",
    );
    s.ok("POST", "config/_reload", "");
    assert_eq!(s.brut("POST", connexion, "", b"").0, 404);
}
