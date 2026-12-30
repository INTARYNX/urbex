//! Integration tests: each starts real nodes on free ports, with its own `etc` and
//! its own indexes.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use urbex_core::http::HttpClient;

const BINAIRE: &str = env!("CARGO_BIN_EXE_urbex");
const SECRET: &str = "essai-local";
const JETON: &str = "11111111-2222-3333-4444-555555555555";

/// A node: its directory, its ports and its process.
struct Noeud {
    rep: PathBuf,
    port: u16,
    hec: u16,
    enfant: Option<Child>,
    fuseau: &'static str,
}

/// A free port, never returned twice: the system may give the same one again.
fn port_libre() -> u16 {
    static DONNES: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        let ecouteur = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ecouteur.local_addr().unwrap().port();
        let mut donnes = DONNES.lock().unwrap();
        if !donnes.contains(&port) {
            donnes.push(port);
            return port;
        }
    }
}

fn attendre(secondes: u64, mut condition: impl FnMut() -> bool) -> bool {
    let debut = Instant::now();
    while debut.elapsed() < Duration::from_secs(secondes) {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    condition()
}

fn encoder(texte: &str) -> String {
    texte
        .bytes()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => (c as char).to_string(),
            c => format!("%{c:02X}"),
        })
        .collect()
}

fn json_de(corps: &str) -> Value {
    serde_json::from_str(corps).unwrap_or_else(|e| panic!("{e} : {corps}"))
}

impl Noeud {
    /// Prepares a node: the shipped configuration, an admin account, the collector open
    /// and the additional files given.
    fn preparer(nom: &str, conf: &[(&str, &str)]) -> Noeud {
        let rep = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-integration")
            .join(nom);
        let _ = std::fs::remove_dir_all(&rep);
        let n = Noeud {
            rep,
            port: port_libre(),
            hec: port_libre(),
            enfant: None,
            fuseau: "UTC",
        };
        let livre = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/system/default");
        for f in std::fs::read_dir(livre).unwrap().flatten() {
            let nom = f.file_name().into_string().unwrap();
            n.ecrire(
                &format!("system/default/{nom}"),
                &std::fs::read_to_string(f.path()).unwrap(),
            );
        }
        n.ecrire("splunk-launch.conf", "SPLUNK_BINDIP=127.0.0.1\n");
        // The calls of the tests are in clear text; system/local can reverse that.
        n.ecrire(
            "apps/essai/local/server.conf",
            "[sslConfig]\nenableSplunkdSSL = false\n",
        );
        n.ecrire(
            "system/local/user-seed.conf",
            &format!("[user_info]\nUSERNAME = admin\nPASSWORD = {SECRET}\n"),
        );
        n.ecrire(
            "system/local/web.conf",
            &format!("[settings]\nmgmtHostPort = 127.0.0.1:{}\n", n.port),
        );
        n.ecrire(
            "system/local/inputs.conf",
            &format!(
                "[http]\ndisabled = 0\nport = {}\nenableSSL = 0\n[http://essai]\ntoken = {JETON}\n",
                n.hec
            ),
        );
        for (chemin, texte) in conf {
            n.ecrire(chemin, texte);
        }
        n
    }

    fn ecrire(&self, chemin: &str, texte: &str) {
        let f = self.rep.join("etc").join(chemin);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, texte).unwrap();
    }

    fn lire_etc(&self, chemin: &str) -> String {
        std::fs::read_to_string(self.rep.join("etc").join(chemin)).unwrap_or_default()
    }

    fn commande(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BINAIRE);
        c.env("TZ", self.fuseau)
            .args(args)
            .arg("--etc")
            .arg(self.rep.join("etc"))
            .arg("--data")
            .arg(self.rep.join("data"));
        c
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.commande(args).output().unwrap()
    }

    fn demarrer(mut self) -> Noeud {
        self.relancer();
        self
    }

    fn relancer(&mut self) {
        let journal = std::fs::File::create(self.rep.join("journal.txt")).unwrap();
        self.enfant = Some(
            self.commande(&["start"])
                .stdout(Stdio::null())
                .stderr(journal)
                .spawn()
                .unwrap(),
        );
        let pret = attendre(30, || {
            [self.port, self.hec]
                .iter()
                .all(|p| TcpStream::connect(("127.0.0.1", *p)).is_ok())
        });
        let journal = std::fs::read_to_string(self.rep.join("journal.txt")).unwrap();
        assert!(pret, "le serveur n'a pas demarre : {journal}");
    }

    fn arreter(&mut self) {
        if let Some(mut e) = self.enfant.take() {
            // A server restarted through the API is the child of the first one.
            #[cfg(windows)]
            let _ = Command::new("taskkill")
                .args(["/T", "/F", "/PID", &e.id().to_string()])
                .output();
            let _ = e.kill();
            let _ = e.wait();
        }
    }

    fn appel(
        &self,
        port: u16,
        methode: &str,
        chemin: &str,
        auth: &str,
        corps: &str,
    ) -> (u16, String) {
        let mut flux = TcpStream::connect(("127.0.0.1", port)).unwrap();
        flux.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let auth = if auth.is_empty() {
            String::new()
        } else {
            format!("Authorization: Splunk {auth}\r\n")
        };
        let genre = if chemin.starts_with("/services/streams/") {
            "json"
        } else {
            "x-www-form-urlencoded"
        };
        let requete = format!(
            "{methode} {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{auth}\
             Content-Type: application/{genre}\r\nContent-Length: {}\r\n\r\n{corps}",
            corps.len()
        );
        flux.write_all(requete.as_bytes()).unwrap();
        let mut brut = Vec::new();
        flux.read_to_end(&mut brut).unwrap();
        let texte = String::from_utf8_lossy(&brut).into_owned();
        let (tete, corps) = texte.split_once("\r\n\r\n").unwrap();
        let code = tete.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, corps.to_string())
    }

    /// Opens a session and returns its key.
    fn connecter(&self, compte: &str, secret: &str) -> String {
        let corps = format!("username={compte}&password={secret}&output_mode=json");
        let (code, corps) = self.appel(self.port, "POST", "/services/auth/login", "", &corps);
        assert_eq!(code, 200, "{corps}");
        json_de(&corps)["sessionKey"].as_str().unwrap().to_string()
    }

    /// JSON call of the management API.
    fn api(&self, cle: &str, methode: &str, chemin: &str, corps: &str) -> (u16, Value) {
        let (chemin, corps) = if methode == "POST" {
            (chemin.to_string(), format!("output_mode=json&{corps}"))
        } else {
            let lien = if chemin.contains('?') { '&' } else { '?' };
            (format!("{chemin}{lien}output_mode=json"), String::new())
        };
        let (code, corps) = self.appel(self.port, methode, &chemin, cle, &corps);
        (code, json_de(&corps))
    }

    fn noms(&self, cle: &str, chemin: &str) -> Vec<String> {
        let (code, v) = self.api(cle, "GET", chemin, "");
        assert_eq!(code, 200, "{chemin} : {v}");
        let l = v["entry"].as_array().unwrap().iter();
        l.map(|e| e["name"].as_str().unwrap().to_string()).collect()
    }

    fn chercher(&self, cle: &str, requete: &str) -> Vec<Value> {
        let corps = format!("exec_mode=oneshot&count=0&search={}", encoder(requete));
        let (code, v) = self.api(cle, "POST", "/services/search/jobs", &corps);
        assert_eq!(code, 200, "{requete} : {v}");
        v["results"].as_array().unwrap().clone()
    }

    fn compter(&self, cle: &str, requete: &str) -> usize {
        self.chercher(cle, requete).len()
    }

    fn collecter(&self, chemin: &str, corps: &str) -> (u16, Value) {
        let (code, corps) = self.appel(self.hec, "POST", chemin, JETON, corps);
        (code, json_de(&corps))
    }
}

impl Drop for Noeud {
    fn drop(&mut self) {
        self.arreter();
    }
}

fn texte(o: &[u8]) -> String {
    String::from_utf8_lossy(o).replace("\r\n", "\n")
}

#[test]
fn la_connexion_a_les_formes_de_splunk() {
    let n = Noeud::preparer("connexion", &[]).demarrer();
    let login = |corps: &str| n.appel(n.port, "POST", "/services/auth/login", "", corps);
    let (code, corps) = login("username=admin&password=faux");
    assert_eq!(code, 401);
    assert!(corps
        .contains("<msg type=\"WARN\" code=\"incorrect_username_or_password\">Login failed</msg>"));
    let (code, corps) = login(&format!("username=admin&password={SECRET}"));
    assert_eq!(
        (code, corps.contains("<sessionKey>")),
        (200, true),
        "{corps}"
    );

    let cle = n.connecter("admin", SECRET);
    let (code, v) = n.api(&cle, "GET", "/services/authentication/current-context", "");
    assert_eq!(
        (code, &v["entry"][0]["content"]["username"]),
        (200, &json!("admin"))
    );
    let (code, v) = n.api("inconnue", "GET", "/services/data/indexes", "");
    assert_eq!(code, 401);
    assert_eq!(v["messages"][0]["text"], "Unauthorized");
    let (code, v) = n.api(&cle, "GET", "/services/nulle/part", "");
    assert_eq!(
        (code, &v["messages"][0]["text"]),
        (404, &json!("Not Found"))
    );
    // Without output_mode, an Atom feed.
    let (_, corps) = n.appel(n.port, "GET", "/services/server/info", &cle, "");
    assert!(corps.contains("<title>server-info</title>"), "{corps}");

    let jeton = format!("/services/authentication/httpauth-tokens/{cle}");
    assert_eq!(n.api(&cle, "DELETE", &jeton, "").0, 200);
    assert_eq!(n.api(&cle, "GET", "/services/data/indexes", "").0, 401);
    // The account comes from user-seed.conf; its password is not kept.
    let passwd = n.lire_etc("passwd");
    assert!(passwd.starts_with(":admin:$6$") && !passwd.contains(SECRET));
}

#[test]
fn un_role_limite_les_capacites_et_les_index() {
    let lecteur = (
        "system/local/authorize.conf",
        "[role_lecteur]\nsearch = enabled\n",
    );
    let n = Noeud::preparer("roles", &[lecteur]).demarrer();
    let admin = n.connecter("admin", SECRET);
    let users = "/services/authentication/users";
    for (corps, attendu) in [
        ("name=bob&password=court&roles=user", 400),
        ("name=bob&password=motdepasse&roles=nul", 400),
        ("name=bob&password=motdepasse&roles=user", 201),
        ("name=bob&password=motdepasse&roles=user", 400),
    ] {
        let (code, v) = n.api(&admin, "POST", users, corps);
        assert_eq!(code, attendu, "{corps} : {v}");
    }
    let bob = n.connecter("bob", "motdepasse");
    let (code, v) = n.api(&bob, "POST", "/services/data/indexes", "name=x");
    assert_eq!(code, 403);
    let message = v["messages"][0]["text"].as_str().unwrap();
    assert!(message.contains("indexes_edit"), "{message}");
    assert_eq!(n.noms(&bob, users), ["bob"]);
    assert_eq!(n.noms(&admin, users), ["admin", "bob"]);

    // The audit is an internal index: only the administrator reads it.
    let q = "search index=_audit action=authorization info=denied | table user capability";
    assert_eq!(
        n.chercher(&admin, q),
        [json!({"user": "bob", "capability": "indexes_edit"})]
    );
    assert_eq!(n.compter(&bob, "search index=_audit"), 0);
    assert_eq!(n.compter(&admin, "search index=* | search index=_audit"), 0);
    assert!(!n
        .noms(&bob, "/services/data/indexes")
        .contains(&"_audit".into()));
    assert!(n
        .noms(&admin, "/services/data/indexes")
        .contains(&"_audit".into()));

    // Writing a table asks for `output_file`, which `user` has and a role can lose.
    let ecrire = "| makeresults | eval a=1 | table a | outputlookup append=true notes.csv";
    n.chercher(&bob, ecrire);
    assert_eq!(n.compter(&bob, "| inputlookup notes.csv"), 1);
    let (code, v) = n.api(
        &admin,
        "POST",
        users,
        "name=lea&password=motdepasse&roles=lecteur",
    );
    assert_eq!(code, 201, "{v}");
    let lea = n.connecter("lea", "motdepasse");
    // `collect` asks for `run_collect`, and an existing index.
    let absent = "| makeresults | collect index=absent";
    for (cle, requete, raison) in [
        (&lea, ecrire, "output_file"),
        (&lea, "| makeresults | collect index=main", "run_collect"),
        (&bob, absent, "'absent' does not exist"),
    ] {
        let corps = format!("exec_mode=oneshot&search={}", encoder(requete));
        let (_, v) = n.api(cle, "POST", "/services/search/jobs", &corps);
        assert!(v.to_string().contains(raison), "{v}");
    }
    n.chercher(
        &bob,
        "| makeresults | eval note=\"vu\" | collect index=main",
    );
    assert_eq!(n.compter(&bob, "search index=main note=vu"), 1);
    assert_eq!(n.compter(&admin, "| inputlookup notes.csv"), 1);

    // A job is only visible to its account and to the administrator.
    let (_, v) = n.api(
        &admin,
        "POST",
        "/services/search/jobs",
        "search=%7C%20makeresults",
    );
    let job = format!("/services/search/jobs/{}", v["sid"].as_str().unwrap());
    assert_eq!(n.api(&bob, "GET", &job, "").0, 404);
    assert_eq!(n.api(&admin, "GET", &job, "").0, 200);
    // Scheduling asks for schedule_search, which `user` does not have.
    let corps = "name=p&search=index%3Dmain&is_scheduled=1&cron_schedule=0%20*%20*%20*%20*";
    assert_eq!(
        n.api(&bob, "POST", "/services/saved/searches", corps).0,
        403
    );

    let moi = format!("{users}/bob");
    assert_eq!(n.api(&bob, "POST", &moi, "password=nouveau-secret").0, 400);
    assert_eq!(
        n.api(&bob, "POST", &moi, "password=nouveau-secret&roles=admin")
            .0,
        403
    );
    let corps = "oldpassword=motdepasse&password=nouveau-secret";
    assert_eq!(n.api(&bob, "POST", &moi, corps).0, 200);
    n.connecter("bob", "nouveau-secret");
    assert_eq!(n.api(&admin, "DELETE", &moi, "").0, 200);
    assert!(!n.lire_etc("passwd").contains("bob"));
}

#[test]
fn les_forwarders_se_voient_dans_internal() {
    let n = Noeud::preparer("forwarders", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let ligne = |guid: &str, kb: f64| {
        let t = format!(
            "12-29-2026 10:00:00.000 +0000 INFO  Metrics - group=tcpin_connections, \
             connectionType=http, sourceIp=10.0.0.7, destPort=8088, kb={kb:.3}, version=0.1.0, \
             os=Linux, hostname=web-01, guid={guid}, fwdType=urbex, ssl=true"
        );
        json!({ "event": t, "index": "_internal", "sourcetype": "splunkd", "host": "web-01" })
            .to_string()
    };
    let corps = ligne("A-1", 1.5) + &ligne("A-1", 2.0) + &ligne("B-2", 0.0);
    assert_eq!(n.collecter("/services/collector/event", &corps).0, 200);
    let q = "search index=_internal sourcetype=splunkd group=tcpin_connections fwdType=* \
             | stats latest(hostname) as hostname latest(sourceIp) as ip latest(fwdType) as type \
             latest(ssl) as ssl sum(kb) as kb by guid";
    assert!(attendre(20, || n.chercher(&cle, q).len() == 2));
    assert_eq!(
        n.chercher(&cle, q)[0],
        json!({"guid": "A-1", "hostname": "web-01", "ip": "10.0.0.7", "type": "urbex",
               "ssl": "true", "kb": "3.500"})
    );
    assert_eq!(n.compter(&cle, "search index=*"), 0);
}

#[test]
fn la_collecte_repond_comme_splunk() {
    let n = Noeud::preparer("collecte", &[]).demarrer();
    let evt = "/services/collector/event";
    let brut = |auth: &str, corps: &str| {
        let (code, corps) = n.appel(n.hec, "POST", evt, auth, corps);
        (code, json_de(&corps))
    };
    let r = |texte: &str, code: u32| json!({ "text": texte, "code": code });
    assert_eq!(brut("", "{}"), (401, r("Token is required", 2)));
    assert_eq!(brut("faux", "{}"), (403, r("Invalid token", 4)));
    assert_eq!(brut(JETON, ""), (400, r("No data", 5)));
    let (code, v) = brut(JETON, "{\"event\":\"a\"}{non");
    assert_eq!(
        (code, &v["code"], &v["invalid-event-number"]),
        (400, &json!(6), &json!(1))
    );
    assert_eq!(brut(JETON, "{\"event\":\" \"}").1["code"], 13);
    assert_eq!(
        brut(JETON, "{\"event\":\"x\",\"index\":\"nul\"}").1["code"],
        7
    );
    let (code, corps) = n.appel(n.hec, "GET", "/services/collector/health", "", "");
    assert_eq!((code, json_de(&corps)), (200, r("HEC is healthy", 17)));
    // The collector is not served by the management port.
    assert_ne!(
        n.appel(n.port, "POST", evt, JETON, "{\"event\":\"x\"}").0,
        200
    );

    // An event stays whole; a raw text follows props.conf.
    let corps = "{\"event\":\"ligne 1\\nligne 2\",\"fields\":{\"niveau\":\"3\"}}{\"event\":{\"b\":1,\"a\":2},\"time\":1700000000.5}";
    assert_eq!(n.collecter(evt, corps), (200, r("Success", 0)));
    let acces =
        "127.0.0.1 - bob [27/Dec/2026:10:00:00 +0000] \"GET /a HTTP/1.1\" 200 12 \"-\" \"curl\"\n\
                 127.0.0.1 - - [27/Dec/2026:10:00:01 +0000] \"GET /b HTTP/1.1\" 404 -\n";
    let chemin = "/services/collector/raw?sourcetype=access_combined&host=web-01&source=a.log";
    assert_eq!(n.collecter(chemin, acces).0, 200);
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, "search index=main") == 4));
    let l = n.chercher(
        &cle,
        "search sourcetype=httpevent niveau=3 | table _raw source",
    );
    assert_eq!(
        l,
        [json!({ "_raw": "ligne 1\nligne 2", "source": "http:essai" })]
    );
    let l = n.chercher(&cle, "search a=2 | eval t=_time | table _raw t");
    assert_eq!(
        l,
        [json!({ "_raw": "{\"b\":1,\"a\":2}", "t": "1700000000.5" })]
    );
    let l = n.chercher(
        &cle,
        "search host=web-01 | eval t=_time | table t user uri status useragent",
    );
    assert_eq!(
        l,
        [
            json!({ "t": "1798365601", "user": "-", "uri": "/b", "status": "404" }),
            json!({ "t": "1798365600", "user": "bob", "uri": "/a", "status": "200", "useragent": "curl" }),
        ]
    );
}

#[test]
fn la_collecte_accuse_reception() {
    let inputs = "[http://suivi]\ntoken = suivi\nuseACK = true\n";
    let conf = [("apps/essai/local/inputs.conf", inputs)];
    let mut n = Noeud::preparer("accuses", &conf).demarrer();
    let r = |texte: &str, code: u32| (400, json!({ "text": texte, "code": code }));
    let canal = "FE0ECFAD-13D5-401B-847D-77833BD77131";
    let appel = |n: &Noeud, auth: &str, chemin: &str, corps: &str| {
        let (code, corps) = n.appel(n.hec, "POST", chemin, auth, corps);
        (code, json_de(&corps))
    };
    let (evt, ack) = ("/services/collector/event", "/services/collector/ack");
    let avec = |chemin: &str| format!("{chemin}?channel={canal}");
    for chemin in [evt, ack, "/services/collector/raw"] {
        assert_eq!(
            appel(&n, "suivi", chemin, "x"),
            r("Data channel is missing", 10)
        );
        let faux = format!("{chemin}?channel=x");
        assert_eq!(
            appel(&n, "suivi", &faux, "x"),
            r("Invalid data channel", 11)
        );
    }
    let demande = |l: &[u64]| json!({ "acks": l }).to_string();
    let sans = appel(&n, JETON, &avec(ack), &demande(&[0]));
    assert_eq!(sans, r("ACK is disabled", 14));
    assert_eq!(
        appel(&n, "suivi", &avec(ack), "{}"),
        r("Invalid data format", 6)
    );

    // Three numbered sendings per channel; a refused sending has no number.
    for i in 0..3 {
        let corps = format!("{{\"event\":\"envoi {i}\"}}").repeat(50);
        let attendu = json!({ "text": "Success", "code": 0, "ackId": i });
        assert_eq!(appel(&n, "suivi", &avec(evt), &corps), (200, attendu));
        assert_eq!(appel(&n, "suivi", &avec(evt), "{").0, 400);
    }
    let mut recus = [false; 3];
    assert!(attendre(20, || {
        let (code, v) = appel(&n, "suivi", &avec(ack), &demande(&[0, 1, 2, 9]));
        assert_eq!((code, &v["acks"]["9"]), (200, &json!(false)));
        for (i, recu) in recus.iter_mut().enumerate() {
            *recu |= v["acks"][i.to_string()] == json!(true);
        }
        recus == [true; 3]
    }));
    // An acknowledgement is only returned once.
    let v = appel(&n, "suivi", &avec(ack), &demande(&[0])).1;
    assert_eq!(v, json!({ "acks": { "0": false } }));

    // What is confirmed survives a brutal stop, without duplicates.
    n.arreter();
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    assert_eq!(n.compter(&cle, "search index=main envoi"), 150);
}

#[test]
fn la_ligne_de_commande_suit_splunk() {
    let n = Noeud::preparer("cli", &[]);
    let hash = n.cli(&["hash-passwd", "secret"]);
    assert!(texte(&hash.stdout).starts_with("$6$"));
    let o = n.cli(&["btool", "indexes", "list", "main"]);
    let sortie = texte(&o.stdout);
    assert!(sortie.starts_with("[main]\n") && sortie.contains("maxWarmDBCount = 300\n"));
    assert!(
        !n.rep.join("data").exists(),
        "ces commandes n'ouvrent pas les index"
    );

    let fichier = n.rep.join("app.log");
    std::fs::write(
        &fichier,
        "2026-12-27 10:00:00 code=200 a\n  suite\n2026-12-27 10:00:01 code=500 b\n",
    )
    .unwrap();
    let f = fichier.to_str().unwrap();
    let o = n.cli(&["add", "oneshot", f, "-sourcetype", "app", "-host", "h1"]);
    assert!(o.status.success(), "{}", texte(&o.stderr));
    assert!(!n
        .cli(&["add", "oneshot", f, "-index", "nul"])
        .status
        .success());
    let o = n.cli(&["search", "sourcetype=app | sort code | table code host"]);
    assert_eq!(texte(&o.stdout), "code host\n---- ----\n200  h1\n500  h1\n");
    let o = n.cli(&["search", "sourcetype=app", "-maxout", "1"]);
    assert_eq!(texte(&o.stdout), "2026-12-27 10:00:01 code=500 b\n");
    let o = n.cli(&["search", "sourcetype=app | stats count", "-output", "csv"]);
    assert_eq!(texte(&o.stdout), "count\n2\n");
    let o = n.cli(&["search", "index=main | crosstab a b"]);
    assert!(!o.status.success());
    assert!(texte(&o.stderr).contains("Unknown search command 'crosstab'."));
    assert!(texte(&n.cli(&["list", "index"]).stdout).contains("main\n"));
}

#[test]
fn les_entrees_d_inputs_conf_sont_indexees() {
    // Windows reserves UDP ports that TCP leaves free.
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr());
    let (tcp, udp) = (port_libre(), udp.unwrap().port());
    let n = Noeud::preparer("entrees", &[]);
    let log = n.rep.join("log");
    std::fs::create_dir_all(log.join("lot")).unwrap();
    std::fs::write(
        log.join("web01.log"),
        "2026-12-26 10:00:00 un\n  suite\n2026-12-26 10:00:01 deux\n",
    )
    .unwrap();
    std::fs::write(log.join("lot/a.csv"), "nom,n\nx,1\ny,2\n").unwrap();
    let (script, contenu) = if cfg!(windows) {
        ("essai.bat", "@echo sortie du script\r\n")
    } else {
        ("essai.sh", "#!/bin/sh\necho sortie du script\n")
    };
    n.ecrire(&format!("apps/essai/bin/{script}"), contenu);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = n.rep.join("etc/apps/essai/bin").join(script);
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    n.ecrire(
        "apps/essai/local/inputs.conf",
        &format!(
            "[monitor://{0}/*.log]\nsourcetype = journal\nhost_regex = (web\\d+)\n\
             [batch://{0}/lot]\nmove_policy = sinkhole\nsourcetype = lot\ntime_before_close = 1\n\
             [tcp://127.0.0.1:{tcp}]\nsourcetype = flux\nconnection_host = ip\n\
             [udp://{udp}]\nsourcetype = syslog\nacceptFrom = 127.0.0.1\n\
             [script://./bin/{script}]\ninterval = -1\nsourcetype = script\n\
             [monitor://{0}/perdu]\nindex = nulle_part\n",
            log.display()
        ),
    );
    n.ecrire(
        "apps/essai/local/props.conf",
        "[lot]\nINDEXED_EXTRACTIONS = csv\n",
    );
    let mut n = n.demarrer();
    let cle = n.connecter("admin", SECRET);
    let mut flux = TcpStream::connect(("127.0.0.1", tcp)).unwrap();
    flux.write_all(b"2026-12-26 10:00:00 par tcp\n").unwrap();
    drop(flux);
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(b"<34>Dec 26 10:00:01 h1 app: par udp", ("127.0.0.1", udp))
        .unwrap();
    let liste = "search index=main earliest=0 | sort 0 sourcetype _time \
                 | table sourcetype host _raw | eval _raw=replace(_raw, \"\\n\", \"|\")";
    let attendu = [
        ("flux", "127.0.0.1", "2026-12-26 10:00:00 par tcp"),
        ("journal", "web01", "2026-12-26 10:00:00 un|  suite"),
        ("journal", "web01", "2026-12-26 10:00:01 deux"),
        ("lot", "", "x,1"),
        ("lot", "", "y,2"),
        ("script", "", "sortie du script"),
        ("syslog", "127.0.0.1", "Dec 26 10:00:01 h1 app: par udp"),
    ];
    let lire = |n: &Noeud, cle: &str| -> Vec<(String, String, String)> {
        let l = n.chercher(cle, liste);
        let v = |e: &Value, c: &str| e[c].as_str().unwrap_or_default().to_string();
        l.iter()
            .map(|e| (v(e, "sourcetype"), v(e, "host"), v(e, "_raw")))
            .collect()
    };
    assert!(
        attendre(30, || lire(&n, &cle).len() >= attendu.len()),
        "{:?}\n{}",
        lire(&n, &cle),
        std::fs::read_to_string(n.rep.join("journal.txt")).unwrap()
    );
    let lus = lire(&n, &cle);
    assert_eq!(lus.len(), attendu.len(), "{lus:?}");
    for (lu, (sourcetype, host, raw)) in lus.iter().zip(attendu) {
        assert_eq!((lu.0.as_str(), lu.2.as_str()), (sourcetype, raw));
        assert!(host.is_empty() || lu.1 == host, "{lu:?}");
    }
    assert_eq!(n.compter(&cle, "search index=main nom=x n=1"), 1);
    // `batch` removes what it has read, `monitor` does not.
    assert!(attendre(15, || !log.join("lot/a.csv").exists()));
    assert!(log.join("web01.log").exists());
    // A restart reads nothing again; the script, however, starts again.
    n.arreter();
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(log.join("web01.log"))
        .unwrap();
    f.write_all(b"2026-12-26 10:00:02 trois\n").unwrap();
    assert!(attendre(30, || {
        n.compter(&cle, "search index=main trois") == 1
            && n.compter(&cle, "search index=main sourcetype=script") == 2
    }));
    assert_eq!(lire(&n, &cle).len(), attendu.len() + 2);
}

#[test]
fn les_entrees_se_reglent_par_l_api() {
    let livre = (
        "apps/essai/default/inputs.conf",
        "[monitor:///livre/par/l/app]\ndisabled = 1\n",
    );
    let mut n = Noeud::preparer("entrees-api", &[livre]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let base = "/services/data/inputs";
    let message = |v: &Value| v["messages"][0]["text"].as_str().unwrap().to_string();
    let creer = |n: &Noeud, genre: &str, corps: &str| {
        let ns = "/servicesNS/nobody/search/data/inputs";
        n.api(&cle, "POST", &format!("{ns}/{genre}"), corps)
    };

    // A plain account sees the inputs, without the tokens, and changes nothing.
    let users = "/services/authentication/users";
    let bob = "name=bob&password=motdepasse&roles=user";
    assert_eq!(n.api(&cle, "POST", users, bob).0, 201);
    let bob = n.connecter("bob", "motdepasse");
    assert_eq!(n.api(&bob, "GET", &format!("{base}/monitor"), "").0, 200);
    assert_eq!(n.api(&bob, "GET", &format!("{base}/http"), "").0, 403);
    assert_eq!(n.api(&bob, "GET", &format!("{base}/http/http"), "").0, 403);
    for (genre, corps) in [
        ("monitor", "name=%2Fx"),
        ("udp", "name=5514"),
        ("tcp/raw", "name=9514"),
        ("http", "name=x"),
        ("http/http", "disabled=1"),
    ] {
        let (code, v) = n.api(&bob, "POST", &format!("{base}/{genre}"), corps);
        assert_eq!(code, 403, "{genre} : {v}");
    }

    // A file: read at once, counted, set, disabled then removed.
    let log = n.rep.join("journal d'app.log");
    std::fs::write(&log, "ligne un\n").unwrap();
    let chemin = std::path::absolute(&log).unwrap();
    let chemin = encoder(&chemin.to_string_lossy());
    let corps = format!("name={chemin}&sourcetype=app&index=default&check-path=1");
    let (code, v) = creer(&n, "monitor", &corps);
    assert_eq!(code, 201, "{v}");
    let e = &v["entry"][0];
    assert_eq!(
        (
            &e["acl"]["app"],
            &e["acl"]["removable"],
            &e["content"]["disabled"]
        ),
        (&json!("search"), &json!(true), &json!(false))
    );
    assert_eq!(creer(&n, "monitor", &corps).0, 400);
    assert!(attendre(20, || n.compter(&cle, "search sourcetype=app") == 1));
    let un = format!("{base}/monitor/{chemin}");
    let (_, v) = n.api(&cle, "GET", &un, "");
    assert_eq!(v["entry"][0]["content"]["filecount"], 1);
    // Splunk encodes twice the `/` of a name.
    let deux = un.replace("%2F", "%252F").replace("%5C", "%255C");
    assert_eq!(n.api(&cle, "GET", &deux, "").0, 200);
    let ajouter = |t: &str| {
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(t.as_bytes()).unwrap();
    };
    assert_eq!(n.api(&cle, "POST", &un, "sourcetype=app2").0, 200);
    ajouter("ligne deux\n");
    assert!(attendre(20, || n.compter(&cle, "search sourcetype=app2") == 1));
    let (code, v) = n.api(&cle, "POST", &format!("{un}/disable"), "");
    assert_eq!(
        (code, &v["entry"][0]["content"]["disabled"]),
        (200, &json!(true))
    );
    ajouter("ligne trois\n");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(n.compter(&cle, "search sourcetype=app2"), 1);
    assert_eq!(n.api(&cle, "POST", &format!("{un}/enable"), "").0, 200);
    assert!(attendre(20, || n.compter(&cle, "search sourcetype=app2") == 2));

    // Two ports, opened and closed without restarting.
    let (tcp, autre) = (port_libre(), port_libre());
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr());
    let udp = udp.unwrap().port();
    let (code, v) = creer(
        &n,
        "tcp/raw",
        &format!("name={tcp}&sourcetype=flux&connection_host=ip"),
    );
    assert_eq!(
        (code, &v["entry"][0]["name"]),
        (201, &json!(tcp.to_string())),
        "{v}"
    );
    let mut flux = TcpStream::connect(("127.0.0.1", tcp)).unwrap();
    flux.write_all(b"par tcp\n").unwrap();
    drop(flux);
    let (code, v) = creer(&n, "udp", &format!("name={udp}&sourcetype=syslog"));
    assert_eq!(code, 201, "{v}");
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(b"par udp", ("127.0.0.1", udp)).unwrap();
    assert!(attendre(20, || {
        n.compter(&cle, "search sourcetype=flux OR sourcetype=syslog") == 2
    }));
    let occupe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupe = (occupe.local_addr().unwrap().port(), occupe);
    for (genre, corps, attendu) in [
        (
            "tcp/raw",
            format!("name={}", n.port),
            "already used by urbex",
        ),
        (
            "tcp/raw",
            format!("name={}", n.hec),
            "already used by urbex",
        ),
        ("tcp/raw", format!("name={}", occupe.0), "is not available"),
        ("tcp/raw", "name=70000".into(), "Invalid port"),
        (
            "tcp/raw",
            format!("name={autre}&index=nul"),
            "does not exist",
        ),
        (
            "tcp/raw",
            format!("name={autre}&index=_audit"),
            "does not exist",
        ),
        (
            "tcp/raw",
            format!("name={autre}&truc=1"),
            "is not supported",
        ),
        (
            "tcp/raw",
            format!("name={autre}&source=a%0A%5Bx%5D"),
            "Line breaks",
        ),
        (
            "udp",
            format!("name={udp}&restrictToHost=h"),
            "already used by",
        ),
        ("monitor", "name=relatif".into(), "is not absolute"),
        (
            "monitor",
            "name=%2Fnulle%2Fpart%2F*.log&check-path=1".into(),
            "does not exist on",
        ),
        ("monitor", "name=%2Fx&whitelist=%28".into(), "Invalid input"),
        ("http", "name=a%5Db".into(), "Invalid name"),
        ("http", format!("name=a&token={JETON}"), "already used by"),
        (
            "http",
            "name=a&index=main&indexes=summary".into(),
            "allowed indexes",
        ),
    ] {
        let (code, v) = creer(&n, genre, &corps);
        assert_eq!(code, 400, "{genre} {corps} : {v}");
        assert!(message(&v).contains(attendu), "{corps} : {v}");
    }
    let port = format!("{base}/tcp/raw/{tcp}");
    assert_eq!(n.api(&cle, "DELETE", &port, "").0, 200);
    assert_eq!(n.api(&cle, "GET", &port, "").0, 404);
    assert!(attendre(10, || TcpStream::connect(("127.0.0.1", tcp)).is_err()));

    // A shipped input can be disabled, but not removed.
    let livree = format!("{base}/monitor/%2Flivre%2Fpar%2Fl%2Fapp");
    assert_eq!(n.api(&cle, "DELETE", &livree, "").0, 409);

    // A new token serves at once; disabled, it is refused.
    let (code, v) = creer(&n, "http", "name=appli&index=main&sourcetype=hec");
    assert_eq!(
        (code, &v["entry"][0]["name"]),
        (201, &json!("http://appli")),
        "{v}"
    );
    let jeton = v["entry"][0]["content"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(jeton.len(), 36);
    let evt = "/services/collector/event";
    let envoyer = |n: &Noeud, port: u16| n.appel(port, "POST", evt, &jeton, "{\"event\":\"x\"}").0;
    assert_eq!(envoyer(&n, n.hec), 200);
    let court = format!("{base}/http/appli");
    assert_eq!(n.api(&cle, "GET", &court, "").0, 200);
    let un = format!("{base}/http/http%3A%2F%2Fappli");
    assert_eq!(n.api(&cle, "POST", &format!("{un}/disable"), "").0, 200);
    assert_eq!(envoyer(&n, n.hec), 403);
    assert_eq!(n.api(&cle, "POST", &un, "disabled=0").0, 200);

    // The collector changes port, closes and reopens.
    let reglage = format!("{base}/http/http");
    for (corps, attendu) in [
        (format!("port={}", n.port), "already used by urbex"),
        (format!("port={}", occupe.0), "is not available"),
        ("port=0".into(), "Invalid port"),
    ] {
        let (code, v) = n.api(&cle, "POST", &reglage, &corps);
        assert_eq!(code, 400, "{v}");
        assert!(message(&v).contains(attendu), "{v}");
    }
    let (code, v) = n.api(&cle, "POST", &reglage, &format!("port={autre}"));
    assert_eq!(
        (code, &v["entry"][0]["content"]["port"]),
        (200, &json!(autre.to_string()))
    );
    assert_eq!(envoyer(&n, autre), 200);
    assert!(attendre(10, || TcpStream::connect(("127.0.0.1", n.hec)).is_err()));
    let (_, v) = n.api(&cle, "POST", &format!("{reglage}/disable"), "");
    assert_eq!(v["entry"][0]["content"]["disabled"], true);
    assert!(attendre(10, || TcpStream::connect(("127.0.0.1", autre)).is_err()));
    assert_eq!(n.api(&cle, "POST", &format!("{reglage}/enable"), "").0, 200);
    assert_eq!(envoyer(&n, autre), 200);
    assert!(attendre(20, || n.compter(&cle, "search sourcetype=hec") == 3));
    assert_eq!(n.api(&cle, "DELETE", &un, "").0, 200);
    assert_eq!(envoyer(&n, autre), 403);

    // Everything is written: a restart keeps the settings.
    n.arreter();
    n.hec = autre;
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    let ports = n.noms(&cle, &format!("{base}/udp"));
    assert_eq!(ports, [udp.to_string()]);
    let q = "search index=_audit action=edit_tcp info=granted";
    assert_eq!(n.compter(&cle, q), 2);
}

#[test]
fn les_scripts_se_reglent_par_l_api() {
    let (nom, programme) = if cfg!(windows) {
        ("dire.bat", "@echo off\r\necho par un script\r\n")
    } else {
        ("dire.sh", "#!/bin/sh\necho par un script\n")
    };
    let fichier = format!("apps/essai/bin/{nom}");
    let n = Noeud::preparer("scripts-api", &[(&fichier, programme)]).demarrer();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = n.rep.join("etc").join(&fichier);
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let cle = n.connecter("admin", SECRET);
    let base = "/services/data/inputs/script";
    let chemin = format!("%24SPLUNK_HOME%2Fetc%2Fapps%2Fessai%2Fbin%2F{nom}");
    let corps = format!("name={chemin}&interval=1&sourcetype=dit");

    let users = "/services/authentication/users";
    let bob = "name=bob&password=motdepasse&roles=user";
    assert_eq!(n.api(&cle, "POST", users, bob).0, 201);
    let bob = n.connecter("bob", "motdepasse");
    assert_eq!(n.api(&bob, "POST", base, &corps).0, 403);

    for (corps, attendu) in [
        (format!("name={chemin}"), "missing: interval"),
        (format!("name=.%2Fbin%2F{nom}&interval=1"), "not absolute"),
        (
            "name=%24SPLUNK_HOME%2Fetc%2Fsystem%2Fdefault%2Finputs.conf&interval=1".into(),
            "Invalid input",
        ),
        (format!("name={chemin}&interval=souvent"), "Invalid input"),
        (format!("{corps}&passAuth=admin"), "is not supported"),
    ] {
        let (code, v) = n.api(&cle, "POST", base, &corps);
        assert_eq!(code, 400, "{corps} : {v}");
        let m = v["messages"][0]["text"].as_str().unwrap();
        assert!(m.contains(attendu), "{corps} : {m}");
    }

    let (code, v) = n.api(&cle, "POST", base, &corps);
    assert_eq!(code, 201, "{v}");
    let c = &v["entry"][0]["content"];
    assert_eq!(
        (&c["group"], &c["interval"]),
        (&json!("exec commands"), &json!("1"))
    );
    assert!(attendre(20, || n.compter(&cle, "search sourcetype=dit") >= 1));

    // The name encodes its `/` twice in links, as in Splunk.
    let un = format!("{base}/{}", chemin.replace('%', "%25"));
    let (code, v) = n.api(&cle, "POST", &format!("{un}/disable"), "");
    assert_eq!(
        (code, &v["entry"][0]["content"]["disabled"]),
        (200, &json!(true))
    );
    assert_eq!(n.api(&cle, "DELETE", &un, "").0, 200);
    assert_eq!(n.noms(&cle, base), Vec::<String>::new());
}

#[test]
fn les_jobs_se_controlent() {
    let n = Noeud::preparer("jobs", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    // Splunk's two addresses serve the same jobs.
    for base in [
        "/services/search/jobs",
        "/servicesNS/admin/search/search/v2/jobs",
    ] {
        let (code, v) = n.api(
            &cle,
            "POST",
            base,
            "exec_mode=blocking&search=%7C%20makeresults",
        );
        assert_eq!(code, 201, "{v}");
        let job = format!("{base}/{}", v["sid"].as_str().unwrap());
        let (_, v) = n.api(&cle, "GET", &job, "");
        let etat = &v["entry"][0]["content"];
        assert_eq!(
            (&etat["dispatchState"], &etat["resultCount"]),
            (&json!("DONE"), &json!(1))
        );
        for (action, attendu, texte) in [
            ("touch", 200, "Search job touched."),
            ("finalize", 200, "Search job finalized."),
            ("voler", 400, "Unknown action."),
            ("cancel", 200, "Search job cancelled."),
            ("cancel", 404, "Unknown sid."),
        ] {
            let corps = format!("action={action}");
            let (code, v) = n.api(&cle, "POST", &format!("{job}/control"), &corps);
            assert_eq!((code, &v["messages"][0]["text"]), (attendu, &json!(texte)));
        }
    }
    // The panels of a dashboard share a base search.
    let (_, v) = n.api(
        &cle,
        "POST",
        "/services/search/v2/jobs",
        "exec_mode=blocking&search=%7C%20makeresults%20count%3D6%20%7C%20streamstats%20count%20as%20n%20%7C%20eval%20g%3Dif%28n%252%3D0%2C%22a%22%2C%22b%22%29",
    );
    let sid = v["sid"].as_str().unwrap();
    let resultats = format!("/services/search/v2/jobs/{sid}/results");
    for (suite, attendu) in [
        (
            "stats sum(n) as s by g",
            r#"[{"g":"a","s":"12"},{"g":"b","s":"9"}]"#,
        ),
        ("| search n>5 | table n", r#"[{"n":"6"}]"#),
        ("where n<0", "[]"),
    ] {
        let corps = format!("search={}", encoder(suite));
        let (code, v) = n.api(&cle, "POST", &resultats, &corps);
        assert_eq!((code, &v["results"]), (200, &json_de(attendu)), "{suite}");
    }
    let (code, v) = n.api(&cle, "POST", &resultats, "search=g%3Da");
    let texte = &v["messages"][0]["text"];
    assert_eq!((code, texte), (400, &json!("Unknown search command 'g'.")));
    for (base, texte) in [
        (
            "v2/",
            "Postprocessing search is only allowed for POST in API v2+",
        ),
        ("", "Postprocessing search is blocked in API v1"),
    ] {
        let chemin = format!("/services/search/{base}jobs/{sid}/results?search=head");
        let (code, v) = n.api(&cle, "GET", &chemin, "");
        assert_eq!((code, &v["messages"][0]["text"]), (400, &json!(texte)));
    }
    // Without output_mode, Splunk answers in XML.
    let soumettre = |q: &str| {
        let corps = format!("search={}", encoder(q));
        n.appel(n.port, "POST", "/services/search/jobs", &cle, &corps)
    };
    let (code, corps) = soumettre("| makeresults");
    assert_eq!((code, corps.contains("<sid>")), (201, true), "{corps}");
    let (code, corps) = soumettre("| crosstab a b");
    assert_eq!(code, 400);
    assert!(corps.contains("<msg type=\"FATAL\">Unknown search command 'crosstab'.</msg>"));
}

#[test]
fn l_export_rend_les_resultats_sans_job() {
    let n = Noeud::preparer("export", &[]).demarrer();
    let trois = "{\"event\":\"a\"}{\"event\":\"b\"}{\"event\":\"c\"}";
    assert_eq!(n.collecter("/services/collector", trois).0, 200);
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, "search index=main") == 3));
    let exporter = |auth: &str, corps: &str| {
        n.appel(n.port, "POST", "/services/search/jobs/export", auth, corps)
    };
    let q = "search=search%20index%3Dmain";
    let (code, corps) = exporter(&cle, &format!("{q}&output_mode=csv"));
    assert_eq!(code, 200);
    assert!(
        corps.starts_with("\"_serial\",\"_time\",source,"),
        "{corps}"
    );
    assert_eq!(corps.lines().count(), 4);
    // In JSON, one object per line.
    let (_, corps) = exporter(&cle, &format!("{q}&output_mode=json"));
    let lignes: Vec<Value> = corps.lines().map(json_de).collect();
    assert_eq!((lignes.len(), &lignes[2]["lastrow"]), (3, &json!(true)));
    let (_, corps) = exporter(&cle, &format!("{q}%20%7C%20stats%20count"));
    assert!(corps.contains("<value><text>3</text></value>"), "{corps}");
    assert_eq!(exporter("", q).0, 401);
    assert_eq!(exporter(&cle, "output_mode=json").0, 400);
}

#[test]
fn un_index_cree_par_l_api_est_dans_indexes_conf() {
    let mut n = Noeud::preparer("index", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let base = "/services/data/indexes";
    for (corps, attendu) in [
        ("name=web_prod", 201),
        ("name=main", 409),
        ("name=_x", 400),
        ("name=..%2Fx", 400),
    ] {
        assert_eq!(n.api(&cle, "POST", base, corps).0, attendu, "{corps}");
    }
    let conf = "apps/search/local/indexes.conf";
    assert!(n.lire_etc(conf).contains("[web_prod]\n"));
    n.collecter(
        "/services/collector",
        "{\"event\":\"x\",\"index\":\"web_prod\"}",
    );
    // Without `index=`, only the default indexes of the role are searched.
    assert!(attendre(20, || n.compter(&cle, "search index=web_prod") == 1));
    assert_eq!(n.compter(&cle, "search x"), 0);
    assert_eq!(n.compter(&cle, "search index=main OR x"), 0);
    assert_eq!(n.compter(&cle, "search index!=main x"), 1);
    let (code, _) = n.api(
        &cle,
        "POST",
        &format!("{base}/web_prod/roll-hot-buckets"),
        "",
    );
    assert_eq!(code, 200);

    n.arreter();
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    let (code, v) = n.api(&cle, "GET", &format!("{base}/web_prod"), "");
    assert_eq!(
        (code, &v["entry"][0]["content"]["totalEventCount"]),
        (200, &json!(1))
    );
    assert_eq!(
        n.api(&cle, "DELETE", &format!("{base}/web_prod"), "").0,
        200
    );
    assert_eq!(n.api(&cle, "GET", &format!("{base}/web_prod"), "").0, 404);
    assert!(!n.lire_etc(conf).contains("web_prod"));
}

#[test]
fn un_index_de_metriques_ne_repond_qu_a_mstats() {
    let mut n = Noeud::preparer("metriques", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let route = "/services/data/indexes";
    let (code, v) = n.api(&cle, "POST", route, "name=mesures&datatype=metric");
    assert_eq!(code, 201, "{v}");
    assert_eq!(v["entry"][0]["content"]["datatype"], "metric");
    let (code, _) = n.api(&cle, "POST", route, "name=autre&datatype=x");
    assert_eq!(code, 400);

    let corps = [
        json!({ "time": 1000, "index": "mesures", "event": "metric", "host": "a",
            "fields": { "metric_name:cpu.idle": 10.5, "metric_name:cpu.user": 2, "region": "eu" } }),
        json!({ "time": 1001, "index": "mesures", "event": "metric", "host": "b",
            "fields": { "metric_name": "cpu.idle", "_value": 20, "region": "us" } }),
        json!({ "time": 1002, "index": "main", "event": "texte" }),
    ];
    let corps: String = corps.iter().map(Value::to_string).collect();
    assert_eq!(n.collecter("/services/collector", &corps).0, 200);

    // The kind of the index comes from indexes.conf after a restart.
    for _ in 0..2 {
        let cle = n.connecter("admin", SECRET);
        assert_eq!(n.compter(&cle, "search index=main"), 1);
        assert_eq!(n.compter(&cle, "search index=*"), 1);
        let l = n.chercher(
            &cle,
            "| mstats avg(cpu.idle) as idle max(cpu.user) as user where index=mesures by region",
        );
        assert_eq!(
            json!(l),
            json!([{ "region": "eu", "idle": "10.5", "user": "2.000000" },
                { "region": "us", "idle": "20" }])
        );
        let l = n.chercher(&cle, "| eventcount index=mes* index=main");
        assert_eq!(l[0]["count"], "3");
        let noms = |t: &str| n.noms(&cle, &format!("{route}{t}"));
        assert!(!noms("").contains(&"mesures".into()));
        assert_eq!(noms("?datatype=metric"), ["mesures"]);
        assert!(noms("?datatype=all").contains(&"main".into()));
        assert_eq!(noms("/mesures"), ["mesures"]);
        assert_eq!(
            n.api(&cle, "GET", &format!("{route}?datatype=x"), "").0,
            400
        );
        n.arreter();
        n.relancer();
    }
}

#[test]
fn les_objets_d_un_compte_sont_des_fichiers_de_splunk() {
    let n = Noeud::preparer(
        "objets",
        &[(
            "apps/search/default/savedsearches.conf",
            "[Partagee]\nsearch = index=main | stats count\n",
        )],
    )
    .demarrer();
    let cle = n.connecter("admin", SECRET);
    let base = "/servicesNS/admin/search/saved/searches";
    let corps = format!(
        "name=Trop%20d%27erreurs&search={}&is_scheduled=1&cron_schedule=0%20*%20*%20*%20*&\
         alert_type=number%20of%20events&alert_comparator=greater%20than&alert_threshold=5&\
         description=essai&actions=webhook&action.webhook.param.url=http%3A%2F%2Fx",
        encoder("search index=main\n| stats count")
    );
    assert_eq!(n.api(&cle, "POST", base, &corps).0, 201);
    assert_eq!(n.api(&cle, "POST", base, &corps).0, 409);
    let conf = n.lire_etc("users/admin/search/local/savedsearches.conf");
    for ligne in [
        "[Trop d'erreurs]",
        "enableSched = 1",
        "counttype = number of events",
        "relation = greater than",
        "quantity = 5",
        "action.webhook = 1",
        "search = search index=main\\\n| stats count",
    ] {
        assert!(conf.contains(ligne), "{ligne} : {conf}");
    }
    assert_eq!(n.noms(&cle, base), ["Trop d'erreurs", "Partagee"]);
    assert_eq!(
        n.noms(&cle, &format!("{base}?search=description%3Dessai")),
        ["Trop d'erreurs"]
    );
    let une = format!("{base}/Trop%20d%27erreurs");
    let (_, v) = n.api(&cle, "POST", &une, "disabled=1");
    let c = &v["entry"][0]["content"];
    assert_eq!(
        (&c["disabled"], &c["is_scheduled"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(
        (&c["alert_threshold"], &c["actions"]),
        (&json!("5"), &json!("webhook"))
    );
    for (corps, attendu) in [
        ("name=a&search=%7C%20nulle", 400),
        ("name=a&search=x&is_scheduled=1&cron_schedule=nul", 400),
        ("name=a&search=x&actions=email", 400),
        ("name=a&search=x&actions=nulle", 400),
        (
            "name=a&search=x&actions=script&action.script.filename=..%2Fx",
            400,
        ),
        ("name=a&search=x&alert_type=custom", 400),
        (
            "name=a&search=x&alert_type=custom&alert_condition=nulle",
            400,
        ),
        ("name=a&search=x&alert.suppress=1", 400),
    ] {
        assert_eq!(n.api(&cle, "POST", base, corps).0, attendu, "{corps}");
    }
    let (code, v) = n.api(&cle, "POST", &format!("{base}/Partagee/dispatch"), "");
    assert_eq!((code, v["sid"].is_string()), (201, true));
    let jamais = "/servicesNS/admin/search/alerts/fired_alerts/Partagee";
    assert_eq!(n.api(&cle, "GET", jamais, "").0, 404);
    let toutes = "/servicesNS/admin/search/alerts/fired_alerts";
    let (_, v) = n.api(&cle, "GET", toutes, "");
    assert_eq!(v["entry"][0]["name"], "-");
    assert_eq!(v["entry"][0]["content"]["triggered_alert_count"], 0);
    assert_eq!(n.api(&cle, "DELETE", &une, "").0, 200);
    assert_eq!(n.noms(&cle, base), ["Partagee"]);

    let vues = "/servicesNS/admin/search/data/ui/views";
    let xml = encoder("<dashboard><label>A &amp; B</label></dashboard>");
    let corps = format!("name=front_a&eai%3Adata={xml}");
    assert_eq!(n.api(&cle, "POST", vues, &corps).0, 201);
    let (_, v) = n.api(&cle, "GET", &format!("{vues}/front_a"), "");
    assert_eq!(v["entry"][0]["content"]["label"], "A & B");
    let fichier = "users/admin/search/local/data/ui/views/front_a.xml";
    assert!(n.lire_etc(fichier).starts_with("<dashboard>"));
    let corps = format!("name=..%2Fx&eai%3Adata={xml}");
    assert_eq!(n.api(&cle, "POST", vues, &corps).0, 400);
    assert_eq!(n.api(&cle, "DELETE", &format!("{vues}/front_a"), "").0, 200);
    assert!(n.lire_etc(fichier).is_empty());
}

#[test]
fn les_fichiers_d_une_app_se_lisent_sans_session() {
    let n = Noeud::preparer(
        "statique",
        &[
            ("apps/web/appserver/static/css/a.css", "a { color: red }"),
            ("apps/web/local/secret.conf", "x = 1\n"),
        ],
    )
    .demarrer();
    let lire = |chemin: &str| n.appel(n.port, "GET", chemin, "", "");
    for debut in ["", "/en-US"] {
        let (code, corps) = lire(&format!("{debut}/static/app/web/css/a.css"));
        assert_eq!((code, corps.as_str()), (200, "a { color: red }"));
    }
    for chemin in [
        "/static/app/web/absent.css",
        "/static/app/web/css",
        "/static/app/web/../../local/secret.conf",
        "/static/app/web/..%2F..%2Flocal%2Fsecret.conf",
        "/static/app/web%2F..%2Fweb/css/a.css",
        "/static/app/..%2Fweb/css/a.css",
    ] {
        assert_eq!(lire(chemin).0, 404, "{chemin}");
    }
}

#[test]
fn une_vue_se_partage_avec_ses_droits() {
    let n = Noeud::preparer("partage", &[]).demarrer();
    let admin = n.connecter("admin", SECRET);
    let compte = |nom: &str, role: &str| {
        let corps = format!("name={nom}&password={SECRET}&roles={role}");
        let users = "/services/authentication/users";
        assert_eq!(n.api(&admin, "POST", users, &corps).0, 201);
        n.connecter(nom, SECRET)
    };
    let (ana, bob, eve) = (
        compte("ana", "power"),
        compte("bob", "user"),
        compte("eve", "user"),
    );
    let xml = |t: &str| {
        format!(
            "eai%3Adata={}",
            encoder(&format!("<dashboard><label>{t}</label></dashboard>"))
        )
    };
    let vue = |c: &str| format!("/servicesNS/{c}/search/data/ui/views");
    let une = |c: &str| format!("{}/v", vue(c));
    let creer = |cle: &str, c: &str| {
        n.api(cle, "POST", &vue(c), &format!("name=v&{}", xml("un")))
            .0
    };
    let acl = |cle: &str, chemin: &str, corps: &str| {
        let (code, v) = n.api(cle, "POST", &format!("{chemin}/acl"), corps);
        (code, v["entry"][0]["acl"].clone())
    };
    assert_eq!(creer(&ana, "ana"), 201);
    let (_, v) = n.api(&ana, "GET", &une("ana"), "");
    let e = &v["entry"][0];
    assert_eq!(e["links"]["alternate"], une("ana"));
    assert_eq!(
        (&e["acl"]["sharing"], &e["acl"]["perms"]),
        (&json!("user"), &Value::Null)
    );
    assert_eq!(n.api(&bob, "GET", &une("bob"), "").0, 404);
    assert_eq!(n.api(&bob, "GET", &une("ana"), "").0, 403);

    // Shared: visible to all, modifiable by its owner and `power`.
    for (corps, attendu) in [
        ("sharing=app", 400),
        ("owner=ana&sharing=tous", 400),
        ("owner=bob&sharing=app", 403),
        ("owner=ana&sharing=app&perms.read=nul", 400),
        ("owner=ana&sharing=app&perms.read=a%5D%0A%5Bviews%5D", 400),
        ("owner=ana&sharing=user&perms.read=user", 400),
    ] {
        assert_eq!(acl(&ana, &une("ana"), corps).0, attendu, "{corps}");
    }
    let (code, d) = acl(&ana, &une("ana"), "owner=ana&sharing=app");
    assert_eq!(
        (code, &d["sharing"], &d["owner"]),
        (200, &json!("app"), &json!("ana"))
    );
    assert_eq!(
        d["perms"],
        json!({ "read": ["*"], "write": ["admin", "power"] })
    );
    assert!(n
        .lire_etc("users/ana/search/local/data/ui/views/v.xml")
        .is_empty());
    let meta = n.lire_etc("apps/search/metadata/local.meta");
    assert!(
        meta.contains("[views/v]") && meta.contains("owner = ana"),
        "{meta}"
    );
    let (_, v) = n.api(&bob, "GET", &une("bob"), "");
    let e = &v["entry"][0];
    assert_eq!(e["links"]["alternate"], une("nobody"));
    for droit in ["can_write", "can_share_app", "removable"] {
        assert_eq!(e["acl"][droit], json!(false), "{droit}");
    }
    let partagee = une("nobody");
    assert_eq!(n.api(&bob, "POST", &partagee, &xml("deux")).0, 403);
    assert_eq!(n.api(&bob, "DELETE", &partagee, "").0, 403);
    assert_eq!(acl(&bob, &partagee, "owner=ana&sharing=global").0, 403);
    assert_eq!(n.api(&ana, "POST", &partagee, &xml("deux")).0, 200);
    let label =
        |cle: &str| n.api(cle, "GET", &partagee, "").1["entry"][0]["content"]["label"].clone();
    assert_eq!(label(&bob), "deux");

    // Rights by role; the owner keeps theirs.
    let corps = "owner=ana&sharing=app&perms.read=power&perms.write=admin";
    let (_, d) = acl(&ana, &partagee, corps);
    assert_eq!(d["perms"], json!({ "read": ["power"], "write": ["admin"] }));
    assert_eq!(n.api(&eve, "GET", &partagee, "").0, 404);
    assert!(n.noms(&eve, "/servicesNS/-/-/data/ui/views").is_empty());
    assert_eq!(n.api(&ana, "POST", &partagee, &xml("trois")).0, 200);

    // Global: seen from another application.
    std::fs::create_dir_all(n.rep.join("etc/apps/autre/default")).unwrap();
    let ailleurs = "/servicesNS/bob/autre/data/ui/views";
    let corps = "owner=ana&sharing=app&perms.read=*";
    assert_eq!(acl(&ana, &partagee, corps).0, 200);
    assert!(n.noms(&bob, ailleurs).is_empty());
    assert_eq!(
        acl(&ana, &partagee, "owner=ana&sharing=global").1["sharing"],
        "global"
    );
    assert_eq!(n.noms(&bob, ailleurs), ["v"]);

    // A plain account does not share; private again, the view disappears.
    assert_eq!(creer(&eve, "eve"), 201);
    assert_eq!(acl(&eve, &une("eve"), "owner=eve&sharing=app").0, 403);
    assert_eq!(acl(&admin, &une("eve"), "owner=eve&sharing=app").0, 409);
    // Its rights wait for it for the next sharing.
    let corps = "owner=ana&sharing=app&perms.read=user&perms.write=";
    assert_eq!(acl(&ana, &partagee, corps).0, 200);
    let gardes = json!({ "read": ["user"], "write": [""] });
    let (_, d) = acl(&ana, &partagee, "owner=ana&sharing=user");
    assert_eq!((&d["sharing"], &d["perms"]), (&json!("user"), &gardes));
    let (_, d) = acl(&ana, &une("ana"), "owner=ana&sharing=app");
    assert_eq!((&d["sharing"], &d["perms"]), (&json!("app"), &gardes));
    let meta_privee = "users/ana/search/metadata/local.meta";
    assert!(!n.lire_etc(meta_privee).contains("views/v"));
    assert_eq!(acl(&ana, &partagee, "owner=ana&sharing=user").0, 200);
    assert!(n.lire_etc(meta_privee).contains("views/v"));
    assert_eq!(n.api(&bob, "GET", &partagee, "").0, 404);
    assert!(!n
        .lire_etc("apps/search/metadata/local.meta")
        .contains("views/v"));
    assert_eq!(acl(&admin, &une("eve"), "owner=eve&sharing=app").0, 200);
    assert_eq!(n.api(&eve, "DELETE", &partagee, "").0, 200);
    assert!(n
        .lire_etc("apps/search/local/data/ui/views/v.xml")
        .is_empty());
    assert!(!n
        .lire_etc("apps/search/metadata/local.meta")
        .contains("views/v"));
}

/// Listens on a free port and keeps what `servir` returns for each connection.
fn ecouter(
    servir: impl Fn(TcpStream) -> String + Send + 'static,
) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecoute.local_addr().unwrap().port();
    let recus = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let garde = recus.clone();
    std::thread::spawn(move || {
        for f in ecoute.incoming().flatten() {
            f.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let r = servir(f);
            garde.lock().unwrap().push(r);
        }
    });
    (port, recus)
}

fn faux_courrier(mut f: TcpStream) -> String {
    use std::io::BufRead;
    let (mut dit, mut donnees) = (String::new(), false);
    f.write_all(b"220 essai\r\n").unwrap();
    let lecture = std::io::BufReader::new(f.try_clone().unwrap());
    for l in lecture.lines().map_while(Result::ok) {
        dit += &format!("{l}\n");
        let r = match l.get(..4).unwrap_or(&l) {
            "." => "250 recu",
            _ if donnees => continue,
            "EHLO" => "250-essai\r\n250 AUTH PLAIN",
            "AUTH" => "235 bien",
            "DATA" => "354 allez",
            "QUIT" => break,
            _ => "250 bien",
        };
        donnees = l == "DATA";
        f.write_all(format!("{r}\r\n").as_bytes()).unwrap();
    }
    dit
}

fn faux_webhook(mut f: TcpStream) -> String {
    let (mut recu, mut o) = (Vec::new(), [0u8; 4096]);
    loop {
        let n = f.read(&mut o).unwrap_or(0);
        recu.extend(&o[..n]);
        let t = String::from_utf8_lossy(&recu);
        let corps = t.split_once("\r\n\r\n").map(|(_, c)| c.to_string());
        if n == 0 || corps.is_some_and(|c| serde_json::from_str::<Value>(&c).is_ok()) {
            break;
        }
    }
    let _ = f.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    String::from_utf8(recu).unwrap()
}

/// An alert program that stores its input, or its arguments, in `sortie`.
fn programme_d_alerte(n: &Noeud, chemin: &str, entree: bool) -> String {
    let (nom, texte) = match (cfg!(windows), entree) {
        (true, true) => ("bat", "@findstr \"^\" >> \"%SPLUNK_HOME%\\recus.txt\"\r\n@echo.>> \"%SPLUNK_HOME%\\recus.txt\"\r\n"),
        (true, false) => (
            "bat",
            "@echo %SPLUNK_ARG_1%;%~4;%~5> \"%SPLUNK_HOME%\\script.txt\"\r\n@if exist \"%~8\" echo fichier>> \"%SPLUNK_HOME%\\script.txt\"\r\n",
        ),
        (false, true) => ("sh", "#!/bin/sh\ncat >> \"$SPLUNK_HOME/recus.txt\"\necho >> \"$SPLUNK_HOME/recus.txt\"\n"),
        (false, false) => (
            "sh",
            "#!/bin/sh\necho \"$SPLUNK_ARG_1;$4;$5\" > \"$SPLUNK_HOME/script.txt\"\n[ -f \"$8\" ] && echo fichier >> \"$SPLUNK_HOME/script.txt\"\n",
        ),
    };
    let chemin = format!("{chemin}.{nom}");
    n.ecrire(&chemin, texte);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = n.rep.join("etc").join(&chemin);
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    chemin.rsplit('/').next().unwrap().to_string()
}

#[test]
fn les_alertes_se_declenchent_agissent_et_se_taisent() {
    let (smtp, messages) = ecouter(faux_courrier);
    let (http, appels) = ecouter(faux_webhook);
    let mut n = Noeud::preparer(
        "alertes",
        &[
            (
                "system/local/alert_actions.conf",
                &format!("[email]\nmailserver = 127.0.0.1:{smtp}\nauth_username = moi\nauth_password = cache\nallowedDomainList = exemple.test\nhostname = https://front.test\n"),
            ),
            (
                "apps/essai/default/alert_actions.conf",
                "[dire]\nis_custom = 1\npayload_format = json\nparam.ton = bas\nparam.quoi = rien\n",
            ),
        ],
    );
    let script = programme_d_alerte(&n, "apps/search/bin/scripts/noter", false);
    programme_d_alerte(&n, "apps/essai/bin/dire", true);
    let commun = "enableSched = 1\ncron_schedule = * * * * *\nsearch = | makeresults count=2 | streamstats count as n | eval host=\"h\".n\n";
    n.ecrire(
        "users/admin/search/local/savedsearches.conf",
        &format!(
            "[Courrier]\n{commun}counttype = number of hosts\nrelation = greater than\nquantity = 1\n\
             alert.suppress = 1\nalert.suppress.period = 1h\nalert.severity = 5\n\
             action.email = 1\naction.email.to = zoe@exemple.test, x@ailleurs.test\n\
             action.email.subject = $name$ : $result.host$ sur $job.resultCount$\n\
             action.email.sendresults = 1\naction.email.inline = 1\naction.email.sendcsv = 1\n\
             [Suites]\n{commun}counttype = custom\nalert_condition = where n>1\nalert.track = 1\n\
             action.summary_index = 1\naction.summary_index.region = eu\n\
             action.lookup = 1\naction.lookup.filename = suites.csv\n\
             action.logevent = 1\naction.logevent.param.event = vu $result.n$ par $name$\n\
             action.webhook = 1\naction.webhook.param.url = http://127.0.0.1:{http}/a\n\
             action.script = 1\naction.script.filename = {script}\n\
             [Une par une]\n{commun}alert.digest_mode = 0\nalert.track = 1\naction.dire = 1\naction.dire.param.quoi = $result.host$\n\
             [Muette]\n{commun}counttype = custom\nalert_condition = where n>5\nalert.track = 1\n"
        ),
    );
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    let base = "/servicesNS/admin/search";
    let tirees = |cle: &str, nom: &str| {
        let r = n.api(cle, "GET", &format!("{base}/alerts/fired_alerts/{nom}"), "");
        r.1["entry"].as_array().map_or(0, Vec::len)
    };
    // The trace of the action follows its end.
    let faites =
        "search index=_audit action=alert_action info=succeeded \"X\" | dedup alert_action";
    let faites = |nom: &str| n.compter(&cle, &faites.replace("X", nom));
    assert!(
        attendre(40, || faites("Suites") == 5
            && faites("Courrier") == 1
            && faites("Une par une") == 1),
        "{}",
        std::fs::read_to_string(n.rep.join("journal.txt")).unwrap()
    );

    // Mail: the password is encrypted in place, the address of another domain is
    // removed, the results are in the body and attached.
    assert!(!n
        .lire_etc("system/local/alert_actions.conf")
        .contains("cache"));
    let m = messages.lock().unwrap()[0].clone();
    assert!(m.contains("AUTH PLAIN") && m.contains("RCPT TO:<zoe@exemple.test>"));
    assert!(!m.contains("ailleurs.test"), "{m}");
    assert!(m.contains("Subject: Courrier : h1 sur 2"), "{m}");
    assert!(m.contains("filename=\"Courrier-2"), "{m}");
    let (_, v) = n.api(
        &cle,
        "GET",
        &format!("{base}/alerts/fired_alerts/Courrier"),
        "",
    );
    let c = &v["entry"][0]["content"];
    assert_eq!(
        (&c["severity"], &c["actions"], &c["digest_mode"]),
        (&json!(5), &json!("email"), &json!(true))
    );
    // The results remain available as long as the message.
    let sid = c["sid"].as_str().unwrap();
    let (_, v) = n.api(&cle, "GET", &format!("/services/search/jobs/{sid}"), "");
    assert_eq!(v["entry"][0]["content"]["ttl"], 86_400);

    let l = n.chercher(&cle, "search index=summary region=eu search_name=Suites | stats dc(n) as n values(source) as source values(sourcetype) as st");
    assert_eq!(l, [json!({ "n": "2", "source": "Suites", "st": "stash" })]);
    assert_eq!(
        n.compter(&cle, "| inputlookup suites.csv | search host=h*"),
        2
    );
    let l = n.chercher(
        &cle,
        "search index=main source=\"alert:Suites\" | head 1 | table _raw",
    );
    assert_eq!(l, [json!({ "_raw": "vu 1 par Suites" })]);
    let appel = appels.lock().unwrap()[0].clone();
    let (tete, corps) = appel.split_once("\r\n\r\n").unwrap();
    let corps = json_de(corps);
    assert!(tete.starts_with("POST /a HTTP/1.1"));
    assert_eq!(
        (&corps["search_name"], &corps["result"]["host"]),
        (&json!("Suites"), &json!("h1"))
    );
    let note = std::fs::read_to_string(n.rep.join("script.txt")).unwrap();
    assert!(
        note.starts_with("2;Suites;The custom condition was met: where n"),
        "{note}"
    );
    assert!(note.contains("fichier"), "{note}");

    // One action per result, with the settings of the application.
    let recus = std::fs::read_to_string(n.rep.join("recus.txt")).unwrap();
    let recus = recus.lines().filter(|l| !l.trim().is_empty());
    let recus: Vec<Value> = recus.map(json_de).collect();
    let mut dits: Vec<&str> = recus
        .iter()
        .filter_map(|r| r["configuration"]["quoi"].as_str())
        .collect();
    dits.sort_unstable();
    dits.dedup();
    assert_eq!(dits, ["h1", "h2"]);
    let r = &recus[0];
    assert_eq!(
        (&r["configuration"]["ton"], &r["owner"]),
        (&json!("bas"), &json!("admin"))
    );
    // The session given to the program is closed when it ends.
    let session = r["session_key"].as_str().unwrap();
    assert_eq!(n.api(session, "GET", "/services/server/info", "").0, 401);
    assert_eq!(tirees(&cle, "Muette"), 0);

    // A restart replays the minute: the silenced alert no longer writes.
    let suites = tirees(&cle, "Suites");
    n.arreter();
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    let compter = |nom: &str| {
        let r = n.api(
            &cle,
            "GET",
            &format!("{base}/alerts/fired_alerts/{nom}"),
            "",
        );
        r.1["entry"].as_array().map_or(0, Vec::len)
    };
    assert!(attendre(40, || compter("Suites") > suites));
    assert_eq!(
        (compter("Courrier"), messages.lock().unwrap().len()),
        (1, 1)
    );
    let silence = format!("{base}/saved/searches/Courrier/suppress");
    let etat = |v: &Value| v["entry"][0]["content"]["suppressed"].clone();
    let (_, v) = n.api(&cle, "GET", &silence, "");
    assert_eq!(etat(&v), true, "{v}");
    let lever = format!("{base}/saved/searches/Courrier/acknowledge");
    assert_eq!(n.api(&cle, "POST", &lever, "").0, 200);
    assert_eq!(etat(&n.api(&cle, "GET", &silence, "").1), false);

    let (_, v) = n.api(&cle, "GET", "/services/alerts/alert_actions", "");
    let l = v["entry"].as_array().unwrap();
    let une = |nom: &str| &l.iter().find(|e| e["name"] == nom).unwrap()["content"];
    assert_eq!(une("email")["auth_password"], "********");
    assert_eq!(une("dire")["param.ton"], "bas");
}

#[test]
fn les_connaissances_sont_lues_et_appliquees() {
    let modele = r#"{"objects":[{"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=main"}],"fields":[{"fieldName":"code"}]}]}"#;
    let app = |f: &str| format!("apps/web/default/{f}");
    let n = Noeud::preparer(
        "connaissances",
        &[
            (
                &app("tags.conf"),
                "[host=web-01]\nprod = enabled\n[eventtype=panne]\ngrave = enabled\n",
            ),
            (
                &app("eventtypes.conf"),
                "[panne]\nsearch = code=500\npriority = 2\n",
            ),
            (&app("data/models/Web.json"), modele),
            ("apps/web/lookups/codes.csv", "code,sens\n500,erreur\n"),
        ],
    )
    .demarrer();
    n.collecter(
        "/services/collector",
        "{\"event\":\"code=500\",\"host\":\"web-01\"}{\"event\":\"code=200\",\"host\":\"db\"}",
    );
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, "search index=main") == 2));
    assert_eq!(n.noms(&cle, "/services/search/tags"), ["grave", "prod"]);
    assert_eq!(n.noms(&cle, "/services/search/tags/prod"), ["host::web-01"]);
    assert_eq!(
        n.noms(&cle, "/services/search/fields/host/tags"),
        ["web-01::prod"]
    );
    let (_, v) = n.api(&cle, "GET", "/services/saved/eventtypes/panne", "");
    assert_eq!(v["entry"][0]["content"]["tags"], json!(["grave"]));
    let (_, v) = n.api(&cle, "GET", "/services/datamodel/model/Web", "");
    let description = v["entry"][0]["content"]["description"].as_str().unwrap();
    assert_eq!(json_de(description)["modelName"], "Web");
    assert_eq!(
        n.noms(&cle, "/services/data/lookup-table-files"),
        ["codes.csv"]
    );

    for q in [
        "search tag=grave | lookup codes.csv code | table sens",
        "| from datamodel:Web.Acces | search code=500 | eval sens=\"erreur\" | table sens",
    ] {
        assert_eq!(n.chercher(&cle, q), [json!({ "sens": "erreur" })], "{q}");
    }
    let q = "| tstats count from datamodel=Web by Acces.code";
    assert_eq!(n.compter(&cle, q), 2);
}

#[test]
fn un_data_model_accelere_se_resume() {
    let modele = r#"{"objects":[{"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=main"}],"fields":[{"fieldName":"code"}]}]}"#;
    let mut n = Noeud::preparer(
        "resumes",
        &[
            ("apps/web/default/data/models/Web.json", modele),
            (
                "apps/web/default/datamodels.conf",
                "[Web]\nacceleration = true\n",
            ),
            (
                "system/local/authorize.conf",
                "[role_ailleurs]\nsearch = enabled\nsrchIndexesAllowed = autre\n",
            ),
        ],
    )
    .demarrer();
    let corps: String = (0..50)
        .map(|i| format!("{{\"event\":\"code={}\"}}", i % 2))
        .collect();
    n.collecter("/services/collector", &corps);
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, "search index=main") == 50));
    let etat = "/services/admin/summarization/tstats:DM_web_Web";
    let lire = |n: &Noeud, cle: &str| {
        let (_, v) = n.api(cle, "GET", etat, "");
        v["entry"][0]["content"].clone()
    };
    assert_eq!(lire(&n, &cle)["summary.complete"], 0.0);
    let seuls = "| tstats summariesonly=t count from datamodel=Web where Acces.code=1";
    assert_eq!(n.chercher(&cle, seuls), [json!({ "count": "0" })]);

    // A closed bucket is summarized entirely, right from startup.
    n.api(
        &cle,
        "POST",
        "/services/data/indexes/main/roll-hot-buckets",
        "",
    );
    n.arreter();
    n.relancer();
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || lire(&n, &cle)["summary.complete"] == 1.0));
    let e = lire(&n, &cle);
    assert_eq!(e["summary.buckets"], 1);
    assert!(e["summary.size"].as_u64().unwrap() > 0);
    assert_eq!(e["summary.last_error"], "");
    assert_eq!(n.chercher(&cle, seuls), [json!({ "count": "25" })]);

    // A summary does not show an index forbidden to the role.
    let corps = format!("name=bob&password={SECRET}&roles=ailleurs");
    let users = "/services/authentication/users";
    assert_eq!(n.api(&cle, "POST", users, &corps).0, 201);
    let bob = n.connecter("bob", SECRET);
    for q in [seuls, "| tstats count from datamodel=Web"] {
        assert_eq!(n.chercher(&bob, q), [json!({ "count": "0" })]);
    }
}

#[test]
fn les_indexeurs_tiennent_les_resumes_d_un_search_head() {
    let secret = (
        "system/local/server.conf",
        "[general]\npass4SymmKey = secret\n",
    );
    let mut a = Noeud::preparer("resumes-a", &[secret]).demarrer();
    let b = Noeud::preparer("resumes-b", &[secret]).demarrer();
    for (n, combien) in [(&a, 30), (&b, 20)] {
        let corps: String = (0..combien)
            .map(|i| format!("{{\"event\":\"code={} u=u{i}\"}}", i % 2))
            .collect();
        n.collecter("/services/collector", &corps);
        let cle = n.connecter("admin", SECRET);
        assert!(attendre(20, || n.compter(&cle, "search index=main") == combien));
        let rouler = "/services/data/indexes/main/roll-hot-buckets";
        assert_eq!(n.api(&cle, "POST", rouler, "").0, 200);
    }
    let modele = r#"{"objects":[{"objectName":"Acces","parentName":"BaseEvent","constraints":[{"search":"index=main"}],"fields":[{"fieldName":"code"},{"fieldName":"u"}]}]}"#;
    let pairs = format!(
        "[distributedSearch]\nservers = http://127.0.0.1:{}, http://127.0.0.1:{}\n",
        a.port, b.port
    );
    // Only the search head knows the model.
    let tete = Noeud::preparer(
        "resumes-tete",
        &[
            secret,
            ("system/local/distsearch.conf", &pairs),
            ("apps/web/default/data/models/Web.json", modele),
            (
                "apps/web/default/datamodels.conf",
                "[Web]\nacceleration = true\n",
            ),
            (
                "system/local/authorize.conf",
                "[role_ailleurs]\nsearch = enabled\nsrchIndexesAllowed = autre\n",
            ),
        ],
    )
    .demarrer();
    let cle = tete.connecter("admin", SECRET);
    let etat = || {
        let chemin = "/services/admin/summarization/tstats:DM_web_Web";
        let (_, v) = tete.api(&cle, "GET", chemin, "");
        v["entry"][0]["content"].clone()
    };
    assert!(
        attendre(40, || etat()["summary.complete"] == 1.0),
        "{}",
        etat()
    );
    assert_eq!(etat()["summary.buckets"], 2);
    let seuls = "| tstats summariesonly=t count from datamodel=Web by Acces.code";
    let attendu = [
        json!({ "Acces.code": "0", "count": "25" }),
        json!({ "Acces.code": "1", "count": "25" }),
    ];
    assert_eq!(tete.chercher(&cle, seuls), attendu);

    // What arrives afterwards is read, and nothing counts twice.
    a.collecter("/services/collector", "{\"event\":\"code=1 u=neuf\"}");
    let tous = "| tstats count dc(Acces.u) as u from datamodel=Web where Acces.code=1";
    let total = [json!({ "count": "26", "u": "16" })];
    assert!(
        attendre(20, || tete.chercher(&cle, tous) == total),
        "{:?}",
        tete.chercher(&cle, tous)
    );
    assert_eq!(tete.chercher(&cle, seuls), attendu);

    // A summary does not show an index forbidden to the role.
    let corps = format!("name=bob&password={SECRET}&roles=ailleurs");
    let users = "/services/authentication/users";
    assert_eq!(tete.api(&cle, "POST", users, &corps).0, 201);
    let bob = tete.connecter("bob", SECRET);
    assert!(tete.chercher(&bob, seuls).is_empty());

    // Without the secret, an indexer neither returns nor takes anything.
    let guid = "/services/streams/bundle/G/none";
    for (methode, route, corps) in [
        ("POST", "/services/streams/summaries/extent", "[]"),
        ("POST", guid, "null"),
        ("PUT", guid, "x"),
    ] {
        assert_eq!(b.appel(b.port, methode, route, "faux", corps).0, 401);
    }

    // An indexer keeps its summaries and instructions; silent, it is reported.
    a.arreter();
    let erreur = etat()["summary.last_error"].as_str().unwrap().to_string();
    assert!(erreur.contains("Unable to reach the indexer"), "{erreur}");
    a.relancer();
    assert!(attendre(20, || tete.chercher(&cle, seuls) == attendu));

    // A model no longer accelerated loses its summaries everywhere.
    let acl = "/servicesNS/nobody/web/datamodel/model/Web";
    let arreter = "acceleration=%7B%22enabled%22%3Afalse%7D";
    assert_eq!(tete.api(&cle, "POST", acl, arreter).0, 200);
    let present = |nom: &str| {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-integration");
        let mut pile = vec![d.join(nom)];
        while let Some(d) = pile.pop() {
            for f in std::fs::read_dir(d).into_iter().flatten().flatten() {
                if f.file_name().to_string_lossy().starts_with("resume.") {
                    return true;
                }
                if f.path().is_dir() {
                    pile.push(f.path());
                }
            }
        }
        false
    };
    assert!(present("resumes-b"));
    assert!(attendre(70, || !present("resumes-a") && !present("resumes-b")));
}

#[test]
fn un_data_model_se_cree_et_se_change_par_l_api() {
    let livre = r#"{"displayName":"Livre","objects":[]}"#;
    let fichiers = [("apps/web/default/data/models/Livre.json", livre)];
    let n = Noeud::preparer("modeles", &fichiers).demarrer();
    n.collecter(
        "/services/collector",
        "{\"event\":\"code=500\"}{\"event\":\"code=200\"}",
    );
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, "search index=main") == 2));
    let base = "/servicesNS/nobody/search/datamodel/model";
    let decrire = |contrainte: &str| {
        json!({"displayName": "Accès", "objects": [
            {"objectName": "Acces", "parentName": "BaseEvent",
             "constraints": [{"search": contrainte}], "fields": [{"fieldName": "code"}]}]})
        .to_string()
        .bytes()
        .map(|o| format!("%{o:02X}"))
        .collect::<String>()
    };
    let corps = |c: &str| format!("name=Web&description={}", decrire(c));

    // The front reads the kind of fields there.
    let jobs = "/services/search/jobs";
    let corps_job = "search=search%20index%3Dmain&exec_mode=blocking";
    let (_, v) = n.api(&cle, "POST", jobs, corps_job);
    let sid = v["sid"].as_str().unwrap();
    let (_, v) = n.api(&cle, "GET", &format!("{jobs}/{sid}/summary"), "");
    assert_eq!(v["fields"]["code"]["numeric_count"], 2);
    assert_eq!(v["fields"]["host"]["numeric_count"], 0);

    // A verification writes nothing.
    let essai = format!("{}&provisional=true", corps("index=main"));
    assert_eq!(n.api(&cle, "POST", base, &essai).0, 201);
    assert_eq!(n.noms(&cle, base), ["Livre"]);
    for (corps, texte) in [
        (corps("index=main | head 1"), "cannot contain pipes"),
        ("name=Web".into(), "description"),
        ("name=Web&description=%7B".into(), "valid json"),
        (corps("index=main").replace("Web", "a%20b"), "Invalid name"),
    ] {
        let (code, v) = n.api(&cle, "POST", base, &corps);
        assert_eq!(code, 400);
        assert!(v.to_string().contains(texte), "{v}");
    }
    let prive = "/servicesNS/admin/search/datamodel/model";
    assert_eq!(n.api(&cle, "POST", prive, &corps("index=main")).0, 400);

    let (code, v) = n.api(&cle, "POST", base, &corps("index=main"));
    assert_eq!(code, 201);
    let acl = &v["entry"][0]["acl"];
    assert_eq!(
        (&acl["removable"], &acl["app"]),
        (&json!(true), &json!("search"))
    );
    assert_eq!(n.api(&cle, "POST", base, &corps("index=main")).0, 409);
    let q = "| tstats count from datamodel=Web";
    assert_eq!(n.chercher(&cle, q), [json!({ "count": "2" })]);

    // Without restarting, and without touching the other setting.
    let un = format!("{base}/Web");
    let accel = "acceleration=%7B%22enabled%22%3Atrue%2C%22earliest_time%22%3A%22-1mon%22%7D";
    assert_eq!(n.api(&cle, "POST", &un, accel).0, 200);
    let corps = format!("description={}", decrire("index=main code=500"));
    let (_, v) = n.api(&cle, "POST", &un, &corps);
    let c = &v["entry"][0]["content"];
    let lu = json_de(c["acceleration"].as_str().unwrap());
    assert_eq!(lu, json!({ "enabled": true, "earliest_time": "-1mon" }));
    assert_eq!(
        json_de(c["description"].as_str().unwrap())["displayName"],
        "Accès"
    );
    assert_eq!(n.chercher(&cle, q), [json!({ "count": "1" })]);

    // A plain account reads, without changing anything.
    let users = "/services/authentication/users";
    let bob = "name=bob&password=motdepasse&roles=user";
    assert_eq!(n.api(&cle, "POST", users, bob).0, 201);
    let bob = n.connecter("bob", "motdepasse");
    assert_eq!(n.noms(&bob, base), ["Livre", "Web"]);
    assert_eq!(n.api(&bob, "POST", &un, accel).0, 403);
    assert_eq!(n.api(&bob, "DELETE", &un, "").0, 403);

    assert_eq!(n.api(&cle, "DELETE", &format!("{base}/Livre"), "").0, 400);
    assert_eq!(n.api(&cle, "DELETE", &un, "").0, 200);
    assert_eq!(n.noms(&cle, base), ["Livre"]);
    assert!(!n
        .lire_etc("apps/search/local/datamodels.conf")
        .contains("[Web]"));
}

/// The front sends a CSV through a search: encoded values, rows separated by `!`,
/// cells by `;`. A big table makes a big search.
#[test]
fn une_table_s_envoie_par_une_recherche() {
    let fichiers = [("apps/web/lookups/codes.csv", "code,sens\n500,erreur\n")];
    let n = Noeud::preparer("envoi", &fichiers).demarrer();
    let cle = n.connecter("admin", SECRET);
    let ecrire = |lignes: &str, table: &str| {
        let q = format!(
            "| makeresults | eval r=split(\"{lignes}\", \"!\") | mvexpand r | eval c=split(r, \";\") \
             | eval c0=urldecode(mvindex(c,0)), c1=urldecode(mvindex(c,1)) | table c0 c1 \
             | rename c0 AS \"id\", c1 AS \"nom client\" | outputlookup \"{table}\" | stats count"
        );
        n.chercher(&cle, &q)
    };
    let ligne = "007;x%2C %22y%22 %60m%60 %7C%0A%5Cn%24a%24%21%3B";
    assert_eq!(ecrire(ligne, "petite.csv"), [json!({ "count": "1" })]);
    assert_eq!(
        n.chercher(&cle, "| inputlookup petite.csv"),
        [json!({ "id": "007", "nom client": "x, \"y\" `m` |\n\\n$a$!;" })]
    );
    // More than 2 MB, the default limit of the HTTP server.
    let long = "v".repeat(120);
    let l: Vec<String> = (0..20_000).map(|i| format!("{i};{long}")).collect();
    assert_eq!(
        ecrire(&l.join("!"), "grande.csv"),
        [json!({ "count": "20000" })]
    );
    let q = "| inputlookup grande.csv | stats dc(id) AS n";
    assert_eq!(n.chercher(&cle, q), [json!({ "n": "20000" })]);

    let tables = "/services/data/lookup-table-files";
    let (_, v) = n.api(&cle, "GET", &format!("{tables}/codes.csv"), "");
    let e = &v["entry"][0];
    assert_eq!(e["acl"]["app"], "web");
    assert_eq!(e["acl"]["sharing"], "global");
    assert_eq!(e["acl"]["removable"], true);
    assert_eq!(e["content"]["size"], 21);
    assert_eq!(e["content"]["fields_array"], json!(["code", "sens"]));
    assert!(e["content"]["lastModifiedTime"].as_u64().unwrap() > 1_700_000_000);
    // A table keeps its application.
    ecrire("404;absent", "codes.csv");
    assert!(n.lire_etc("apps/web/lookups/codes.csv").contains("absent"));
    let retrait = "/servicesNS/nobody/web/data/lookup-table-files/codes.csv";
    assert_eq!(n.api(&cle, "DELETE", retrait, "").0, 200);
    assert_eq!(n.noms(&cle, tables), ["grande.csv", "petite.csv"]);
}

#[test]
fn le_premier_demarrage_cree_un_certificat() {
    let tls = [(
        "system/local/server.conf",
        "[general]\npass4SymmKey = secret\n[sslConfig]\nenableSplunkdSSL = true\n",
    )];
    let mut n = Noeud::preparer("tls", &tls);
    let inputs = n.lire_etc("system/local/inputs.conf");
    n.ecrire(
        "system/local/inputs.conf",
        &inputs.replace("enableSSL = 0", "enableSSL = 1"),
    );
    n.relancer();
    let autorite = n.lire_etc("auth/cacert.pem");
    let client = |hote: &str, port: u16| {
        HttpClient::from_url(&format!("https://{hote}:{port}"))
            .unwrap()
            .with_token(Some(JETON.into()))
    };
    // Without the authority, the certificate is refused.
    let e = client("localhost", n.hec).get("/services/collector/health");
    let e = format!("{:#}", e.unwrap_err()).to_lowercase();
    assert!(e.contains("certificat"), "{e}");
    for hote in ["localhost", "127.0.0.1"] {
        let c = client(hote, n.hec).with_ca_pem(autorite.as_bytes());
        let r = c.post_json("/services/collector", "{\"event\":\"x\"}");
        assert_eq!(r.unwrap().status, 200);
    }

    // A search head queries this node with the authority, or without verification.
    let pairs = format!(
        "[distributedSearch]\nservers = https://127.0.0.1:{}\n",
        n.port
    );
    for (nom, cle, attendu) in [
        ("tls-inconnu", "", 0),
        (
            "tls-autorite",
            "sslRootCAPath = $SPLUNK_HOME/etc/auth/autre.pem",
            2,
        ),
        ("tls-sans-controle", "sslVerifyServerCert = false", 2),
    ] {
        let conf = format!("[general]\npass4SymmKey = secret\n[sslConfig]\n{cle}\n");
        let tete = Noeud::preparer(
            nom,
            &[
                ("system/local/server.conf", &conf),
                ("system/local/distsearch.conf", &pairs),
                ("auth/autre.pem", &autorite),
            ],
        )
        .demarrer();
        let cle = tete.connecter("admin", SECRET);
        let compter = || tete.compter(&cle, "search index=main");
        assert!(
            attendre(20, || compter() == attendu),
            "{nom} : {}",
            compter()
        );
    }

    // The certificate stays the same at the next start.
    let avant = n.lire_etc("auth/server.pem");
    n.arreter();
    n.relancer();
    assert_eq!(n.lire_etc("auth/server.pem"), avant);
}

/// `code=... host=...` events of two indexes, into the collector of a node.
fn semer(n: &Noeud) {
    let ev = |index: &str, hote: &str, code: u16| {
        json!({ "index": index, "host": hote, "event": format!("code={code} h={hote}") })
            .to_string()
    };
    let corps = [
        ev("main", "a", 200),
        ev("main", "b", 500),
        ev("main", "c", 200),
        ev("secret", "a", 200),
    ];
    let (code, v) = n.collecter("/services/collector", &corps.concat());
    assert_eq!(code, 200, "{v}");
}

const INDEX_SECRET: (&str, &str) = (
    "system/local/indexes.conf",
    "[secret]\nhomePath = $SPLUNK_DB/secret/db\ncoldPath = $SPLUNK_DB/secret/colddb\nthawedPath = $SPLUNK_DB/secret/thaweddb\n",
);

#[test]
fn les_filtres_de_role_s_appliquent_partout() {
    let secret = (
        "system/local/server.conf",
        "[general]\npass4SymmKey = secret\n",
    );
    let indexeur = Noeud::preparer("filtre-indexeur", &[secret, INDEX_SECRET]).demarrer();
    semer(&indexeur);
    let pairs = format!(
        "[distributedSearch]\nservers = http://127.0.0.1:{}\n",
        indexeur.port
    );
    let base = "search = enabled\nsrchIndexesAllowed = *\nsrchIndexesDefault = main;secret\n";
    let roles = format!(
        "[role_a]\n{base}srchFilter = host=a\n[role_b]\n{base}srchFilter = host=b\n\
         [role_ab]\nimportRoles = a;b\n[role_ouvert]\n{base}srchFilter = *\n\
         [role_ok]\n{base}srchFilter = code=200\nsrchFilterSelecting = false\n\
         [role_sans]\n{base}srchIndexesDisallowed = sec*\n[role_casse]\n{base}srchFilter = (host=a\n"
    );
    let tete = Noeud::preparer(
        "filtre-tete",
        &[
            secret,
            INDEX_SECRET,
            ("system/local/distsearch.conf", &pairs),
            ("system/local/authorize.conf", &roles),
        ],
    )
    .demarrer();
    let admin = tete.connecter("admin", SECRET);
    assert!(attendre(20, || {
        tete.compter(&admin, "search index=main OR index=secret") == 4
    }));
    let compte = |nom: &str, roles: &str| {
        let corps = format!("name={nom}&password=motdepasse&{roles}");
        let (code, v) = tete.api(&admin, "POST", "/services/authentication/users", &corps);
        assert_eq!(code, 201, "{v}");
        tete.connecter(nom, "motdepasse")
    };
    let hotes = |cle: &str, q: &str| -> Vec<String> {
        let l = tete.chercher(cle, q);
        l.iter().map(|x| x["h"].as_str().unwrap().into()).collect()
    };
    let q = "search index=* | stats count by h | table h";
    for (nom, roles, attendu) in [
        ("ua", "roles=a", &["a"][..]),
        ("uab", "roles=a&roles=b", &["a", "b"]),
        ("uh", "roles=ab", &["a", "b"]),
        ("uo", "roles=a&roles=ouvert", &["a", "b", "c"]),
        ("ue", "roles=a&roles=b&roles=ok", &["a"]),
    ] {
        let cle = compte(nom, roles);
        assert_eq!(hotes(&cle, q), attendu, "{nom}");
        // Neither a subsearch, nor tstats, nor an OR escapes it.
        for q in [
            "| makeresults | append [search index=* | table h] | where isnotnull(h) | dedup h | sort h | table h",
            "| tstats count where index=* by host | rename host as h | table h",
            "search index=* OR host=c | dedup h | sort h | table h",
        ] {
            assert_eq!(hotes(&cle, q), attendu, "{nom} : {q}");
        }
    }
    let sans = compte("us", "roles=sans&roles=a");
    let q = "search index=* | stats count by index | table index";
    assert_eq!(tete.chercher(&sans, q), [json!({ "index": "main" })]);
    assert_eq!(tete.compter(&sans, "search index=secret"), 0);
    let l = tete.chercher(
        &sans,
        "| dbinspect index=* index=secret | stats count by index",
    );
    assert_eq!(l, [json!({ "index": "main", "count": "1" })]);
    let visibles = tete.noms(&sans, "/services/data/indexes");
    assert!(!visibles.contains(&"secret".into()), "{visibles:?}");
    // An unreadable filter closes access.
    let casse = compte("uc", "roles=casse");
    let corps = "exec_mode=oneshot&search=search%20index%3D*";
    assert_eq!(
        tete.api(&casse, "POST", "/services/search/jobs", corps).0,
        400
    );

    let (_, v) = tete.api(&admin, "GET", "/services/authorization/roles/ab", "");
    let c = &v["entry"][0]["content"];
    assert_eq!(c["srchFilter"], "");
    assert_eq!(c["imported_srchFilter"], "host=a OR host=b");
}

#[test]
fn les_roles_et_les_limites_des_index_se_reglent_par_l_api() {
    let mut n = Noeud::preparer("administration", &[]).demarrer();
    let admin = n.connecter("admin", SECRET);
    let (roles, users) = (
        "/services/authorization/roles",
        "/services/authentication/users",
    );
    let dit = |v: &Value| v["messages"][0]["text"].as_str().unwrap().to_string();
    let creer =
        "name=compta&imported_roles=&capabilities=schedule_search&capabilities=indexes_edit\
                 &srchIndexesAllowed=main&srchIndexesAllowed=ventes&srchFilter=host%3Da";
    let (code, v) = n.api(&admin, "POST", roles, creer);
    assert_eq!(code, 201, "{v}");
    let c = &v["entry"][0]["content"];
    assert_eq!(
        c["capabilities"],
        json!(["indexes_edit", "schedule_search"])
    );
    assert_eq!(c["srchIndexesAllowed"], json!(["main", "ventes"]));
    for (chemin, corps, code, raison) in [
        ("", creer, 409, "already exists"),
        ("", "name=A%20b", 400, "Invalid role name"),
        ("", "name=x&imported_roles=non", 400, "Role=non"),
        ("", "name=x&capabilities=voler", 400, "'voler'"),
        ("", "name=x&srchFilter=(a", 400, "srchFilter"),
        ("", "name=x&srchFilter=a)%20OR%20(b", 400, "srchFilter"),
        ("", "name=x&srchFilter=earliest%3D0", 400, "time operators"),
        ("", "name=x&srchJobsQuota=3", 400, "not supported"),
        ("/user", "imported_roles=power", 400, "cannot inherit"),
        ("/admin", "capabilities=search", 400, "no account"),
        ("/nul", "srchFilter=", 404, "nul"),
    ] {
        let (x, v) = n.api(&admin, "POST", &format!("{roles}{chemin}"), corps);
        assert_eq!(x, code, "{chemin} {corps} : {v}");
        assert!(dit(&v).contains(raison), "{v}");
    }
    let (code, v) = n.api(&admin, "POST", &format!("{users}/admin"), "roles=user");
    assert!(code == 400 && dit(&v).contains("no account"), "{v}");

    // A change applies to the open sessions.
    let corps = "name=eve&password=motdepasse&roles=compta";
    assert_eq!(n.api(&admin, "POST", users, corps).0, 201);
    let eve = n.connecter("eve", "motdepasse");
    let index = "/services/data/indexes";
    let corps = "name=ventes&frozenTimePeriodInSecs=86400&maxTotalDataSizeMB=10";
    let (code, v) = n.api(&eve, "POST", index, corps);
    assert_eq!(code, 201, "{v}");
    let limites = |v: &Value| {
        let c = &v["entry"][0]["content"];
        json!([c["frozenTimePeriodInSecs"], c["maxTotalDataSizeMB"]])
    };
    assert_eq!(limites(&v), json!([86400, 10]));
    assert_eq!(n.api(&eve, "POST", roles, "name=x").0, 403);
    let un = format!("{roles}/compta");
    let (code, v) = n.api(&admin, "POST", &un, "capabilities=&srchIndexesAllowed=main");
    assert_eq!(code, 200, "{v}");
    let ventes = format!("{index}/ventes");
    assert_eq!(n.api(&eve, "POST", &ventes, "maxTotalDataSizeMB=1").0, 403);
    assert!(!n.noms(&eve, index).contains(&"ventes".into()));

    for faux in [
        "frozenTimePeriodInSecs=0",
        "maxTotalDataSizeMB=x",
        "homePath=x",
        "coldPath.maxDataSizeMB=-1",
        "coldToFrozenScript=a.sh",
        "coldToFrozenDir=gel",
        "coldToFrozenDir=volume:v/gel",
        "coldToFrozenDir=%24SPLUNK_DB/../gel",
        "coldToFrozenDir=%24SPLUNK_DB/main/db/gel",
        "coldToFrozenDir=%24SPLUNK_HOME/etc/gel",
    ] {
        assert_eq!(n.api(&admin, "POST", &ventes, faux).0, 400, "{faux}");
    }
    // Freezing to an archive, then without an archive.
    let gel = "coldToFrozenDir=%24SPLUNK_HOME/gel/%24_index_name";
    let (code, v) = n.api(&admin, "POST", &ventes, gel);
    assert_eq!(code, 200, "{v}");
    let archive = |v: &Value| v["entry"][0]["content"]["coldToFrozenDir"].clone();
    let dossier = PathBuf::from(archive(&v).as_str().unwrap());
    assert!(dossier.is_dir() && dossier.ends_with("ventes"), "{v}");
    let main = format!("{index}/main");
    assert_eq!(n.api(&admin, "POST", &main, gel).0, 200);
    let (code, v) = n.api(&admin, "POST", &main, "coldToFrozenDir=");
    assert_eq!((code, archive(&v)), (200, json!("")));
    let corps = "homePath.maxDataSizeMB=5&coldPath.maxDataSizeMB=0";
    let (code, v) = n.api(&admin, "POST", &ventes, corps);
    let c = &v["entry"][0]["content"];
    assert_eq!(
        (
            code,
            &c["homePath.maxDataSizeMB"],
            &c["coldPath.maxDataSizeMB"]
        ),
        (200, &json!(5), &json!(0))
    );
    let corps = "frozenTimePeriodInSecs=172800";
    let (_, v) = n.api(&admin, "POST", &ventes, corps);
    assert_eq!(limites(&v), json!([172800, 10]));
    assert_eq!(n.api(&admin, "POST", &main, corps).0, 200);
    let (_, v) = n.api(&admin, "GET", &ventes, "");
    assert_eq!(v["entry"][0]["acl"]["removable"], true);
    let disques = "/services/server/status/partitions-space";
    let (code, v) = n.api(&admin, "GET", disques, "");
    let libre = v["entry"][0]["content"]["free"]
        .as_str()
        .unwrap()
        .parse::<f64>();
    assert!(code == 200 && libre.unwrap() > 0.0, "{v}");
    assert_eq!(n.api(&eve, "GET", disques, "").0, 403);

    // Dashboard scripts: everyone reads the authorization, an administrator gives it.
    let conf = "/servicesNS/nobody/system/configs/conf-app";
    let oui = "name=urbex%3Anmon&dashboard_scripts=1";
    assert_eq!(n.api(&eve, "POST", conf, oui).0, 403);
    assert_eq!(n.noms(&eve, conf), [""; 0]);
    for faux in [
        "name=ui&dashboard_scripts=1",
        "name=urbex%3A..&dashboard_scripts=1",
        "name=urbex%3Aa&x=1",
    ] {
        assert_eq!(n.api(&admin, "POST", conf, faux).0, 400, "{faux}");
    }
    assert_eq!(n.api(&admin, "POST", conf, oui).0, 200);
    let (_, v) = n.api(&eve, "GET", conf, "");
    let e = &v["entry"][0];
    assert_eq!(
        json!([
            e["name"],
            e["acl"]["app"],
            e["content"]["dashboard_scripts"]
        ]),
        json!(["urbex:nmon", "system", "1"])
    );
    let un_script = format!("{conf}/urbex%3Anmon");
    assert_eq!(n.api(&eve, "DELETE", &un_script, "").0, 403);
    assert_eq!(n.api(&admin, "DELETE", &un_script, "").0, 200);
    assert_eq!(n.api(&admin, "DELETE", &un_script, "").0, 404);

    // A shipped role, or one in use, stays.
    for (nom, raison) in [
        ("compta", "'eve'"),
        ("user", "inherited"),
        ("db_connect_admin", "comes with"),
    ] {
        let (code, v) = n.api(&admin, "DELETE", &format!("{roles}/{nom}"), "");
        assert!(code == 400 && dit(&v).contains(raison), "{v}");
    }
    n.arreter();
    n.relancer();
    let admin = n.connecter("admin", SECRET);
    for (nom, attendu) in [
        ("ventes", json!([172800, 10])),
        ("main", json!([172800, 500000])),
    ] {
        let (_, v) = n.api(&admin, "GET", &format!("{index}/{nom}"), "");
        assert_eq!(limites(&v), attendu, "{nom}");
        assert_eq!(archive(&v) == json!(dossier), nom == "ventes", "{v}");
    }
    let (_, v) = n.api(&admin, "GET", &un, "");
    let c = &v["entry"][0]["content"];
    assert_eq!(
        (&c["capabilities"], &c["srchFilter"]),
        (&json!([]), &json!("host=a"))
    );
    assert_eq!(n.api(&admin, "DELETE", &format!("{users}/eve"), "").0, 200);
    assert_eq!(n.api(&admin, "DELETE", &un, "").0, 200);
    assert_eq!(n.api(&admin, "GET", &un, "").0, 404);
}

#[test]
fn macros_et_recherches_sauvegardees_se_reutilisent() {
    let n = Noeud::preparer("macros", &[INDEX_SECRET]).demarrer();
    semer(&n);
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, "search index=main") == 3));
    let creer = |cle: &str, chemin: &str, params: &[(&str, &str)]| {
        let l = params.iter().map(|(k, v)| format!("{k}={}", encoder(v)));
        n.api(cle, "POST", chemin, &l.collect::<Vec<_>>().join("&"))
    };

    // A macro is created through the API and serves at once, for its account only.
    let chemin = "/servicesNS/admin/search/admin/macros";
    let m = [
        ("name", "code(1)"),
        ("args", "c"),
        ("definition", "index=main code=$c$"),
    ];
    assert_eq!(creer(&cle, chemin, &m).0, 201);
    assert_eq!(creer(&cle, chemin, &m).0, 409);
    let (code, v) = creer(
        &cle,
        chemin,
        &[("name", "x(2)"), ("args", "a"), ("definition", "x")],
    );
    assert_eq!(code, 400);
    assert_eq!(v["messages"][0]["text"], "Number of arguments provided (1) does not match with the number implied by the macro name (2)");
    assert_eq!(n.compter(&cle, "search `code(200)`"), 2);
    let (_, v) = n.api(&cle, "GET", "/services/data/macros/code%281%29", "");
    assert_eq!(v["entry"][0]["content"]["args"], "c");
    let users = "/services/authentication/users";
    let bob = [
        ("name", "bob"),
        ("password", "motdepasse"),
        ("roles", "user"),
    ];
    assert_eq!(creer(&cle, users, &bob).0, 201);
    let bob = n.connecter("bob", "motdepasse");
    let corps = "exec_mode=oneshot&search=search%20%60code%28200%29%60";
    let (code, v) = n.api(&bob, "POST", "/services/search/jobs", corps);
    assert_eq!(code, 400);
    let t = v["messages"][0]["text"].as_str().unwrap();
    assert!(t.contains("macro 'code' that cannot be found"), "{t}");

    // savedsearch: variables, own time range, rest of the pipeline.
    let sauvees = "/services/saved/searches";
    let r = [
        ("name", "par code"),
        ("search", "`code($n$)` | stats count by host"),
    ];
    assert_eq!(creer(&cle, sauvees, &r).0, 201);
    let q = "| savedsearch \"par code\" n=200 | sort host | table host";
    assert_eq!(
        n.chercher(&cle, q),
        [json!({ "host": "a" }), json!({ "host": "c" })]
    );
    let r = [
        ("name", "jadis"),
        ("search", "index=main | stats count"),
        ("dispatch.earliest_time", "1"),
        ("dispatch.latest_time", "2"),
    ];
    assert_eq!(creer(&cle, sauvees, &r).0, 201);
    assert_eq!(
        n.chercher(&cle, "| savedsearch jadis"),
        [json!({ "count": "0" })]
    );
    let refus = |cle: &str, q: &str| {
        let corps = format!("exec_mode=oneshot&search={}", encoder(q));
        let (code, v) = n.api(cle, "POST", "/services/search/jobs", &corps);
        assert_eq!(code, 400, "{q}");
        v["messages"][0]["text"].as_str().unwrap().to_string()
    };
    let t = refus(&cle, "| savedsearch \"par code\"");
    assert!(
        t.ends_with(
            "Error while replacing variable name='n'. Could not find variable in the argument map."
        ),
        "{t}"
    );

    // loadjob reads a job again, one's own only.
    let corps = "exec_mode=blocking&search=search%20index%3Dmain%20%7C%20stats%20count%20by%20host";
    let (_, v) = n.api(&cle, "POST", "/services/search/jobs", corps);
    let sid = v["sid"].as_str().unwrap();
    assert_eq!(
        n.compter(&cle, &format!("| loadjob {sid} | where host!=\"b\"")),
        2
    );
    let t = refus(&bob, &format!("| loadjob {sid}"));
    assert!(t.ends_with(&format!("Cannot find job_id '{sid}'.")), "{t}");
    let t = refus(&cle, &format!("| loadjob {sid} events=true"));
    assert!(t.contains("There are no events in the artifacts"), "{t}");

    // rest reads the API with the rights of the account.
    let q = "| rest /services/data/indexes count=0 | search title=main | table title eai:acl.sharing disabled";
    assert_eq!(
        n.chercher(&cle, q),
        [json!({ "title": "main", "eai:acl.sharing": "system", "disabled": "0" })]
    );
    let q = "| rest /services/authentication/users splunk_server=local | table title";
    assert_eq!(n.chercher(&bob, q), [json!({ "title": "bob" })]);
    assert_eq!(n.compter(&cle, q), 2);
    let q = "| rest /servicesNS/-/search/saved/searches search=\"jadis\" | table title";
    assert_eq!(n.chercher(&cle, q), [json!({ "title": "jadis" })]);
    let corps = "exec_mode=blocking&search=%7C%20rest%20%2Fservices%2Fnulle%2Fpart";
    let (_, v) = n.api(&cle, "POST", "/services/search/jobs", corps);
    let job = format!("/services/search/jobs/{}", v["sid"].as_str().unwrap());
    let (_, v) = n.api(&cle, "GET", &job, "");
    let c = &v["entry"][0]["content"];
    assert_eq!(c["resultCount"], 0);
    let t = c["messages"][0]["text"].as_str().unwrap();
    assert!(
        t.contains("/services/nulle/part?count=0") && t.contains("code=404, Not Found"),
        "{t}"
    );
}

#[test]
fn un_search_head_interroge_ses_indexeurs() {
    let secret = "[general]\npass4SymmKey = secret\n";
    let conf = &[("system/local/server.conf", secret)][..];
    let a = Noeud::preparer("distribue-a", conf).demarrer();
    let mut b = Noeud::preparer("distribue-b", conf).demarrer();
    let pairs = format!(
        "[distributedSearch]\nservers = http://127.0.0.1:{}, http://127.0.0.1:{}\n",
        a.port, b.port
    );
    let tete = Noeud::preparer(
        "distribue-tete",
        &[conf[0], ("system/local/distsearch.conf", &pairs)],
    )
    .demarrer();
    a.collecter(
        "/services/collector",
        "{\"event\":\"code=200 a\"}{\"event\":\"code=500 b\"}",
    );
    b.collecter("/services/collector", "{\"event\":\"code=200 a\"}");
    let cle = tete.connecter("admin", SECRET);
    // Two identical events on two indexers are two events.
    assert!(attendre(20, || tete.compter(&cle, "search index=main") == 3));
    let l = tete.chercher(&cle, "search index=main | stats count by code");
    assert_eq!(
        json!(l),
        json!([{"code": "200", "count": "2"}, {"code": "500", "count": "1"}])
    );
    let q = "| dbinspect | stats dc(guId) as noeuds sum(eventCount) as n";
    assert_eq!(tete.chercher(&cle, q), [json!({ "noeuds": "2", "n": "3" })]);
    // Without the secret, an indexer returns nothing.
    for (route, corps) in [("search", "{}"), ("buckets", "[{},false]")] {
        let route = format!("/services/streams/{route}");
        let (code, _) = a.appel(a.port, "POST", &route, "faux", corps);
        assert_eq!(code, 401);
    }

    b.arreter();
    let corps = "exec_mode=blocking&search=search%20index%3Dmain";
    let (_, v) = tete.api(&cle, "POST", "/services/search/jobs", corps);
    let job = format!("/services/search/jobs/{}", v["sid"].as_str().unwrap());
    let (_, v) = tete.api(&cle, "GET", &job, "");
    let c = &v["entry"][0]["content"];
    assert_eq!(c["eventCount"], 2);
    let avis = c["messages"][0]["text"].as_str().unwrap();
    assert!(avis.contains("might be incomplete"), "{avis}");
    // A search without a job says it too.
    let corps = "exec_mode=oneshot&search=search%20index%3Dmain";
    let (_, v) = tete.api(&cle, "POST", "/services/search/jobs", corps);
    assert_eq!(v["messages"], c["messages"]);
}

#[test]
fn un_autre_serveur_se_lit_comme_un_index() {
    let loin = Noeud::preparer(
        "ailleurs-loin",
        &[
            ("system/local/server.conf", "[general]\nserverName = loin\n"),
            (
                "system/local/props.conf",
                "[acces]\nEVAL-double = code * 2\nEXTRACT-m = methode (?<methode>\\w+)\n",
            ),
            (
                "system/local/eventtypes.conf",
                "[panne]\nsearch = code>=500\n",
            ),
            (
                "system/local/tags.conf",
                "[eventtype=panne]\ngrave = enabled\n",
            ),
        ],
    )
    .demarrer();
    let evenements: String = (0..60)
        .map(|i| {
            let code = [200, 404, 500][i % 3];
            format!(
                "{{\"time\":{},\"host\":\"web{}\",\"sourcetype\":\"acces\",\"event\":\"code={code} methode GET n={i} msg=\\\"a b{}\\\"\"}}",
                1_782_000_000 + i * 7200,
                i % 4,
                i % 5
            )
        })
        .collect();
    loin.collecter("/services/collector", &evenements);
    let fournisseur = format!(
        "[provider://loin]\nhostPort = 127.0.0.1:{}\nuseSSL = 0\nserviceAccount = admin\npassword = {SECRET}\n\
         [provider://faux]\nhostPort = 127.0.0.1:{}\nuseSSL = 0\nserviceAccount = admin\npassword = faux-secret\n",
        loin.port, loin.port
    );
    let ici = Noeud::preparer(
        "ailleurs-ici",
        &[
            ("system/local/server.conf", "[general]\nserverName = ici\n"),
            ("system/local/federated.conf", &fournisseur),
            (
                "system/local/indexes.conf",
                "[federated:loin]\nfederated.provider = loin\nfederated.dataset = index:main\n\
                 [federated:faux]\nfederated.provider = faux\nfederated.dataset = index:main\n",
            ),
            // The rules from here do not touch the events from over there.
            (
                "system/local/props.conf",
                "[acces]\nEVAL-double = \"ici\"\n",
            ),
        ],
    )
    .demarrer();
    let (cle, la_bas) = (
        ici.connecter("admin", SECRET),
        loin.connecter("admin", SECRET),
    );
    assert!(attendre(20, || loin.compter(&la_bas, "search index=main") == 60));
    let sans = |mut l: Vec<Value>| {
        for v in &mut l {
            v.as_object_mut()
                .unwrap()
                .remove("splunk_federated_provider");
        }
        l
    };
    for q in [
        "code=404",
        "a NOT \"b3\" host=web* | sort n | table n host msg",
        "tag=grave | stats count by eventtype",
        "eventtype=panne OR double=400 | stats count sum(double) values(methode) by host",
        "| timechart span=1d count by code",
        "| eval jour=strftime(_time, \"%F %H\") | stats dc(jour) as j",
        "| bin span=1d _time | stats avg(n) by _time",
        "| stats count by index",
        "code=500 [search index=main n=5 | fields code] | stats count",
        "| streamstats count as rang | where rang<4 | table n rang",
        // The lookup is done here, on what over there returned.
        "| head 5 | append [| makeresults | eval n=1] | stats count",
        "| top limit=2 msg",
        "code=1 | stats count",
        "code=1 | table n",
    ] {
        let ailleurs = ici.chercher(&cle, &format!("search index=federated:loin {q}"));
        // The subsearch from here finds nothing: its index is empty.
        if q.contains("[search index=main") {
            continue;
        }
        let direct = loin.chercher(&la_bas, &format!("search index=main {q}"));
        assert_eq!(json!(sans(ailleurs)), json!(direct), "{q}");
    }
    // In another time zone, the days are those of the account here.
    let q = "search index=federated:loin | timechart span=1d count";
    let corps = |tz: &str| {
        format!(
            "exec_mode=oneshot&count=0&tz={}&search={}",
            encoder(tz),
            encoder(q)
        )
    };
    let jours = |tz: &str| ici.api(&cle, "POST", "/services/search/jobs", &corps(tz)).1;
    let v = jours("CET-1CEST,M3.5.0,M10.5.0/3");
    assert_eq!(
        v["results"][0]["_time"], "2026-06-21T00:00:00.000+02:00",
        "{v}"
    );
    assert_eq!(jours("JST-9")["results"][0]["count"], "8");
    // A model, a tstats or a subsearch read from over there too.
    let l = ici.chercher(
        &cle,
        "| makeresults | append [search index=federated:loin code=200] | stats count(code) as n",
    );
    assert_eq!(json!(l), json!([{ "n": "20" }]));
    let l = ici.chercher(&cle, "| tstats count where index=federated:loin by host");
    assert_eq!(l.len(), 4, "{l:?}");
    // The failure is said, and the password does not remain in clear text.
    let corps = format!(
        "exec_mode=oneshot&search={}",
        encoder("search index=federated:faux")
    );
    let (code, v) = ici.api(&cle, "POST", "/services/search/jobs", &corps);
    let texte = v["messages"][0]["text"].as_str().unwrap_or_default();
    assert!(
        code == 400 && texte.contains("Cannot search 'federated:faux'"),
        "{code} {v}"
    );
    let conf = std::fs::read_to_string(ici.rep.join("etc/system/local/federated.conf")).unwrap();
    assert!(!conf.contains(SECRET) && conf.contains("serviceAccount = admin"));
}

#[test]
fn le_cluster_copie_ses_buckets_et_survit_a_un_pair() {
    let manager = Noeud::preparer(
        "cluster-manager",
        &[(
            "system/local/server.conf",
            "[general]\nserverName = manager\n[clustering]\nmode = manager\nreplication_factor = 2\nsearch_factor = 2\nheartbeat_timeout = 3\npass4SymmKey = secret\n",
        )],
    )
    .demarrer();
    let membre = |nom: &str, mode: &str| {
        let conf = format!(
            "[general]\nserverName = {nom}\n[clustering]\nmode = {mode}\nmanager_uri = http://127.0.0.1:{}\npass4SymmKey = secret\n",
            manager.port
        );
        Noeud::preparer(
            &format!("cluster-{nom}"),
            &[("system/local/server.conf", &conf)],
        )
        .demarrer()
    };
    let mut p1 = membre("pair1", "peer");
    let p2 = membre("pair2", "peer");
    let tete = membre("tete", "searchhead");
    let cle_m = manager.connecter("admin", SECRET);
    let pairs = "/services/cluster/manager/peers";
    assert!(attendre(20, || manager.noms(&cle_m, pairs).len() == 2));
    assert_eq!(
        tete.api(&tete.connecter("admin", SECRET), "GET", pairs, "")
            .0,
        503
    );

    let cinq: String = (0..5).map(|i| format!("{{\"event\":\"n={i}\"}}")).collect();
    p1.collecter("/services/collector", &cinq);
    let (cle1, cle2) = (p1.connecter("admin", SECRET), p2.connecter("admin", SECRET));
    let main = "/services/data/indexes/main";
    let contenu = |n: &Noeud, cle: &str| {
        n.api(cle, "GET", main, "").1["entry"][0]["content"]["totalEventCount"].clone()
    };
    assert!(attendre(20, || p1.compter(&cle1, "search index=main") == 5));
    assert_eq!(
        p1.api(&cle1, "POST", &format!("{main}/roll-hot-buckets"), "")
            .0,
        200
    );
    assert!(
        attendre(30, || contenu(&p2, &cle2) == 5),
        "la copie doit arriver chez le pair 2"
    );

    // The copy exists, but is not counted twice.
    let cle = tete.connecter("admin", SECRET);
    for _ in 0..5 {
        assert_eq!(tete.compter(&cle, "search index=main"), 5);
    }
    // Without peer 1, its copy on peer 2 becomes primary.
    p1.arreter();
    assert!(attendre(30, || tete.compter(&cle, "search index=main") == 5));
    p1.relancer();
    assert!(attendre(20, || {
        let (_, v) = manager.api(&cle_m, "GET", pairs, "");
        let l = v["entry"].as_array().unwrap();
        l.iter().all(|e| e["content"]["status"] == "Up")
    }));
    assert!(attendre(20, || tete.compter(&cle, "search index=main") == 5));
}

#[test]
fn les_bases_se_configurent_sans_redemarrage() {
    let n = Noeud::preparer(
        "bases",
        &[
            (
                "apps/essai/default/identities.conf",
                "[livree]\nusername = u\npassword = p\n",
            ),
            (
                "apps/essai/metadata/local.meta",
                "[identities/livree]\naccess = read : [ admin ], write : [ admin ]\n",
            ),
        ],
    )
    .demarrer();
    let cle = n.connecter("admin", SECRET);
    let conf = |g: &str| format!("/servicesNS/nobody/splunk_app_db_connect/configs/conf-{g}");
    let (ids, cnx, entrees) = (
        conf("identities"),
        conf("db_connections"),
        conf("db_inputs"),
    );
    let local = |g: &str| n.lire_etc(&format!("apps/splunk_app_db_connect/local/{g}.conf"));
    let dit = |v: &Value| v["messages"][0]["text"].as_str().unwrap().to_string();

    // The password is encrypted on disk and does not come back out.
    let (code, v) = n.api(
        &cle,
        "POST",
        &ids,
        "name=lecteur&username=bob&password=tres-secret",
    );
    let contenu = &v["entry"][0]["content"];
    assert_eq!((code, &contenu["password"]), (201, &json!("********")));
    assert!(local("identities").contains("password = $7$"));
    let avant = local("identities");
    let un = format!("{ids}/lecteur");
    let corps = "username=eve&password=********";
    assert_eq!(n.api(&cle, "POST", &un, corps).0, 200);
    assert_eq!(local("identities"), avant.replace("bob", "eve"));

    let port = port_libre();
    let bonne = format!("connection_type=postgres&host=127.0.0.1&port={port}&database=d");
    for (corps, code, raison) in [
        (
            format!("name=a%2Fb&{bonne}&identity=lecteur"),
            400,
            "Invalid name",
        ),
        (format!("name=x&{bonne}"), 400, "identity"),
        (
            format!("name=x&{bonne}&identity=non"),
            400,
            "'non' does not",
        ),
        (
            "name=x&connection_type=db2&host=h&identity=lecteur".into(),
            400,
            "'db2' is not supported",
        ),
        (
            format!("name=x&{bonne}&identity=lecteur&%5Bx%5D=1"),
            400,
            "not supported",
        ),
        (
            format!("name=x&{bonne}&identity=lecteur&timezone=Mars"),
            400,
            "Unknown time zone: Mars",
        ),
        (
            format!("name=ventes&{bonne}&identity=lecteur&timezone=Europe%2FParis"),
            201,
            "",
        ),
        (
            format!("name=ventes&{bonne}&identity=lecteur"),
            409,
            "already exists",
        ),
    ] {
        let (c, v) = n.api(&cle, "POST", &cnx, &corps);
        assert_eq!(c, code, "{corps} : {v}");
        assert!(raison.is_empty() || dit(&v).contains(raison), "{v}");
    }
    let etat = |quoi: &str| format!("/services/db_connect/dbxproxy/{quoi}/status");
    let (code, v) = n.api(&cle, "GET", &etat("connections/ventes"), "");
    assert!(
        code == 400 && dit(&v).contains("Cannot connect to 'ventes'"),
        "{v}"
    );

    // An input is checked, runs at once, and says what is wrong.
    let lue = "connection=ventes&sourcetype=s&interval=3600&mode=batch&query=SELECT%201";
    for (corps, raison) in [
        (lue.replace("ventes", "non"), "'non' does not exist"),
        (format!("{lue}&index=absent"), "'absent' does not exist"),
        (format!("{lue}&index=_audit"), "'_audit' does not exist"),
        (lue.replace("batch", "rising"), "tail_rising_column_name"),
    ] {
        let (code, v) = n.api(&cle, "POST", &entrees, &format!("name=e&{corps}"));
        assert!(code == 400 && dit(&v).contains(raison), "{v}");
    }
    assert_eq!(
        n.api(&cle, "POST", &entrees, &format!("name=e&{lue}")).0,
        201
    );
    let bilan = || n.api(&cle, "GET", &etat("inputs/e"), "").1["entry"][0]["content"].clone();
    let erreur = || bilan()["error"].as_str().unwrap_or_default().to_string();
    assert!(
        attendre(20, || erreur().contains("Cannot connect")),
        "{}",
        bilan()
    );
    assert_eq!(
        n.api(&cle, "POST", &format!("{entrees}/e"), "disabled=1").0,
        200
    );
    assert_eq!(bilan()["error"], Value::Null);
    let (_, v) = n.api(&cle, "GET", &format!("{entrees}/e"), "");
    assert_eq!(v["entry"][0]["content"]["disabled"], json!(true));

    // What is in use cannot be removed; what is shipped neither.
    for (chemin, raison) in [
        (un.clone(), "[ventes] in db_connections.conf"),
        (format!("{cnx}/ventes"), "[e] in db_inputs.conf"),
        (format!("{ids}/livree"), "disable it"),
    ] {
        let (code, v) = n.api(&cle, "DELETE", &chemin, "");
        assert!(code == 409 && dit(&v).contains(raison), "{v}");
    }

    // A reader uses the databases without changing them; a plain account sees nothing.
    for (nom, role) in [("lea", "db_connect_user"), ("max", "user")] {
        let role = format!("name={nom}&password=motdepasse&roles={role}");
        let (code, v) = n.api(&cle, "POST", "/services/authentication/users", &role);
        assert_eq!(code, 201, "{v}");
    }
    let lea = n.connecter("lea", "motdepasse");
    assert_eq!(n.noms(&lea, &cnx), ["ventes"]);
    // The rights of the application take precedence over the default ones.
    assert_eq!(n.noms(&lea, &ids), ["lecteur"]);
    assert_eq!(
        n.api(&lea, "POST", &format!("{cnx}/ventes"), "host=h").0,
        403
    );
    assert_eq!(
        n.api(&lea, "POST", &entrees, &format!("name=f&{lue}")).0,
        403
    );
    assert_eq!(n.api(&lea, "DELETE", &format!("{entrees}/e"), "").0, 403);
    let max = n.connecter("max", "motdepasse");
    assert!(n.noms(&max, &cnx).is_empty());
    assert_eq!(n.api(&max, "GET", &format!("{cnx}/ventes"), "").0, 404);
    assert_eq!(n.api(&max, "GET", &etat("inputs/e"), "").0, 404);

    for chemin in [format!("{entrees}/e"), format!("{cnx}/ventes"), un] {
        assert_eq!(n.api(&cle, "DELETE", &chemin, "").0, 200, "{chemin}");
    }
    assert!(!local("db_connections").contains("ventes"));
}

#[test]
fn les_dates_suivent_le_fuseau_du_serveur() {
    let mut n = Noeud::preparer(
        "fuseau",
        &[(
            "system/local/props.conf",
            "[ailleurs]\nTZ = America/New_York\n[date]\nMAX_DAYS_AGO = 10000\n",
        )],
    );
    n.fuseau = "Europe/Paris";
    let n = n.demarrer();
    let cle = n.connecter("admin", SECRET);
    // On 25 October 2026, Paris goes from +02:00 to +01:00: the day lasts 25 h.
    let journal = "2026-10-24 23:30:00 a=1\n2026-10-25 00:30:00 a=2\n2026-10-25 23:30:00 a=3\n\
                   2026-10-26 00:30:00 a=4\n2026-10-26 12:00:00Z a=5\n";
    for (genre, corps) in [("date", journal), ("ailleurs", "2026-10-25 23:30:00 a=6\n")] {
        let chemin = format!("/services/collector/raw?index=main&sourcetype={genre}");
        assert_eq!(n.collecter(&chemin, corps).0, 200);
    }
    let q = "search index=main earliest=0 latest=2000000000";
    assert!(attendre(20, || n.compter(&cle, q) == 6));
    let instants: Vec<Value> = n
        .chercher(&cle, &format!("{q} | sort a | eval t=_time.\"\" | table t"))
        .into_iter()
        .map(|l| l["t"].clone())
        .collect();
    assert_eq!(
        instants,
        [
            "1792877400",
            "1792881000",
            "1792967400",
            "1792971000",
            "1793016000",
            "1792985400"
        ]
    );
    // The counts of the index and the reading of events agree.
    let jours = json!([
        {"_time": "2026-10-24T00:00:00.000+02:00", "n": "1"},
        {"_time": "2026-10-25T00:00:00.000+02:00", "n": "2"},
        {"_time": "2026-10-26T00:00:00.000+01:00", "n": "3"},
    ]);
    for suite in [
        "| bin _time span=1d | stats count as n by _time",
        "| where a>0 | bin _time span=1d | stats count as n by _time",
        "| timechart span=1d count as n | table _time n",
        "| where a>0 | timechart span=1d count as n | table _time n",
    ] {
        let lignes: Vec<Value> = n
            .chercher(&cle, &format!("{q} {suite}"))
            .into_iter()
            .filter(|l| l["n"] != "0")
            .map(|l| json!({"_time": l["_time"], "n": l["n"]}))
            .collect();
        assert_eq!(json!(lignes), jours, "{suite}");
    }
    // A written bound is at the server's time.
    let q = "search index=main earliest=10/25/2026:00:00:00 latest=10/26/2026:00:00:00";
    assert_eq!(n.compter(&cle, q), 2);
}

#[test]
fn chaque_compte_cherche_dans_son_fuseau() {
    let n = Noeud::preparer("fuseau-compte", &[]).demarrer();
    let admin = n.connecter("admin", SECRET);
    let users = "/services/authentication/users";
    let zone = |cle: &str| {
        let (_, v) = n.api(cle, "GET", "/services/authentication/current-context", "");
        v["entry"][0]["content"]["tz"].clone()
    };
    let lea = "name=lea&password=motdepasse&roles=user&tz=Europe/Paris";
    assert_eq!(n.api(&admin, "POST", users, lea).0, 201);
    let bob = "name=bob&password=motdepasse&roles=user";
    assert_eq!(n.api(&admin, "POST", users, bob).0, 201);
    let (lea, bob) = (
        n.connecter("lea", "motdepasse"),
        n.connecter("bob", "motdepasse"),
    );
    assert_eq!((zone(&lea), zone(&bob)), (json!("Europe/Paris"), json!("")));

    // 23:30 in UTC is already the next day in Paris.
    let corps = r#"{"time": 1793057400, "event": "a=1"}"#;
    assert_eq!(n.collecter("/services/collector/event", corps).0, 200);
    let q = "search index=main earliest=0 | bin span=1d _time | eval h=strftime(1793057400,\"%F %R %Z\") | table _time h";
    assert!(attendre(20, || n.compter(&admin, q) == 1));
    let utc = json!([{"_time": "2026-10-26T00:00:00.000+00:00", "h": "2026-10-26 23:30 GMT"}]);
    let paris = json!([{"_time": "2026-10-27T00:00:00.000+01:00", "h": "2026-10-27 00:30 CET"}]);
    assert_eq!(json!(n.chercher(&lea, q)), paris);
    assert_eq!(json!(n.chercher(&bob, q)), utc);
    // A written bound too.
    let q = "search index=main earliest=10/27/2026:00:00:00 latest=10/28/2026:00:00:00";
    assert_eq!((n.compter(&lea, q), n.compter(&bob, q)), (1, 0));
    // The export carries the abbreviation of the account.
    let corps = "output_mode=csv&search=".to_string()
        + &encoder("search index=main earliest=0 | table _time");
    let (_, csv) = n.appel(n.port, "POST", "/services/search/jobs/export", &lea, &corps);
    assert!(csv.contains("2026-10-27 00:30:00.000 CET"), "{csv}");

    // Everyone sets their own, without their password; not another's.
    let soi = format!("{users}/bob");
    assert_eq!(n.api(&bob, "POST", &soi, "tz=Asia/Kolkata").0, 200);
    assert_eq!(zone(&bob), "Asia/Kolkata");
    assert_eq!(n.api(&bob, "POST", &soi, "tz=Nulle/Part").0, 400);
    assert_eq!(n.api(&bob, "POST", &soi, "tz=UTC&email=x@y").0, 400);
    assert_eq!(
        n.api(&bob, "POST", &format!("{users}/lea"), "tz=UTC").0,
        403
    );
    assert_eq!(zone(&bob), "Asia/Kolkata");
    assert!(n
        .lire_etc("users/bob/user-prefs/local/user-prefs.conf")
        .contains("tz = Asia/Kolkata"));
    assert_eq!(n.api(&bob, "POST", &soi, "tz=").0, 200);
    assert_eq!(
        json!(n.chercher(&bob, "| makeresults | eval z=strftime(0,\"%Z\") | table z")),
        json!([{"z": "GMT"}])
    );
}

/// A `.tgz` application archive.
fn archive(fichiers: &[(&str, &str)]) -> Vec<u8> {
    let mut brut = Vec::new();
    for (nom, texte) in fichiers {
        let mut h = [0u8; 512];
        h[..nom.len()].copy_from_slice(nom.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{:011o}", texte.len()).as_bytes());
        h[136..147].copy_from_slice(b"00000000000");
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        h[148..156].copy_from_slice(b"        ");
        let somme: u32 = h.iter().map(|o| u32::from(*o)).sum();
        h[148..155].copy_from_slice(format!("{somme:06o}\0").as_bytes());
        brut.extend(h);
        brut.extend(texte.as_bytes());
        brut.resize(brut.len().div_ceil(512) * 512, 0);
    }
    brut.resize(brut.len() + 1024, 0);
    let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    e.write_all(&brut).unwrap();
    e.finish().unwrap()
}

#[test]
fn une_application_s_installe_se_coupe_et_se_retire() {
    let mut n = Noeud::preparer(
        "applications",
        &[(
            "system/local/app.conf",
            "[urbex:visites]\ndashboard_scripts = 1\n",
        )],
    )
    .demarrer();
    let admin = n.connecter("admin", SECRET);
    let (envoi, apps) = ("/services/apps/upload", "/services/apps/local");
    let envoyer = |cle: &str, suite: &str, octets: &[u8]| -> (u16, Value) {
        let mut flux = TcpStream::connect(("127.0.0.1", n.port)).unwrap();
        let tete = format!(
            "POST {envoi}?output_mode=json{suite} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Splunk {cle}\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\n\r\n",
            octets.len()
        );
        flux.write_all(tete.as_bytes()).unwrap();
        flux.write_all(octets).unwrap();
        let mut brut = Vec::new();
        flux.read_to_end(&mut brut).unwrap();
        let texte = String::from_utf8_lossy(&brut).into_owned();
        let (tete, corps) = texte.split_once("\r\n\r\n").unwrap();
        let code = tete.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, json_de(corps))
    };
    let dit = |v: &Value| v["messages"][0]["text"].as_str().unwrap().to_string();
    let v1 = [
        (
            "visites/default/app.conf",
            "[ui]\nlabel = Visites\n[launcher]\nversion = 1.0.0\n",
        ),
        (
            "visites/default/props.conf",
            "[visite]\nEXTRACT-p = page=(?<page>\\w+)\n",
        ),
        (
            "visites/default/macros.conf",
            "[vues]\ndefinition = index=main sourcetype=visite\n",
        ),
        ("visites/default/commands.conf", "[x]\n"),
        (
            "visites/default/data/ui/views/vue.xml",
            "<dashboard><label>Vue</label></dashboard>",
        ),
        ("visites/appserver/static/extensions/carte.html", "<p></p>"),
        ("visites/appserver/static/a.js", "1"),
        ("visites/lookups/pages.csv", "page,nom\na,Accueil\n"),
    ];
    let archive_1 = archive(&v1);
    let ligne = "{\"sourcetype\": \"visite\", \"event\": \"page=a\"}";
    assert_eq!(n.collecter("/services/collector/event", ligne).0, 200);
    assert!(attendre(20, || n.compter(&admin, "search index=main") == 1));

    // A preview changes nothing.
    let (code, v) = envoyer(&admin, "&preview=1", &archive_1);
    assert_eq!(code, 200, "{v}");
    let c = &v["entry"][0]["content"];
    assert_eq!(v["entry"][0]["name"], "visites");
    assert_eq!(
        (&c["version"], &c["installed"]),
        (&json!("1.0.0"), &json!(false))
    );
    assert_eq!(c["views"], json!(["vue"]));
    assert_eq!(c["extensions"], json!(["visites.carte"]));
    assert_eq!(c["dashboard_scripts"], json!(["a.js"]));
    assert_eq!(c["ignored_configuration"], json!(["commands"]));
    assert_eq!(c["state_change_requires_restart"], false);
    assert!(!n.noms(&admin, apps).contains(&"visites".to_string()));

    // What the application brings serves at once.
    let q = "search `vues` | lookup pages.csv page OUTPUT nom | table page nom";
    let sert = |cle: &str| {
        let corps = format!("exec_mode=oneshot&search={}", encoder(q));
        let (code, v) = n.api(cle, "POST", "/services/search/jobs", &corps);
        code == 200 && v["results"] == json!([{ "page": "a", "nom": "Accueil" }])
    };
    let (code, v) = envoyer(&admin, "", &archive_1);
    assert_eq!(code, 201, "{v}");
    assert_eq!(
        v["entry"][0]["links"]["disable"],
        "/servicesNS/nobody/system/apps/local/visites/disable"
    );
    assert!(sert(&admin));
    let statique = "/static/app/visites/a.js";
    assert_eq!(n.appel(n.port, "GET", statique, "", "").0, 200);

    // An update keeps the settings from here.
    let (code, v) = envoyer(&admin, "", &archive_1);
    assert!(code == 409 && dit(&v).contains("already exists"), "{v}");
    let macros = "/servicesNS/nobody/visites/data/macros";
    let corps = "name=mienne&definition=index%3Dmain";
    assert_eq!(n.api(&admin, "POST", macros, corps).0, 201);
    n.ecrire("apps/visites/lookups/moi.csv", "a\n1\n");
    let mut v2 = v1.to_vec();
    v2[0].1 = "[ui]\nlabel = Visites\n[launcher]\nversion = 2.0.0\n";
    v2.remove(6);
    v2.push(("visites/local/macros.conf", "[autre]\ndefinition = x\n"));
    let (code, v) = envoyer(&admin, "&update=1", &archive(&v2));
    assert_eq!(
        (code, &v["entry"][0]["content"]["version"]),
        (200, &json!("2.0.0"))
    );
    let locales = n.lire_etc("apps/visites/local/macros.conf");
    assert!(locales.contains("[mienne]") && !locales.contains("[autre]"));
    assert_eq!(n.lire_etc("apps/visites/lookups/moi.csv"), "a\n1\n");
    assert_eq!(n.appel(n.port, "GET", statique, "", "").0, 404);

    // Disabled, it brings nothing more; put back, it serves again.
    let une = format!("{apps}/visites");
    let (code, v) = n.api(&admin, "POST", &format!("{une}/disable"), "");
    assert_eq!(
        (code, &v["entry"][0]["content"]["disabled"]),
        (200, &json!(true))
    );
    assert!(!sert(&admin));
    let vues = "/servicesNS/-/-/data/ui/views?count=0";
    assert!(!n.noms(&admin, vues).contains(&"vue".to_string()));
    assert_eq!(n.api(&admin, "POST", &format!("{une}/enable"), "").0, 200);
    assert!(sert(&admin));

    // A configuration that would block the server is reverted to the old one.
    for (fichier, texte, raison) in [
        (
            "indexes.conf",
            "[a]\nhomePath = volume:nul/a\n",
            "cannot be loaded",
        ),
        (
            "authorize.conf",
            "[role_admin]\nedit_user = disabled\n",
            "no account",
        ),
    ] {
        let chemin = format!("visites/default/{fichier}");
        let mut v3 = v1.to_vec();
        v3.push((&chemin, texte));
        let (code, v) = envoyer(&admin, "&update=1", &archive(&v3));
        assert!(code == 400 && dit(&v).contains(raison), "{v}");
        assert!(n
            .lire_etc("apps/visites/default/app.conf")
            .contains("2.0.0"));
        assert!(sert(&admin));
    }

    // Neither urbex's applications, nor an account without the right.
    let (code, v) = envoyer(&admin, "", &archive(&[("Search/default/app.conf", "")]));
    assert!(code == 400 && dit(&v).contains("belongs to urbex"), "{v}");
    assert_eq!(
        n.api(&admin, "DELETE", &format!("{apps}/user-prefs"), "").0,
        404
    );
    let corps = "name=eve&password=motdepasse&roles=power";
    let users = "/services/authentication/users";
    assert_eq!(n.api(&admin, "POST", users, corps).0, 201);
    let eve = n.connecter("eve", "motdepasse");
    assert_eq!(envoyer(&eve, "&update=1", &archive_1).0, 403);
    assert_eq!(n.api(&eve, "DELETE", &une, "").0, 403);
    assert!(n.noms(&eve, apps).contains(&"visites".to_string()));

    // Splunk's forms: an archive on the server, a new application.
    let f = n.rep.join("autre.spl");
    std::fs::write(&f, archive(&[("autre/default/app.conf", "[ui]\n")])).unwrap();
    let corps = format!("filename=1&name={}", encoder(&f.to_string_lossy()));
    assert_eq!(n.api(&admin, "POST", apps, &corps).0, 201);
    let (code, v) = n.api(&admin, "POST", apps, "name=neuve&label=Neuve&version=0.1");
    assert_eq!(
        (code, &v["entry"][0]["content"]["label"]),
        (201, &json!("Neuve"))
    );
    let (code, v) = n.api(&admin, "POST", &format!("{apps}/neuve"), "label=Autre");
    assert_eq!(
        (code, &v["entry"][0]["content"]["label"]),
        (200, &json!("Autre"))
    );

    // Removed, it takes with it the permission given to its scripts.
    assert_eq!(n.api(&admin, "DELETE", &une, "").0, 200);
    assert!(!n.rep.join("etc/apps/visites").exists());
    assert!(!n.rep.join("etc/.install").exists());
    assert!(!n.lire_etc("system/local/app.conf").contains("visites"));
    assert!(!sert(&admin));
    n.arreter();
    n.relancer();
    let admin = n.connecter("admin", SECRET);
    assert!(n.noms(&admin, apps).contains(&"neuve".to_string()));
}

/// `.conf` files are read and changed through `configs/conf-*`, as in Splunk; what
/// would prevent startup is refused without changing anything.
#[test]
fn les_fichiers_conf_se_reglent_par_l_api() {
    let n = Noeud::preparer(
        "conf-api",
        &[(
            "apps/livree/default/macros.conf",
            "[livree]\ndefinition = index=main\n",
        )],
    )
    .demarrer();
    let cle = n.connecter("admin", SECRET);
    let conf = |methode: &str, chemin: &str, corps: &str| {
        n.api(
            &cle,
            methode,
            &format!("/servicesNS/nobody/{chemin}"),
            corps,
        )
    };
    let contenu = |v: &Value| v["entry"][0]["content"].clone();

    // A macro applies at once.
    let macros = "search/configs/conf-macros";
    let (code, r) = conf(
        "POST",
        macros,
        "name=trois&definition=makeresults%20count%3D3",
    );
    assert_eq!(code, 201, "{r}");
    assert_eq!(r["entry"][0]["acl"]["removable"], true);
    assert_eq!(conf("POST", macros, "name=trois&definition=x").0, 409);
    assert_eq!(conf("POST", macros, "name=vide").0, 400);
    assert_eq!(conf("GET", &format!("{macros}/vide"), "").0, 404);
    let (_, r) = n.api(
        &cle,
        "POST",
        "/services/search/jobs",
        "exec_mode=oneshot&search=%7C%20%60trois%60%20%7C%20stats%20count",
    );
    assert_eq!(r["results"][0]["count"], "3", "{r}");

    // Shipped by an application, it can be changed without being removed; emptied, a
    // key goes back to its shipped value.
    let livree = "livree/configs/conf-macros/livree";
    let (_, r) = conf("POST", livree, "definition=index%3Dautre");
    assert_eq!(contenu(&r)["definition"], "index=autre");
    assert_eq!(r["entry"][0]["acl"]["removable"], false);
    assert_eq!(conf("DELETE", livree, "").0, 409);
    let (_, r) = conf("POST", livree, "definition=");
    assert_eq!(contenu(&r)["definition"], "index=main");

    // A name with `/`, encoded twice as Splunk wants it.
    let props = "search/configs/conf-props";
    let (code, r) = conf("POST", props, "name=source%3A%3A/var/x*&TRUNCATE=5");
    assert_eq!(code, 201, "{r}");
    let source = format!("{props}/source%3A%3A%252Fvar%252Fx*");
    assert_eq!(contenu(&conf("GET", &source, "").1)["TRUNCATE"], "5");
    assert_eq!(conf("DELETE", &source, "").0, 200);
    // A path tag is also written through `properties`, as in Splunk.
    let tag = "source=%252Fvar%252Fx";
    let corps = format!("name={tag}&prod=enabled");
    assert_eq!(conf("POST", "search/configs/conf-tags", &corps).0, 201);
    let fiche = format!("search/properties/tags/{tag}");
    let (code, r) = conf("POST", &fiche, "prod=disabled&web=enabled");
    assert_eq!(code, 200, "{r}");
    let r = conf("GET", &format!("search/configs/conf-tags/{tag}"), "").1;
    assert_eq!(contenu(&r)["web"], "enabled");
    assert_eq!(contenu(&r)["prod"], "disabled");
    let (code, r) = conf("POST", props, "name=faux&EXTRACT-a=(%3F%3Cx%3E");
    assert_eq!(code, 400, "{r}");
    assert!(!n.lire_etc("apps/search/local/props.conf").contains("faux"));

    // A secret can be written, and cannot be read back.
    let courriel = "system/configs/conf-alert_actions/email";
    let (code, r) = conf("POST", courriel, "auth_password=tres-secret&from=a%40b.fr");
    assert_eq!(code, 200, "{r}");
    assert!(!r.to_string().contains("tres-secret"));
    let ecrit = n.lire_etc("system/local/alert_actions.conf");
    assert!(ecrit.contains("auth_password = $7$"), "{ecrit}");
    conf("POST", courriel, "auth_password=********");
    assert_eq!(n.lire_etc("system/local/alert_actions.conf"), ecrit);

    // What would prevent startup is refused.
    let avant = n.lire_etc("system/local/web.conf");
    let web = "system/configs/conf-web/settings";
    for faux in ["sans-port", "127.0.0.1:0"] {
        let (code, r) = conf("POST", web, &format!("mgmtHostPort={faux}"));
        assert_eq!(code, 400, "{r}");
    }
    let grappe = "system/configs/conf-server/clustering";
    assert_eq!(conf("POST", grappe, "mode=peer").0, 400);
    assert_eq!(n.lire_etc("system/local/web.conf"), avant);

    let (_, r) = n.api(&cle, "GET", "/services/properties?count=0", "");
    assert!(r.to_string().contains("\"props\""), "{r}");
    // An unknown file is empty, and cannot be written.
    let inconnu = "search/configs/conf-passwords";
    assert_eq!(conf("GET", inconnu, "").1["entry"], json!([]));
    assert_eq!(conf("POST", inconnu, "name=x&y=z").0, 400);

    // Without the right, nothing is read.
    let (code, r) = n.api(
        &cle,
        "POST",
        "/services/authentication/users",
        &format!("name=lecteur&password={SECRET}&roles=user"),
    );
    assert_eq!(code, 201, "{r}");
    let lecteur = n.connecter("lecteur", SECRET);
    let lire = |chemin: &str| n.api(&lecteur, "GET", chemin, "").0;
    assert_eq!(lire("/services/configs/conf-server"), 403);
    let relance = "/services/server/control/restart";
    assert_eq!(n.api(&lecteur, "POST", relance, "").0, 403);
}

/// A setting read at startup is announced, then applies after the restart the API
/// asks for.
#[test]
fn le_serveur_redemarre_par_l_api() {
    let n = Noeud::preparer("redemarrage", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let general = "/servicesNS/nobody/system/configs/conf-server/general";
    let attend = || n.api(&cle, "GET", "/services/messages", "").1["entry"].clone();
    assert_eq!(attend(), json!([]));
    let (code, r) = n.api(&cle, "POST", general, "serverName=renomme");
    assert_eq!(code, 200, "{r}");
    assert_eq!(attend()[0]["name"], "restart_required");
    let (code, r) = n.api(&cle, "POST", "/services/server/control/restart", "");
    assert_eq!(code, 200, "{r}");

    let journal = || std::fs::read_to_string(n.rep.join("journal.txt")).unwrap();
    let revenu = attendre(30, || journal().matches("gestion").count() == 2);
    assert!(revenu, "{}", journal());
    let cle = n.connecter("admin", SECRET);
    let (_, r) = n.api(&cle, "GET", "/services/server/info", "");
    assert_eq!(r["entry"][0]["content"]["serverName"], "renomme", "{r}");
    let (_, r) = n.api(&cle, "GET", "/services/messages", "");
    assert_eq!(r["entry"], json!([]));
}

#[test]
fn une_application_a_son_menu_et_peut_ouvrir_la_session() {
    let menu = "<nav><view name=\"live\" default=\"true\"/></nav>";
    let n = Noeud::preparer(
        "menus",
        &[
            ("apps/module/default/data/ui/nav/default.xml", menu),
            ("apps/module/local/data/ui/nav/default.xml", "<nav/>"),
            ("apps/cache/default/data/ui/nav/default.xml", menu),
            (
                "apps/cache/metadata/default.meta",
                "[]\naccess = read : [ admin ]\n",
            ),
            (
                "system/local/authorize.conf",
                "[role_lecteur]\nsrchIndexesAllowed = main\n",
            ),
        ],
    )
    .demarrer();
    let admin = n.connecter("admin", SECRET);
    let nav = "/servicesNS/-/-/data/ui/nav";
    let apps = |cle: &str| {
        let l = n.api(cle, "GET", nav, "").1["entry"].clone();
        let l = l.as_array().unwrap().clone().into_iter();
        l.map(|e| e["acl"]["app"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(apps(&admin), ["cache", "module"]);
    let un = "/servicesNS/nobody/module/data/ui/nav/default";
    let (_, v) = n.api(&admin, "GET", un, "");
    assert_eq!(v["entry"][0]["content"]["eai:data"], "<nav/>");
    let users = "/services/authentication/users";
    let lea = "name=lea&password=motdepasse&roles=lecteur";
    assert!(n.api(&admin, "POST", users, lea).0 < 300);
    let lea = n.connecter("lea", "motdepasse");
    assert_eq!(apps(&lea), ["module"]);

    let accueil = || {
        let (_, v) = n.api(&lea, "GET", "/services/authentication/current-context", "");
        v["entry"][0]["content"]["defaultApp"].clone()
    };
    assert_eq!(accueil(), "search");
    let soi = format!("{users}/lea");
    assert_eq!(n.api(&lea, "POST", &soi, "defaultApp=module").0, 200);
    assert_eq!(accueil(), "module");
    for faux in ["absente", "../users"] {
        let corps = format!("defaultApp={}", encoder(faux));
        assert_eq!(n.api(&lea, "POST", &soi, &corps).0, 400);
    }
    let couper = "/services/apps/local/module/disable";
    assert_eq!(n.api(&admin, "POST", couper, "").0, 200);
    assert_eq!(accueil(), "search");
    assert!(apps(&lea).is_empty());
}

#[test]
fn un_fichier_se_depose_par_l_api() {
    let roles = "[role_lecteur]\nsrchIndexesAllowed = main\n";
    let n = Noeud::preparer("depot", &[("system/local/authorize.conf", roles)]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let deposer = |cle: &str, params: &str, corps: &str| {
        let chemin = format!("/services/receivers/simple?output_mode=json&{params}");
        let (code, r) = n.appel(n.port, "POST", &chemin, cle, corps);
        (code, json_de(&r))
    };
    let csv = "date,city,amount\n2026-12-01 10:00:00,\"Lyon, 3\",5\n2026-12-01 11:00:00,Metz,7\n";
    let (code, r) = deposer(&cle, "sourcetype=csv&source=a.csv&host=h", csv);
    assert_eq!(code, 200, "{r}");
    assert_eq!(r["entry"][0]["content"]["bytes"], csv.len());
    let json = "[{\"time\":\"2026-12-01T10:00:00Z\",\"ms\":3},{\"time\":\"2026-12-01T10:00:01Z\",\"ms\":4}]";
    assert_eq!(deposer(&cle, "sourcetype=_json&source=a.json", json).0, 200);
    // Searchable as soon as the response.
    let r = n.chercher(
        &cle,
        "search index=main source=a.csv | table _time host city amount",
    );
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!(r[1]["city"], "Lyon, 3");
    assert_eq!(r[1]["host"], "h");
    assert!(r[1]["_time"]
        .as_str()
        .unwrap()
        .starts_with("2026-12-01T10:00:00"));
    let r = n.chercher(
        &cle,
        "search index=main source=a.json | stats count sum(ms) as s",
    );
    assert_eq!((&r[0]["count"], &r[0]["s"]), (&json!("2"), &json!("7")));

    assert_eq!(deposer(&cle, "index=absent", "x").0, 400);
    assert_eq!(deposer(&cle, "", " \n").0, 400);
    assert_eq!(deposer("", "", "x").0, 401);
    let lecteur = "name=lea&password=motdepasse&roles=lecteur";
    let (code, r) = n.api(&cle, "POST", "/services/authentication/users", lecteur);
    assert!(code < 300, "{r}");
    assert_eq!(deposer(&n.connecter("lea", "motdepasse"), "", "x").0, 403);
    // Without `urbex portable`, no ticket opens a session.
    let (_, r) = n.api("", "GET", "/services/auth/portable", "");
    assert_eq!(r["enabled"], false);
    assert_eq!(
        n.api("", "POST", "/services/auth/portable", "ticket=1.a").0,
        403
    );
}

/// Directory of `URBEX_TEST_LDAP`, `host:port:password`, whose root is
/// `dc=example,dc=org` and administrator `cn=admin`: the `ou=urbex` branch is
/// rebuilt there.
struct Annuaire {
    adresse: String,
    port: u16,
    secret: String,
}

const RACINE: &str = "ou=urbex,dc=example,dc=org";

impl Annuaire {
    fn ouvrir() -> Option<Annuaire> {
        let acces = std::env::var("URBEX_TEST_LDAP").ok()?;
        let l: Vec<&str> = acces.splitn(3, ':').collect();
        let a = Annuaire {
            adresse: l[0].into(),
            port: l[1].parse().unwrap(),
            secret: l[2].into(),
        };
        let mut c = a.admin();
        let vieux = c.search(
            RACINE,
            ldap3::Scope::Subtree,
            "(objectClass=*)",
            vec!["1.1"],
        );
        let vieux = vieux
            .unwrap()
            .0
            .into_iter()
            .map(ldap3::SearchEntry::construct);
        let mut vieux: Vec<String> = vieux.map(|e| e.dn).collect();
        vieux.sort_by_key(|dn| std::cmp::Reverse(dn.len()));
        for dn in vieux {
            c.delete(&dn).unwrap().success().unwrap();
        }
        a.ajouter("ou=urbex", "organizationalUnit", &[]);
        for (nom, uid, cn) in [
            ("alice", "Alice", "Alice Martin"),
            ("bob", "bob", "Bob (Paris) Été"),
            ("carol", "carol", "Carol"),
            ("faux", "ADMIN", "Homonyme"),
            ("chemin", "a/b", "Chemin"),
        ] {
            let secret = format!("{nom}-secret");
            let courriel = format!("{nom}@example.org");
            let l = [
                ("uid", uid),
                ("sn", cn),
                ("mail", &courriel),
                ("userPassword", &secret),
            ];
            a.ajouter(&format!("cn={cn},ou=urbex"), "inetOrgPerson", &l);
        }
        let alice = format!("cn=Alice Martin,{RACINE}");
        let homonyme = format!("cn=Homonyme,{RACINE}");
        let chemin = format!("cn=Chemin,{RACINE}");
        let bob = format!("cn=Bob (Paris) Été,{RACINE}");
        let membres = [
            ("member", &*alice),
            ("member", &homonyme),
            ("member", &chemin),
        ];
        a.ajouter("cn=admins,ou=urbex", "groupOfNames", &membres);
        a.ajouter("cn=equipe,ou=urbex", "groupOfNames", &[("member", &bob)]);
        let equipe = format!("cn=equipe,{RACINE}");
        a.ajouter(
            "cn=lecteurs,ou=urbex",
            "groupOfNames",
            &[("member", &equipe)],
        );
        let posix = [("gidNumber", "5000"), ("memberUid", "carol")];
        a.ajouter("cn=posix,ou=urbex", "posixGroup", &posix);
        Some(a)
    }

    fn admin(&self) -> ldap3::LdapConn {
        let url = format!("ldap://{}:{}", self.adresse, self.port);
        let mut c = ldap3::LdapConn::new(&url).unwrap();
        let r = c.simple_bind("cn=admin,dc=example,dc=org", &self.secret);
        r.unwrap().success().unwrap();
        c
    }

    fn ajouter(&self, dn: &str, classe: &str, attributs: &[(&str, &str)]) {
        use std::collections::HashSet;
        let mut l = vec![("objectClass", HashSet::from([classe]))];
        for (k, v) in attributs {
            match l.iter_mut().find(|(c, _)| c == k) {
                Some((_, s)) => drop(s.insert(v)),
                None => l.push((k, HashSet::from([*v]))),
            }
        }
        let r = self.admin().add(&format!("{dn},dc=example,dc=org"), l);
        r.unwrap().success().unwrap();
    }

    /// Opens an encrypted port in front of the directory, with this certificate.
    fn chiffrer(&self, pem: &str) -> u16 {
        let config = urbex_core::tls::config_port(pem, &Default::default()).unwrap();
        let port = port_libre();
        let cible = (self.adresse.clone(), self.port);
        std::thread::spawn(move || {
            let r = tokio::runtime::Runtime::new().unwrap();
            r.block_on(async move {
                let ecoute = tokio::net::TcpListener::bind(("127.0.0.1", port)).await;
                let ecoute = ecoute.unwrap();
                let recevoir = tokio_rustls::TlsAcceptor::from(config);
                loop {
                    let (flux, _) = ecoute.accept().await.unwrap();
                    let (recevoir, cible) = (recevoir.clone(), cible.clone());
                    tokio::spawn(async move {
                        let Ok(mut client) = recevoir.accept(flux).await else {
                            return;
                        };
                        let mut serveur = tokio::net::TcpStream::connect(cible).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut serveur).await;
                    });
                }
            })
        });
        assert!(attendre(10, || TcpStream::connect(("127.0.0.1", port)).is_ok()));
        port
    }
}

#[test]
fn un_annuaire_ouvre_des_sessions() {
    let Some(ldap) = Annuaire::ouvrir() else {
        return;
    };
    let n = Noeud::preparer("annuaire", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let conf = "/servicesNS/nobody/system/configs/conf-authentication";
    let ecrire = |chemin: &str, champs: &[(&str, &str)]| {
        let l = champs.iter().map(|(k, v)| format!("{k}={}", encoder(v)));
        let l: Vec<String> = l.collect();
        n.api(&cle, "POST", &format!("{conf}{chemin}"), &l.join("&"))
    };
    let entrer = |nom: &str, secret: &str| {
        let corps = format!(
            "output_mode=json&username={}&password={}",
            encoder(nom),
            encoder(secret)
        );
        n.appel(n.port, "POST", "/services/auth/login", "", &corps)
            .0
    };

    // A strategy without what it needs, or unknown, is refused.
    let port = ldap.port.to_string();
    let (code, r) = ecrire("", &[("name", "corp"), ("host", &ldap.adresse)]);
    assert_eq!(code, 400, "{r}");
    let (code, r) = ecrire(
        "/authentication",
        &[("authType", "LDAP"), ("authSettings", "nul")],
    );
    assert_eq!(code, 400, "{r}");
    let (code, r) = ecrire("/authentication", &[("authType", "Scripted")]);
    assert_eq!(code, 400, "{r}");
    let strategie = [
        ("name", "corp"),
        ("host", ldap.adresse.as_str()),
        ("port", &port),
        ("bindDN", "cn=admin,dc=example,dc=org"),
        ("bindDNpassword", &ldap.secret),
        ("userBaseDN", RACINE),
        ("userBaseFilter", "objectClass=inetOrgPerson"),
        ("userNameAttribute", "uid"),
        ("realNameAttribute", "cn"),
        ("groupBaseDN", RACINE),
        ("groupNameAttribute", "cn"),
        ("groupMemberAttribute", "member"),
    ];
    let (code, r) = ecrire("", &strategie);
    assert_eq!(code, 201, "{r}");
    assert_eq!(r["entry"][0]["content"]["bindDNpassword"], "********");
    let ecrit = n.lire_etc("system/local/authentication.conf");
    assert!(ecrit.contains("bindDNpassword = $7$"), "{ecrit}");
    assert_eq!(entrer("alice", "alice-secret"), 401);
    let (code, r) = ecrire(
        "/authentication",
        &[("authType", "LDAP"), ("authSettings", "corp")],
    );
    assert_eq!(code, 200, "{r}");

    // No role: nobody gets in yet.
    assert_eq!(entrer("alice", "alice-secret"), 401);
    let groupes = "/services/admin/LDAP-groups";
    assert_eq!(n.noms(&cle, groupes), ["admins", "equipe", "lecteurs"]);
    let donner = |groupe: &str, roles: &str| {
        let chemin = format!("{groupes}/corp%2C{groupe}");
        n.api(&cle, "POST", &chemin, &format!("roles={roles}"))
    };
    let (code, r) = donner("admins", "admin");
    assert_eq!(code, 200, "{r}");
    let e = &r["entry"][0];
    assert_eq!(e["id"], "/services/admin/LDAP-groups/corp%2Cadmins");
    assert_eq!(e["content"]["roles"], json!(["admin"]));
    assert_eq!(e["content"]["users"].as_array().unwrap().len(), 3);
    assert_eq!(donner("equipe", "user&roles=power").0, 200);
    assert_eq!(donner("lecteurs", "db_connect_user").0, 200);
    assert_eq!(donner("equipe", "nul").0, 400);
    let ecrit = n.lire_etc("system/local/authentication.conf");
    assert!(ecrit.contains("power = equipe"), "{ecrit}");

    for (nom, secret, attendu) in [
        ("alice", "alice-secret", 200),
        ("ALICE", "alice-secret", 200),
        ("alice", "autre", 401),
        ("alice", "", 401),
        ("", "", 401),
        ("*", "alice-secret", 401),
        ("alice)(uid=*", "alice-secret", 401),
        ("bob", "bob-secret", 200),
        // Without a group, an account does not get in.
        ("carol", "carol-secret", 401),
        // A local name stays local, and a name does not leave its folder.
        ("admin", "faux-secret", 401),
        ("ADMIN", "faux-secret", 401),
        ("a/b", "chemin-secret", 401),
        ("admin", SECRET, 200),
    ] {
        assert_eq!(entrer(nom, secret), attendu, "{nom} / {secret}");
    }
    let users = "/services/authentication/users";
    assert_eq!(n.noms(&cle, users), ["admin", "alice", "bob"]);
    let compte = |nom: &str| {
        let (code, r) = n.api(&cle, "GET", &format!("{users}/{nom}"), "");
        assert_eq!(code, 200, "{r}");
        r["entry"][0]["content"].clone()
    };
    let bob = compte("bob");
    assert_eq!(bob["type"], "LDAP");
    assert_eq!(bob["realname"], "Bob (Paris) Été");
    assert_eq!(bob["email"], "bob@example.org");
    assert_eq!(bob["roles"], json!(["power", "user"]));

    // What the directory holds is not changed here; the time zone is.
    let modifier = |corps: &str| n.api(&cle, "POST", &format!("{users}/bob"), corps).0;
    assert_eq!(modifier("roles=admin"), 400);
    assert_eq!(modifier("password=motdepasse"), 400);
    assert_eq!(modifier("tz=Europe/Paris"), 200);

    // `Basic`, as scripts do.
    let basic = |secret: &str| {
        use std::fmt::Write as _;
        let mut brut = String::new();
        let jeton = base64(format!("bob:{secret}").as_bytes());
        write!(
            brut,
            "GET {users} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Basic {jeton}\r\n\r\n"
        )
        .unwrap();
        let mut flux = TcpStream::connect(("127.0.0.1", n.port)).unwrap();
        flux.write_all(brut.as_bytes()).unwrap();
        let mut r = String::new();
        flux.read_to_string(&mut r).unwrap();
        r.split_whitespace().nth(1).unwrap().parse::<u16>().unwrap()
    };
    assert_eq!(basic("autre"), 401);
    assert_eq!((basic("bob-secret"), basic("bob-secret")), (200, 200));

    // Groups contained in others count if asked.
    let (code, r) = ecrire("/corp", &[("nestedGroups", "1")]);
    assert_eq!(code, 200, "{r}");
    let cle_de_bob = n.connecter("bob", "bob-secret");
    assert_eq!(
        compte("bob")["roles"],
        json!(["db_connect_user", "power", "user"])
    );
    // A changed role applies to the sessions already open.
    assert_eq!(donner("equipe", "").0, 200);
    assert_eq!(compte("bob")["roles"], json!(["db_connect_user"]));
    // Without a role, the account leaves, and its session with it.
    let contexte = "/services/authentication/current-context";
    assert_eq!(n.api(&cle_de_bob, "GET", contexte, "").0, 200);
    assert_eq!(donner("lecteurs", "").0, 200);
    assert_eq!(n.api(&cle_de_bob, "GET", contexte, "").0, 401);
    assert_eq!(basic("bob-secret"), 401);
    assert_eq!(n.noms(&cle, users), ["admin", "alice"]);

    // Groups that cite names, and not entries.
    let posix = [
        ("groupMemberAttribute", "memberUid"),
        ("groupMappingAttribute", "uid"),
    ];
    assert_eq!(ecrire("/corp", &posix).0, 200);
    assert_eq!(donner("posix", "user").0, 200);
    assert_eq!(entrer("carol", "carol-secret"), 200);
    let retour = [
        ("groupMemberAttribute", "member"),
        ("groupMappingAttribute", "dn"),
    ];
    assert_eq!(ecrire("/corp", &retour).0, 200);

    // Encrypted: only a recognized certificate passes, unless told otherwise.
    let certificats = n.rep.join("certificats");
    urbex_core::tls::creer_certificat(&certificats, &["127.0.0.1".into()]).unwrap();
    let pem = std::fs::read_to_string(certificats.join("server.pem")).unwrap();
    let chiffre = ldap.chiffrer(&pem).to_string();
    let tls = [
        ("SSLEnabled", "1"),
        ("host", "127.0.0.1"),
        ("port", chiffre.as_str()),
    ];
    assert_eq!(ecrire("/corp", &tls).0, 200);
    assert_eq!(entrer("alice", "alice-secret"), 401);
    let (code, r) = n.api(&cle, "GET", groupes, "");
    assert_eq!(code, 400);
    assert!(r.to_string().contains("sslRootCAPath"), "{r}");
    assert_eq!(ecrire("/corp", &[("sslVerifyServerCert", "false")]).0, 200);
    assert_eq!(entrer("alice", "alice-secret"), 200);
    let ca = certificats.join("cacert.pem");
    let sur = [
        ("sslVerifyServerCert", "true"),
        ("sslRootCAPath", ca.to_str().unwrap()),
    ];
    let (code, r) = ecrire("/corp", &sur);
    assert_eq!(code, 200, "{r}");
    assert_eq!(entrer("alice", "alice-secret"), 200);

    // Without a directory, its accounts do not remain.
    let cle_d_alice = n.connecter("alice", "alice-secret");
    assert_eq!(ecrire("/authentication", &[("authType", "Splunk")]).0, 200);
    assert_eq!(n.api(&cle_d_alice, "GET", contexte, "").0, 401);
    assert_eq!(n.noms(&cle, users), ["admin"]);
}

fn base64(octets: &[u8]) -> String {
    const L: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for t in octets.chunks(3) {
        let n = t.iter().fold(0u32, |n, o| n << 8 | u32::from(*o)) << (8 * (3 - t.len()));
        for i in 0..4 {
            match i <= t.len() {
                true => out.push(L[(n >> (18 - 6 * i) & 63) as usize] as char),
                false => out.push('='),
            }
        }
    }
    out
}

/// What an identity provider answers for `nom`, the assertion signed.
fn reponse_saml(demande: &str, port: u16, nom: &str, groupe: &str) -> String {
    let s = urbex_core::saml::signature::Signataire::lire(CLE_SAML, "").unwrap();
    let instant = |ecart: i64| {
        let d = chrono::Utc::now() + chrono::Duration::seconds(ecart);
        d.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    };
    let (avant, apres) = (instant(-60), instant(60));
    let assertion = |signature: &str| {
        format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\" IssueInstant=\"{avant}\" Version=\"2.0\">\
             <saml:Issuer>https://idp/a</saml:Issuer>{signature}<saml:Subject><saml:NameID>{nom}</saml:NameID>\
             <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData \
             InResponseTo=\"{demande}\" NotOnOrAfter=\"{apres}\" Recipient=\"http://127.0.0.1:{port}/saml/acs\">\
             </saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"{avant}\" \
             NotOnOrAfter=\"{apres}\"><saml:AudienceRestriction><saml:Audience>urbex</saml:Audience></saml:AudienceRestriction>\
             </saml:Conditions><saml:AuthnStatement AuthnInstant=\"{avant}\"></saml:AuthnStatement><saml:AttributeStatement>\
             <saml:Attribute Name=\"role\"><saml:AttributeValue>{groupe}</saml:AttributeValue></saml:Attribute>\
             </saml:AttributeStatement></saml:Assertion>"
        )
    };
    let a = assertion(&s.envelopper("_a", &assertion("")).unwrap());
    format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"http://127.0.0.1:{port}/saml/acs\" \
         ID=\"_r\" InResponseTo=\"{demande}\" Version=\"2.0\"><samlp:Status><samlp:StatusCode \
         Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status>{a}</samlp:Response>"
    )
}

/// Certificate and key that only serve the tests.
const CLE_SAML: &str = include_str!("../../urbex-core/src/saml/essai.pem");

#[test]
fn un_fournisseur_saml_ouvre_des_sessions() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let n = Noeud::preparer("saml", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let saml = "/services/auth/saml";
    let ouvert = || json_de(&n.appel(n.port, "GET", saml, "", "").1)["enabled"] == true;
    assert!(!ouvert());
    assert_eq!(n.appel(n.port, "POST", saml, "", "").0, 404);

    // The metadata give the settings and store the certificate.
    let certificat = CLE_SAML.split("-----").nth(2).unwrap();
    let xml = format!(
        "<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://idp/a\"><IDPSSODescriptor>\
         <KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>\
         {certificat}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService \
         Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://idp/sso\"/></IDPSSODescriptor></EntityDescriptor>"
    );
    let corps = format!("idpMetadataPayload={}", encoder(&xml));
    let import = "/services/admin/SAML-idp-metadata";
    assert_eq!(n.appel(n.port, "POST", import, "", &corps).0, 401);
    let (code, r) = n.api(&cle, "POST", import, &corps);
    assert_eq!(code, 200, "{r}");
    let c = &r["entry"][0]["content"];
    assert_eq!(c["issuerId"], "https://idp/a");
    let conf = "/servicesNS/nobody/system/configs/conf-authentication";
    let ecrire =
        |chemin: &str, champs: &str| n.api(&cle, "POST", &format!("{conf}{chemin}"), champs);
    let reglages = format!(
        "name=idp&entityId=urbex&issuerId=https://idp/a&idpSSOUrl=https://idp/sso&idpCertPath={}\
         &signAuthnRequest=0&redirectPort=0&fqdn=http://127.0.0.1:{}",
        c["idpCertPath"].as_str().unwrap(),
        n.port
    );
    let (code, r) = ecrire("", &reglages);
    assert_eq!(code, 201, "{r}");
    let (code, r) = ecrire("/authentication", "authType=SAML&authSettings=nul");
    assert_eq!(code, 400, "{r}");
    let (code, r) = ecrire("/authentication", "authType=SAML&authSettings=idp");
    assert_eq!(code, 200, "{r}");
    assert!(ouvert());
    let groupes = "/services/admin/SAML-groups";
    let (code, r) = n.api(
        &cle,
        "POST",
        groupes,
        "name=exploitants&roles=user&roles=power",
    );
    assert_eq!(code, 201, "{r}");
    assert_eq!(n.noms(&cle, groupes), ["exploitants"]);
    assert_eq!(n.api(&cle, "POST", groupes, "name=x&roles=nul").0, 400);

    // A request: what the browser keeps, and the name the provider sees.
    let demander = || {
        let (code, r) = n.appel(n.port, "POST", saml, "", "");
        assert_eq!(code, 200, "{r}");
        let r = json_de(&r);
        assert_eq!(r["url"], "https://idp/sso");
        let d = STANDARD
            .decode(r["fields"]["SAMLRequest"].as_str().unwrap())
            .unwrap();
        let d = String::from_utf8(d).unwrap();
        let id = d.split(" ID=\"").nth(1).unwrap().split('"').next().unwrap();
        (r["state"].as_str().unwrap().to_string(), id.to_string())
    };
    // The return from the provider: the code given to the browser.
    let rendre = |xml: &str| {
        let corps = format!("SAMLResponse={}", encoder(&STANDARD.encode(xml)));
        let mut flux = TcpStream::connect(("127.0.0.1", n.port)).unwrap();
        write!(
            flux,
            "POST /saml/acs HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: \
             application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{corps}",
            corps.len()
        )
        .unwrap();
        let mut r = String::new();
        flux.read_to_string(&mut r).unwrap();
        assert!(r.starts_with("HTTP/1.1 303"), "{r}");
        let suite = r.split("/#saml=").nth(1).unwrap();
        suite.split("\r\n").next().unwrap().to_string()
    };
    let finir = |code: &str, etat: &str| {
        let corps = format!("code={code}&state={etat}");
        let (code, r) = n.appel(n.port, "POST", &format!("{saml}/session"), "", &corps);
        (
            code,
            json_de(&r)["sessionKey"].as_str().unwrap_or("").to_string(),
        )
    };

    let (etat, id) = demander();
    let bonne = reponse_saml(&id, n.port, "Alice", "exploitants");
    let code = rendre(&bonne);
    assert_ne!(code, "refused");
    let (statut, cle_d_alice) = finir(&code, &etat);
    assert_eq!(statut, 200);
    let contexte = "/services/authentication/current-context";
    let (statut, r) = n.api(&cle_d_alice, "GET", contexte, "");
    assert_eq!(statut, 200, "{r}");
    assert_eq!(r["entry"][0]["content"]["username"], "alice");
    assert_eq!(r["entry"][0]["content"]["roles"], json!(["power", "user"]));
    // Neither the code nor the response serves twice.
    assert_eq!(finir(&code, &etat).0, 400);
    assert_eq!(rendre(&bonne), "refused");

    // Another browser does not have the `state`: the code is of no use to it.
    let (etat, id) = demander();
    let (autre, _) = demander();
    let code = rendre(&reponse_saml(&id, n.port, "alice", "exploitants"));
    assert_eq!(finir(&code, &autre).0, 400);
    assert_eq!(finir(&code, &etat).0, 400);

    // Invented request, local name, group without a role, `admin` come from the
    // provider.
    let faux = format!("_{}", "0".repeat(77));
    assert_eq!(
        rendre(&reponse_saml(&faux, n.port, "alice", "exploitants")),
        "refused"
    );
    for (nom, groupe) in [
        ("ADMIN", "exploitants"),
        ("zoe", "nul"),
        ("mallory", "admin"),
    ] {
        let r = reponse_saml(&demander().1, n.port, nom, groupe);
        assert_eq!(rendre(&r), "refused", "{nom}");
    }
    let falsifiee = reponse_saml(&demander().1, n.port, "alice", "exploitants");
    assert_eq!(
        rendre(&falsifiee.replace("exploitants", "admin")),
        "refused"
    );
    let users = "/services/authentication/users";
    assert_eq!(n.noms(&cle, users), ["admin", "alice"]);

    // A removed role closes the session already open.
    let un = format!("{groupes}/exploitants");
    assert_eq!(n.api(&cle, "DELETE", &un, "").0, 200);
    assert_eq!(n.api(&cle_d_alice, "GET", contexte, "").0, 401);
    assert_eq!(n.noms(&cle, users), ["admin"]);
}

/// A forwarder for a test.
fn forwarder(port: u16, jeton: &str, tls: bool) -> urbex_core::s2s::envoi::Groupe {
    use urbex_core::s2s::envoi::{Groupe, Moi, Reglages};
    use urbex_core::tls::{config_client, Confiance};
    let confiance = Confiance {
        verifier: false,
        ..Default::default()
    };
    let r = Reglages {
        nom: "essai".into(),
        serveurs: vec!["127.0.0.1:1".into(), format!("127.0.0.1:{port}")],
        jeton: jeton.into(),
        accuses: true,
        chiffre: tls.then(|| config_client(&confiance).unwrap()),
        tour: Duration::from_secs(3600),
        fenetre: 1 << 20,
    };
    let moi = Moi {
        nom: "web01".into(),
        guid: "G-1".into(),
        version: "1.0".into(),
        os: "Linux".into(),
    };
    Groupe::new(r, moi)
}

fn lignes(texte: &str) -> Vec<urbex_core::ingest::RawLine> {
    use urbex_core::event::FieldValue;
    use urbex_core::ingest::{EventMeta, RawLine};
    let meta = EventMeta {
        index: "main".into(),
        host: "web01".into(),
        source: "/var/log/app.log".into(),
        sourcetype: "app".into(),
    };
    let mut l = RawLine::new(texte, meta);
    l.fields
        .insert("zone".into(), FieldValue::Str("nord".into()));
    vec![l]
}

#[test]
fn les_forwarders_de_splunk_sont_recus() {
    let (clair, chiffre) = (port_libre(), port_libre());
    let n = Noeud::preparer(
        "splunktcp",
        &[(
            "apps/essai/local/inputs.conf",
            &format!(
                "[splunktcp://{clair}]\n[splunktcp-ssl:{chiffre}]\n\
                 [splunktcptoken://un]\ntoken = J-1\n"
            ),
        )],
    );
    let mut n = n.demarrer();
    let cle = n.connecter("admin", SECRET);
    // Without the token, nothing gets in.
    let intrus = forwarder(clair, "J-2", false);
    let _ = intrus.envoyer(&lignes("2026-12-30 08:00:00 intrus\n"));
    let g = forwarder(clair, "J-1", false);
    g.envoyer(&lignes(
        "2026-12-30 08:00:01 un\n  suite\n2026-12-30 08:00:02 deux\n",
    ))
    .unwrap();
    g.enregistrer();
    let s = forwarder(chiffre, "J-1", true);
    s.envoyer(&lignes("2026-12-30 08:00:03 trois\n")).unwrap();
    s.enregistrer();
    let q = "search index=main earliest=0 zone=nord | sort _time | table _raw host source";
    assert!(attendre(20, || n.compter(&cle, q) == 3));
    let l = n.chercher(&cle, q);
    assert_eq!(l[0]["_raw"], "2026-12-30 08:00:01 un\n  suite");
    assert_eq!(
        (&l[2]["host"], &l[2]["source"]),
        (&json!("web01"), &json!("/var/log/app.log"))
    );
    // The server restarts: what is not acknowledged goes again, only once.
    n.arreter();
    let envoi = std::thread::spawn(move || {
        while g.envoyer(&lignes("2026-12-30 08:00:04 quatre\n")).is_err() {
            std::thread::sleep(Duration::from_millis(200));
        }
        g.enregistrer();
        g
    });
    n.relancer();
    let _g = envoi.join().unwrap();
    let cle = n.connecter("admin", SECRET);
    assert!(attendre(20, || n.compter(&cle, q) == 4));
    // The receiver itself writes the line that makes the forwarder known.
    let vu = "search index=_internal group=tcpin_connections hostname=web01 fwdType=urbex";
    assert!(attendre(45, || n.compter(&cle, vu) > 0));
}

#[test]
fn les_ports_des_forwarders_se_reglent_par_l_api() {
    let port = port_libre();
    let n = Noeud::preparer("splunktcp-api", &[]).demarrer();
    let cle = n.connecter("admin", SECRET);
    let base = "/services/data/inputs/tcp/cooked";
    let (code, v) = n.api(&cle, "POST", base, &format!("name={port}"));
    assert_eq!(code, 201, "{v}");
    assert_eq!(n.noms(&cle, base), [port.to_string()]);
    let ouvert = || TcpStream::connect(("127.0.0.1", port)).is_ok();
    assert!(attendre(10, ouvert));
    // The same port does not also serve in plain text.
    let (code, v) = n.api(
        &cle,
        "POST",
        "/services/data/inputs/tcp/raw",
        &format!("name={port}"),
    );
    assert_eq!(code, 400, "{v}");
    assert!(v.to_string().contains("already used"), "{v}");
    let (code, _) = n.api(&cle, "POST", &format!("{base}/{port}/disable"), "");
    assert_eq!(code, 200);
    assert!(attendre(10, || !ouvert()));
    let (code, _) = n.api(&cle, "DELETE", &format!("{base}/{port}"), "");
    assert_eq!(code, 200);
    assert!(n.noms(&cle, base).is_empty());
}
