//! Tests d'integration du serveur Urbex.
//!
//! Ils demarrent le serveur sur un port libre, ingerent des evenements,
//! lancent des recherches et verifient les reponses de l'API. Chaque test
//! utilise son propre repertoire de donnees, nettoye apres usage.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use urbex_core::http::HttpClient;

/// Repertoire de travail d'un test, sous la cible Cargo.
fn rep_test(nom: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-integration")
        .join(nom);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Le binaire du serveur, compile par Cargo avant le test.
fn binaire() -> PathBuf {
    let mut chemin = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    chemin.pop();
    chemin.pop();
    chemin.join("target/debug/urbex")
}

/// Configuration de test : un compte admin et un role « power ».
fn ecrire_conf(rep: &Path) {
    let etc = rep.join("etc/system/default");
    std::fs::create_dir_all(&etc).unwrap();
    let hash = hash_admin();
    std::fs::write(
        etc.join("users.conf"),
        format!(
            "[admin]\npassword = {hash}\nrole = admin\n\n[analyste]\npassword = {hash}\nrole = power\n"
        ),
    )
    .unwrap();
    std::fs::write(
        etc.join("authorization.conf"),
        "[role_admin]\n* = enabled\n\n[role_power]\nsearch = enabled\nlist_indexes = enabled\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("indexes.conf"),
        "[main]\nhomePath = $SPLUNK_DB/main\nmaxBucketSize = 64\n",
    )
    .unwrap();
}

/// Empreinte d'un mot de passe « test », calculee par le binaire lui-meme.
fn hash_admin() -> String {
    let sortie = Command::new(binaire())
        .args(["hash-password", "test"])
        .output()
        .expect("le binaire urbex doit etre compile");
    String::from_utf8_lossy(&sortie.stdout).trim().to_string()
}

/// Le serveur lance pour un test.
struct Serveur {
    enfant: Child,
    port: u16,
}

impl Serveur {
    /// Demarre le serveur et attend qu'il reponde.
    fn demarrer(rep: &Path) -> Serveur {
        let port = port_libre();
        Serveur::demarrer_sur(rep, port)
    }

    /// Demarre le serveur sur un port impose (redemarrage d'un noeud).
    fn demarrer_sur(rep: &Path, port: u16) -> Serveur {
        let mut enfant = Command::new(binaire())
            .args([
                "--data",
                rep.join("data").to_str().unwrap(),
                "--etc",
                rep.join("etc").to_str().unwrap(),
                "serve",
                "--bind",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("le serveur doit demarrer");

        let debut = Instant::now();
        while debut.elapsed() < Duration::from_secs(20) {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Serveur { enfant, port };
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Le serveur n a pas repondu : on l arrete et on le recolte avant de
        // paniquer, sans quoi le processus fils resterait zombie.
        let _ = enfant.kill();
        let _ = enfant.wait();
        panic!("le serveur n'a pas demarre");
    }

    /// Arrete le processus (rolling upgrade) ; le port peut etre reutilise.
    fn arreter(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }

    /// Demarre le serveur en HTTPS avec un certificat auto-signe localhost.
    ///
    /// Renvoie le serveur et le certificat PEM, a passer comme CA au client.
    fn demarrer_tls(rep: &Path) -> (Serveur, Vec<u8>) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.pem();
        let key_pem = signing_key.serialize_pem();
        let cert_path = rep.join("server.crt");
        let key_path = rep.join("server.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let etc = rep.join("etc/system/default");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("server.conf"),
            format!(
                "[ssl]\ncert = {}\nkey = {}\n",
                cert_path.display(),
                key_path.display()
            ),
        )
        .unwrap();
        let port = port_libre();
        let mut enfant = Command::new(binaire())
            .args([
                "--data",
                rep.join("data").to_str().unwrap(),
                "--etc",
                rep.join("etc").to_str().unwrap(),
                "serve",
                "--bind",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("le serveur doit demarrer");

        let debut = Instant::now();
        while debut.elapsed() < Duration::from_secs(20) {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return (Serveur { enfant, port }, cert_pem.into_bytes());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = enfant.kill();
        let _ = enfant.wait();
        panic!("le serveur TLS n'a pas demarre");
    }

    /// Envoie une requete HTTP et renvoie le code et le corps.
    fn requete(
        &self,
        methode: &str,
        chemin: &str,
        entetes: &[(&str, &str)],
        corps: Option<&str>,
    ) -> (u16, String) {
        let mut flux = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        flux.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut requete =
            format!("{methode} {chemin} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (cle, valeur) in entetes {
            requete.push_str(&format!("{cle}: {valeur}\r\n"));
        }
        let corps = corps.unwrap_or("");
        requete.push_str(&format!("Content-Length: {}\r\n\r\n", corps.len()));
        flux.write_all(requete.as_bytes()).unwrap();
        flux.write_all(corps.as_bytes()).unwrap();
        flux.flush().unwrap();

        let mut brut = Vec::new();
        flux.read_to_end(&mut brut).unwrap();
        let texte = String::from_utf8_lossy(&brut).to_string();
        let (tete, corps) = texte.split_once("\r\n\r\n").unwrap_or((texte.as_str(), ""));
        let code = tete
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, corps.to_string())
    }

    /// Connexion : renvoie la cle de session.
    fn connecter(&self, utilisateur: &str, mot_de_passe: &str) -> String {
        let (code, corps) = self.requete(
            "POST",
            "/services/auth/login",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(&format!("username={utilisateur}&password={mot_de_passe}")),
        );
        assert_eq!(code, 200, "connexion refusee : {corps}");
        let reponse: Value = serde_json::from_str(&corps).unwrap();
        reponse["sessionKey"].as_str().unwrap().to_string()
    }

    /// Appelle l'API de recherche en formulaire, comme un client de Splunk.
    fn formulaire(&self, cle: &str, chemin: &str, corps: &str) -> (u16, String) {
        self.requete(
            "POST",
            chemin,
            &[
                ("Authorization", &format!("Splunk {cle}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(corps),
        )
    }

    fn lire(&self, cle: &str, chemin: &str) -> (u16, String) {
        self.requete(
            "GET",
            chemin,
            &[("Authorization", &format!("Splunk {cle}"))],
            None,
        )
    }

    /// Soumet une recherche et renvoie ses lignes.
    fn lignes(&self, cle: &str, requete: &str) -> Vec<Value> {
        let corps = format!("output_mode=json&search={}", encoder(requete));
        let (code, corps) = self.formulaire(cle, "/services/search/jobs", &corps);
        assert_eq!(code, 201, "recherche refusee : {corps}");
        let sid: Value = serde_json::from_str(&corps).unwrap();
        let job = format!("/services/search/jobs/{}", sid["sid"].as_str().unwrap());

        // Le job est asynchrone : on attend son achèvement.
        for _ in 0..100 {
            let (code, corps) = self.lire(cle, &job);
            assert_eq!(code, 200, "job introuvable : {corps}");
            let reponse: Value = serde_json::from_str(&corps).unwrap();
            if reponse["entry"][0]["content"]["isDone"] == true {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let (code, corps) = self.lire(cle, &format!("{job}/results?output_mode=json&count=0"));
        assert_eq!(code, 200, "resultats refuses : {corps}");
        let reponse: Value = serde_json::from_str(&corps).unwrap();
        reponse["results"].as_array().unwrap().clone()
    }

    fn rechercher(&self, cle: &str, requete: &str) -> usize {
        self.lignes(cle, requete).len()
    }
}

/// Encode une valeur de formulaire.
fn encoder(texte: &str) -> String {
    texte
        .bytes()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => (c as char).to_string(),
            c => format!("%{c:02X}"),
        })
        .collect()
}

impl Drop for Serveur {
    fn drop(&mut self) {
        let _ = self.enfant.kill();
        let _ = self.enfant.wait();
    }
}

/// Reserve un port libre et le rend au systeme.
fn port_libre() -> u16 {
    let ecouteur = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecouteur.local_addr().unwrap().port();
    drop(ecouteur);
    port
}

/// Configuration d'un noeud de cluster : compte admin, index qui roule a
/// chaque ecriture (maxBuckets = 0) et stanza [clustering].
fn ecrire_conf_cluster(rep: &Path, clustering: &str) {
    ecrire_conf(rep);
    let etc = rep.join("etc/system/default");
    std::fs::write(
        etc.join("server.conf"),
        format!("[clustering]\n{clustering}"),
    )
    .unwrap();
    std::fs::write(
        etc.join("indexes.conf"),
        "[main]\nhomePath = $SPLUNK_DB/main\nmaxBucketSize = 64\nmaxBuckets = 0\n",
    )
    .unwrap();
}

/// Identifiants des buckets immuables d'un serveur (etat different de hot).
fn buckets_immuables(serveur: &Serveur, cle: &str, index: &str) -> Vec<String> {
    let (code, corps) = serveur.requete(
        "GET",
        &format!("/services/data/indexes/{index}/buckets"),
        &[("Authorization", &format!("Urbex {cle}"))],
        None,
    );
    assert_eq!(code, 200, "buckets refuses : {corps}");
    let v: Value = serde_json::from_str(&corps).unwrap();
    v["entry"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter(|r| r["state"] != "hot")
                .filter_map(|r| r["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Attend qu'une condition soit vraie (au plus `secondes`).
fn attendre(secondes: u64, mut condition: impl FnMut() -> bool) -> bool {
    let debut = Instant::now();
    while debut.elapsed() < Duration::from_secs(secondes) {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    condition()
}

/// Envoie des evenements par la collecte HEC.
fn collecter(serveur: &Serveur, nombre: usize) {
    for i in 1..=nombre {
        let corps = json!({
            "index": "main",
            "host": "web01",
            "sourcetype": "access_combined",
            "event": format!("GET /page{i} 200"),
            "fields": {
                "uri": format!("/page{i}"),
                "status": 200,
                "client_ip": format!("10.0.0.{i}"),
                "method": "GET",
                "bytes": 100 + i,
            }
        })
        .to_string();
        let (code, _) = serveur.requete(
            "POST",
            "/services/collector/event",
            &[("Content-Type", "application/json")],
            Some(&corps),
        );
        assert_eq!(code, 200, "collecte refusee");
    }
    // L'indexation est asynchrone : on laisse le temps au pipeline.
    std::thread::sleep(Duration::from_millis(1500));
}

#[test]
fn ingestion_et_recherche_sont_coherentes() {
    let rep = rep_test("flux");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);

    collecter(&serveur, 4);
    let cle = serveur.connecter("admin", "test");

    // Tous les evenements indexes sont retrouves.
    assert_eq!(serveur.rechercher(&cle, "search index=main"), 4);

    // Les champs envoyes par la collecte sont indexes.
    assert_eq!(
        serveur.rechercher(&cle, "search index=main | stats count by status"),
        1
    );
    assert_eq!(serveur.rechercher(&cle, "search index=main uri=/page2"), 1);
}

#[test]
fn l_authentification_refuse_les_mauvais_mots_de_passe() {
    let rep = rep_test("auth");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);

    let (code, _) = serveur.requete(
        "POST",
        "/services/auth/login",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some("username=admin&password=faux"),
    );
    assert_eq!(code, 401, "un mot de passe faux doit etre refuse");

    // Sans session, la route est fermee.
    let (code, _) = serveur.requete("GET", "/services/data/indexes", &[], None);
    assert_eq!(code, 401);
}

#[test]
fn les_capacites_sont_verifiees() {
    let rep = rep_test("rbac");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);

    let analyste = serveur.connecter("analyste", "test");
    // Le role « power » peut chercher et lister les index.
    assert_eq!(
        serveur
            .requete(
                "GET",
                "/services/data/indexes",
                &[("Authorization", &format!("Urbex {analyste}"))],
                None
            )
            .0,
        200
    );
    // Mais pas lister les comptes.
    let (code, corps) = serveur.requete(
        "GET",
        "/services/auth/users",
        &[("Authorization", &format!("Urbex {analyste}"))],
        None,
    );
    assert_eq!(
        code, 403,
        "la capacite list_users doit etre refusee : {corps}"
    );
}

#[test]
fn le_journal_d_audit_trace_les_actions() {
    let rep = rep_test("audit");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);

    let cle = serveur.connecter("admin", "test");
    let (_, corps) = serveur.requete(
        "GET",
        "/services/audit/events?count=20",
        &[("Authorization", &format!("Urbex {cle}"))],
        None,
    );
    let reponse: Value = serde_json::from_str(&corps).unwrap();
    let entrees = reponse["entry"].as_array().unwrap();
    assert!(!entrees.is_empty(), "le journal doit contenir la connexion");
    let connexion = entrees
        .iter()
        .find(|e| e["action"] == "login" && e["result"] == "success");
    assert!(
        connexion.is_some(),
        "la connexion doit etre tracee : {corps}"
    );
}

#[test]
fn les_evenements_sont_visibles_dans_le_journal_d_audit() {
    let rep = rep_test("audit-events");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);

    let cle = serveur.connecter("admin", "test");
    collecter(&serveur, 2);
    serveur.rechercher(&cle, "search index=main");

    let (_, corps) = serveur.requete(
        "GET",
        "/services/audit/events?count=50",
        &[("Authorization", &format!("Urbex {cle}"))],
        None,
    );
    let reponse: Value = serde_json::from_str(&corps).unwrap();
    let entrees = reponse["entry"].as_array().unwrap();
    let recherche = entrees
        .iter()
        .find(|e| e["action"] == "search" && e["result"] == "success");
    assert!(
        recherche.is_some(),
        "la recherche doit etre tracee : {corps}"
    );
}

#[test]
fn le_cli_ingere_et_recherche() {
    let rep = rep_test("cli");
    ecrire_conf(&rep);
    let fichier = rep.join("evenements.log");
    std::fs::write(
        &fichier,
        "127.0.0.1 - - [24/Jun/2016:18:11:03 +0200] \"GET /index.html HTTP/1.1\" 200 1234 \"-\" \"curl/7.0\"\n",
    )
    .unwrap();

    let ingestion = Command::new(binaire())
        .args([
            "--data",
            rep.join("data").to_str().unwrap(),
            "--etc",
            rep.join("etc").to_str().unwrap(),
            "ingest",
            "--file",
            fichier.to_str().unwrap(),
            "--index",
            "main",
            "--host",
            "web01",
            "--sourcetype",
            "access_combined",
        ])
        .output()
        .expect("l'ingestion doit s'executer");
    assert!(
        ingestion.status.success(),
        "ingestion en echec : {}",
        String::from_utf8_lossy(&ingestion.stderr)
    );

    let recherche = Command::new(binaire())
        .args([
            "--data",
            rep.join("data").to_str().unwrap(),
            "--etc",
            rep.join("etc").to_str().unwrap(),
            "query",
            "search index=main | stats count",
        ])
        .output()
        .expect("la recherche doit s'executer");
    assert!(
        recherche.status.success(),
        "recherche en echec : {}",
        String::from_utf8_lossy(&recherche.stderr)
    );
    let sortie = String::from_utf8_lossy(&recherche.stdout);
    assert!(
        sortie.trim() == r#"{"count":"1"}"#,
        "la sortie doit contenir le compte : {sortie}"
    );
}

#[test]
fn hash_password_ne_touche_pas_au_repertoire_de_donnees() {
    let rep = rep_test("hash");
    let data = rep.join("data");
    let etc = rep.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    let sortie = Command::new(binaire())
        .args([
            "--data",
            data.to_str().unwrap(),
            "--etc",
            etc.to_str().unwrap(),
            "hash-password",
            "secret",
        ])
        .output()
        .expect("hash-password doit s'executer");
    assert!(sortie.status.success());
    assert!(String::from_utf8_lossy(&sortie.stdout).starts_with("pbkdf2-sha256$"));
    assert!(
        !data.exists(),
        "hash-password ne doit creer ni ouvrir le repertoire de donnees"
    );
}

#[test]
fn les_jobs_se_controlent_et_les_metriques_sont_exposees() {
    let rep = rep_test("jobs");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);
    let cle = serveur.connecter("admin", "test");

    // Les deux adresses de Splunk servent les memes jobs.
    for base in ["/services/search/jobs", "/services/search/v2/jobs"] {
        let (code, corps) = serveur.formulaire(
            &cle,
            base,
            "output_mode=json&exec_mode=blocking&search=%7C%20makeresults",
        );
        assert_eq!(code, 201, "soumission refusee : {corps}");
        let sid = serde_json::from_str::<Value>(&corps).unwrap()["sid"]
            .as_str()
            .unwrap()
            .to_string();
        let job = format!("{base}/{sid}");
        // « blocking » ne repond qu'une fois la recherche finie.
        let (_, corps) = serveur.lire(&cle, &job);
        let etat = serde_json::from_str::<Value>(&corps).unwrap()["entry"][0]["content"].clone();
        assert_eq!(etat["dispatchState"], "DONE", "{corps}");
        assert_eq!(etat["resultCount"], 1, "{corps}");

        for (action, attendu, texte) in [
            ("touch", 200, "Search job touched."),
            ("finalize", 200, "Search job finalized."),
            ("voler", 400, "Unknown action."),
            ("cancel", 200, "Search job cancelled."),
            ("cancel", 404, "Unknown sid."),
        ] {
            let (code, corps) = serveur.formulaire(
                &cle,
                &format!("{job}/control"),
                &format!("output_mode=json&action={action}"),
            );
            assert_eq!(
                (code, corps.contains(texte)),
                (attendu, true),
                "{action} : {corps}"
            );
        }
        assert_eq!(serveur.lire(&cle, &job).0, 404);
    }

    // Sans output_mode, Splunk repond en XML.
    let (code, corps) =
        serveur.formulaire(&cle, "/services/search/jobs", "search=%7C%20makeresults");
    assert_eq!(code, 201);
    assert!(corps.contains("<sid>"), "{corps}");
    let (code, corps) = serveur.formulaire(
        &cle,
        "/services/search/jobs",
        "search=%7C%20crosstab%20a%20b",
    );
    assert_eq!(code, 400);
    assert!(
        corps.contains("<msg type=\"FATAL\">Unknown search command 'crosstab'.</msg>"),
        "{corps}"
    );

    // Les metriques Prometheus sont exposees.
    let (code, corps) = serveur.lire(&cle, "/metrics");
    assert_eq!(code, 200);
    assert!(
        corps.contains("urbex_uptime_seconds"),
        "metriques absentes : {corps}"
    );
}

#[test]
fn l_export_renvoie_les_resultats_sans_job() {
    let rep = rep_test("export");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);

    collecter(&serveur, 3);
    let cle = serveur.connecter("admin", "test");
    let exporter = |corps: &str| serveur.formulaire(&cle, "/services/search/jobs/export", corps);

    let (code, corps) = exporter("search=search%20index%3Dmain&output_mode=csv");
    assert_eq!(code, 200, "export refuse : {corps}");
    assert!(
        corps.starts_with("\"_serial\",\"_time\",source,"),
        "en-tete CSV inattendu : {corps}"
    );
    assert_eq!(
        corps.lines().count(),
        4,
        "trois evenements attendus : {corps}"
    );

    // En JSON, un objet par ligne.
    let (code, corps) = exporter("search=search%20index%3Dmain&output_mode=json");
    assert_eq!(code, 200, "export refuse : {corps}");
    let lignes: Vec<Value> = corps
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lignes.len(), 3);
    assert_eq!(lignes[2]["lastrow"], true);
    assert_eq!(lignes[0]["result"]["index"], "main");

    // Sans output_mode, du XML.
    let (_, corps) = exporter("search=search%20index%3Dmain%20%7C%20stats%20count");
    assert!(corps.contains("<value><text>3</text></value>"), "{corps}");

    // Sans session, sans requete ou avec un GET, l'export est refuse.
    let (code, _) = serveur.requete(
        "POST",
        "/services/search/jobs/export",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some("search=search%20index%3Dmain"),
    );
    assert_eq!(code, 401, "un export sans session doit etre refuse");
    assert_eq!(exporter("output_mode=json").0, 400);
    assert_eq!(
        serveur
            .lire(&cle, "/services/search/jobs/export?search=x")
            .0,
        405
    );
}

#[test]
fn le_master_complete_ses_resultats_par_ceux_des_pairs() {
    let rep = rep_test("cluster-recherche");
    let (rep_pair, rep_master) = (rep.join("pair"), rep.join("master"));
    let (port_pair, port_master) = (port_libre(), port_libre());
    ecrire_conf(&rep_pair);
    ecrire_conf(&rep_master);
    let clustering = |rep: &Path, texte: String| {
        std::fs::write(
            rep.join("etc/system/default/server.conf"),
            format!("[clustering]\npass4SymmKey = secret\n{texte}\n"),
        )
        .unwrap();
    };
    clustering(
        &rep_pair,
        format!("mode = peer\nmaster_uri = http://127.0.0.1:{port_master}"),
    );
    clustering(
        &rep_master,
        format!("mode = master\npeers = http://127.0.0.1:{port_pair}\nreplication_factor = 1\nsearch_factor = 2"),
    );
    let master = Serveur::demarrer_sur(&rep_master, port_master);
    let pair = Serveur::demarrer_sur(&rep_pair, port_pair);
    // Un evenement commun, deux propres au pair, un propre au master.
    let commun = r#"{"time":1700000000,"index":"main","event":"code=200 commun"}"#;
    let envoyer = |s: &Serveur, corps: String| {
        let (code, corps) = s.requete(
            "POST",
            "/services/collector/event",
            &[("Content-Type", "application/json")],
            Some(&corps),
        );
        assert_eq!(code, 200, "{corps}");
    };
    envoyer(
        &master,
        format!(
            "{commun}{}",
            r#"{"time":1700000001,"index":"main","event":"code=200 m"}"#
        ),
    );
    envoyer(
        &pair,
        format!(
            "{commun}{}{}",
            r#"{"time":1700000002,"index":"main","event":"code=500 p1"}"#,
            r#"{"time":1700000003,"index":"main","event":"code=200 p2"}"#
        ),
    );
    let cle = master.connecter("admin", "test");
    assert!(
        attendre(20, || master.rechercher(&cle, "search index=main") == 4),
        "quatre evenements distincts attendus"
    );
    let lignes = master.lignes(&cle, "search index=main | stats count by code");
    assert_eq!(
        Value::Array(lignes),
        json!([{ "code": "200", "count": "3" }, { "code": "500", "count": "1" }])
    );
}

#[test]
fn le_cli_verifie_une_requete_et_liste_les_index() {
    let rep = rep_test("cli-spl");
    ecrire_conf(&rep);
    let data = rep.join("data");
    let etc = rep.join("etc");

    // La commande « spl » analyse la requete sans lire l index.
    let verification = Command::new(binaire())
        .args([
            "--data",
            data.to_str().unwrap(),
            "--etc",
            etc.to_str().unwrap(),
            "spl",
            "search index=main | stats count by status",
        ])
        .output()
        .expect("la verification doit s executer");
    assert!(
        verification.status.success(),
        "verification en echec : {}",
        String::from_utf8_lossy(&verification.stderr)
    );
    let sortie = String::from_utf8_lossy(&verification.stdout);
    assert!(
        sortie.contains("requete valide"),
        "sortie inattendue : {sortie}"
    );

    // Une requete invalide est refusee.
    let invalide = Command::new(binaire())
        .args([
            "--data",
            data.to_str().unwrap(),
            "--etc",
            etc.to_str().unwrap(),
            "spl",
            "search index=main | commande_inconnue",
        ])
        .output()
        .expect("la verification doit s executer");
    assert!(
        !invalide.status.success(),
        "une requete invalide doit echouer"
    );

    // La liste des index fonctionne.
    let liste = Command::new(binaire())
        .args([
            "--data",
            data.to_str().unwrap(),
            "--etc",
            etc.to_str().unwrap(),
            "list",
            "indexes",
        ])
        .output()
        .expect("la liste doit s executer");
    assert!(liste.status.success());
    let sortie = String::from_utf8_lossy(&liste.stdout);
    assert!(
        sortie.contains("main"),
        "index absent de la liste : {sortie}"
    );
}

#[test]
fn les_jetons_d_api_donnent_un_acces_de_longue_duree() {
    let rep = rep_test("jetons");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);
    let cle = serveur.connecter("admin", "test");
    let entete = format!("Urbex {cle}");

    // Emission d un jeton.
    let (code, corps) = serveur.requete(
        "POST",
        "/services/auth/tokens",
        &[
            ("Authorization", entete.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some("{}"),
    );
    assert_eq!(code, 201, "emission refusee : {corps}");
    let token = serde_json::from_str::<serde_json::Value>(&corps).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let entete_jeton = format!("Urbex {token}");

    // Le jeton donne acces a une route protegee.
    let (code, corps) = serveur.requete(
        "GET",
        "/services/data/indexes",
        &[("Authorization", entete_jeton.as_str())],
        None,
    );
    assert_eq!(code, 200, "le jeton doit donner acces : {corps}");

    // La liste ne montre jamais le jeton en clair.
    let (code, corps) = serveur.requete(
        "GET",
        "/services/auth/tokens",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert_eq!(code, 200);
    assert!(
        !corps.contains(&token),
        "le jeton ne doit pas etre renvoye en clair : {corps}"
    );

    // Revocation.
    let (code, corps) = serveur.requete(
        "DELETE",
        &format!("/services/auth/tokens/{token}"),
        &[("Authorization", entete.as_str())],
        None,
    );
    assert_eq!(code, 200, "revocation refusee : {corps}");

    // Apres revocation, le jeton est refuse.
    let (code, _) = serveur.requete(
        "GET",
        "/services/data/indexes",
        &[("Authorization", entete_jeton.as_str())],
        None,
    );
    assert_eq!(code, 401, "un jeton revoque doit etre refuse");
}

#[test]
fn les_index_et_les_tables_se_gerent_par_l_api() {
    let rep = rep_test("gestion");
    ecrire_conf(&rep);
    let serveur = Serveur::demarrer(&rep);
    let cle = serveur.connecter("admin", "test");
    let entete = format!("Urbex {cle}");

    // Creation d'un index.
    let (code, corps) = serveur.requete(
        "POST",
        "/services/data/indexes",
        &[
            ("Authorization", entete.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"name":"web_prod"}"#),
    );
    assert_eq!(code, 200, "creation d index refusee : {corps}");

    // Un nom reserve est refuse.
    let (code, _) = serveur.requete(
        "POST",
        "/services/data/indexes",
        &[
            ("Authorization", entete.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"name":"main"}"#),
    );
    assert_eq!(code, 400, "un nom reserve doit etre refuse");

    // L'index cree apparait dans la liste, puis disparait apres suppression.
    let (_, corps) = serveur.requete(
        "GET",
        "/services/data/indexes",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert!(corps.contains("web_prod"), "index absent : {corps}");

    let (code, corps) = serveur.requete(
        "DELETE",
        "/services/data/indexes/web_prod",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert_eq!(code, 200, "suppression refusee : {corps}");

    let (_, corps) = serveur.requete(
        "GET",
        "/services/data/indexes",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert!(
        !corps.contains("web_prod"),
        "index encore present : {corps}"
    );

    // Une table de correspondance peut etre ecrite puis relue.
    let (code, corps) = serveur.requete(
        "POST",
        "/services/kvstore/tables/vendeurs",
        &[
            ("Authorization", entete.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"columns":["code","nom"],"rows":[["1","Alice"]]}"#),
    );
    assert_eq!(code, 200, "ecriture de table refusee : {corps}");

    let (code, corps) = serveur.requete(
        "GET",
        "/services/kvstore/tables/vendeurs",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert_eq!(code, 200);
    assert!(corps.contains("Alice"), "table absente : {corps}");

    // Les metriques et les tags repondent.
    let (code, corps) = serveur.requete(
        "GET",
        "/services/server/metrics",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert_eq!(code, 200);
    assert!(corps.contains("uptime_ms"), "metriques absentes : {corps}");

    let (code, _) = serveur.requete(
        "GET",
        "/services/tags",
        &[("Authorization", entete.as_str())],
        None,
    );
    assert_eq!(code, 200);
}

#[test]
fn le_serveur_sert_l_api_en_https() {
    let rep = rep_test("tls");
    ecrire_conf(&rep);
    let (serveur, cert_pem) = Serveur::demarrer_tls(&rep);

    // Sans la CA, le certificat auto-signe est refuse.
    let sans_ca = HttpClient::from_url(&format!("https://localhost:{}", serveur.port)).unwrap();
    let err = sans_ca
        .post(
            "/services/auth/login",
            "application/x-www-form-urlencoded",
            b"username=admin&password=test",
        )
        .unwrap_err();
    let message = format!("{err:#}").to_lowercase();
    assert!(
        message.contains("certificate") || message.contains("certificat"),
        "erreur TLS attendue : {message}"
    );

    // Avec la CA, la connexion et la session fonctionnent.
    let client = HttpClient::from_url(&format!("https://localhost:{}", serveur.port))
        .unwrap()
        .with_ca_pem(&cert_pem);
    let reponse = client
        .post(
            "/services/auth/login",
            "application/x-www-form-urlencoded",
            b"username=admin&password=test",
        )
        .unwrap();
    assert_eq!(
        reponse.status,
        200,
        "connexion refusee : {}",
        reponse.body_text()
    );
    let corps: Value = serde_json::from_str(&reponse.body_text()).unwrap();
    let cle = corps["sessionKey"].as_str().unwrap().to_string();
    let authentifie = client.with_token(Some(cle));
    let reponse = authentifie
        .post(
            "/services/search/jobs",
            "application/x-www-form-urlencoded",
            b"search=search%20index%3Dmain",
        )
        .unwrap();
    assert_eq!(
        reponse.status,
        201,
        "recherche refusee : {}",
        reponse.body_text()
    );

    // Une requete en clair sur le port TLS ne donne pas de reponse HTTP.
    let mut clair = HttpClient::from_url(&format!("http://127.0.0.1:{}", serveur.port)).unwrap();
    clair.timeout = Duration::from_secs(3);
    let err = clair.post_json("/services/auth/login", "{}").unwrap_err();
    assert!(!err.to_string().is_empty());
}

/// Verifie que chaque pair detient exactement les buckets que le placement
/// RF=1 lui attribue.
#[allow(clippy::too_many_arguments)]
fn placement_respecte(
    buckets: &[String],
    config: &urbex_core::cluster::ClusterConfig,
    peer1_url: &str,
    peer1: &Serveur,
    cle_peer1: &str,
    peer2_url: &str,
    peer2: &Serveur,
    cle_peer2: &str,
) -> bool {
    use std::collections::HashSet;
    let attendu_p1: HashSet<String> = buckets
        .iter()
        .filter(|id| urbex_core::cluster::choose_peers(config, id) == [peer1_url])
        .cloned()
        .collect();
    let attendu_p2: HashSet<String> = buckets
        .iter()
        .filter(|id| urbex_core::cluster::choose_peers(config, id) == [peer2_url])
        .cloned()
        .collect();
    let actuel_p1: HashSet<String> = buckets_immuables(peer1, cle_peer1, "main")
        .into_iter()
        .collect();
    let actuel_p2: HashSet<String> = buckets_immuables(peer2, cle_peer2, "main")
        .into_iter()
        .collect();
    actuel_p1 == attendu_p1 && actuel_p2 == attendu_p2
}

#[test]
fn le_cluster_repartit_et_survit_a_une_mise_a_jour_roulante() {
    use std::collections::HashSet;
    let rep = rep_test("cluster");
    let master_rep = rep.join("master");
    let peer1_rep = rep.join("peer1");
    let peer2_rep = rep.join("peer2");
    let master_port = port_libre();
    let peer1_port = port_libre();
    let peer2_port = port_libre();
    let peer1_url = format!("http://127.0.0.1:{peer1_port}");
    let peer2_url = format!("http://127.0.0.1:{peer2_port}");
    let secret = "s3cret-cluster";

    ecrire_conf_cluster(
        &master_rep,
        &format!(
            "mode = master\npeers = {peer1_url}, {peer2_url}\nreplication_factor = 1\nsearch_factor = 1\npass4SymmKey = {secret}\n"
        ),
    );
    for peer_rep in [&peer1_rep, &peer2_rep] {
        ecrire_conf_cluster(
            peer_rep,
            &format!(
                "mode = peer\nmaster_uri = http://127.0.0.1:{master_port}\npass4SymmKey = {secret}\n"
            ),
        );
    }

    let master = Serveur::demarrer_sur(&master_rep, master_port);
    let cle_master = master.connecter("admin", "test");
    // Le pair 2 reste arrete au depart : les buckets qui lui sont designes
    // doivent partir en repli chez le pair 1.
    let mut peer1 = Serveur::demarrer_sur(&peer1_rep, peer1_port);
    let cle_peer1 = peer1.connecter("admin", "test");

    collecter(&master, 6);
    // Le roulement suit l'ingestion asynchrone et la replication synchrone.
    assert!(
        attendre(20, || {
            buckets_immuables(&master, &cle_master, "main").len() == 6
        }),
        "le master doit avoir six buckets immuables"
    );
    let buckets_initiaux = buckets_immuables(&master, &cle_master, "main");
    assert!(
        attendre(15, || {
            buckets_immuables(&peer1, &cle_peer1, "main").len() >= 6
        }),
        "le pair 1 doit recevoir toutes les copies en repli"
    );

    // Le pair 2 arrive : son demarrage demande au master un rebalancement.
    let peer2 = Serveur::demarrer_sur(&peer2_rep, peer2_port);
    let cle_peer2 = peer2.connecter("admin", "test");
    let config = urbex_core::cluster::ClusterConfig {
        mode: "master".into(),
        peers: vec![peer1_url.clone(), peer2_url.clone()],
        replication_factor: 1,
        secret: Some(secret.to_string()),
        ..Default::default()
    };
    assert!(
        attendre(15, || placement_respecte(
            &buckets_initiaux,
            &config,
            &peer1_url,
            &peer1,
            &cle_peer1,
            &peer2_url,
            &peer2,
            &cle_peer2
        )),
        "le rebalancement doit appliquer le placement RF=1"
    );
    assert_eq!(master.rechercher(&cle_master, "search index=main"), 6);

    // Rolling upgrade : on arrete le pair 1, on continue d'ingerer, puis on
    // le redemarre ; les copies manquees doivent etre rattrapees.
    peer1.arreter();
    collecter(&master, 4);
    assert!(
        attendre(20, || {
            buckets_immuables(&master, &cle_master, "main").len() == 10
        }),
        "le master doit avoir dix buckets immuables"
    );
    let buckets_apres = buckets_immuables(&master, &cle_master, "main");
    let anciens: HashSet<String> = buckets_initiaux.into_iter().collect();
    let nouveaux: Vec<String> = buckets_apres
        .iter()
        .filter(|id| !anciens.contains(*id))
        .cloned()
        .collect();
    assert_eq!(nouveaux.len(), 4);
    assert!(
        attendre(15, || {
            let copie_p2: HashSet<String> = buckets_immuables(&peer2, &cle_peer2, "main")
                .into_iter()
                .collect();
            nouveaux.iter().all(|id| copie_p2.contains(id))
        }),
        "le pair 2 doit recevoir les nouveaux buckets pendant l'arret du pair 1"
    );

    let peer1 = Serveur::demarrer_sur(&peer1_rep, peer1_port);
    let cle_peer1 = peer1.connecter("admin", "test");
    assert!(
        attendre(20, || placement_respecte(
            &buckets_apres,
            &config,
            &peer1_url,
            &peer1,
            &cle_peer1,
            &peer2_url,
            &peer2,
            &cle_peer2
        )),
        "le redemarrage du pair doit retablir la repartition"
    );
    assert_eq!(master.rechercher(&cle_master, "search index=main"), 10);
}
