//! Le forwarder face a un indexeur simule.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

struct Forwarder(Child);

impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn lancer(rep: &Path) -> Forwarder {
    Forwarder(
        Command::new(env!("CARGO_BIN_EXE_urbex-forwarder"))
            .env("TZ", "UTC")
            .arg("start")
            .arg("--etc")
            .arg(rep.join("etc"))
            .arg("--data")
            .arg(rep.join("data"))
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// Repond `codes` tour a tour, puis 200 ; rend (chemin, jeton, corps). Les
/// annonces du forwarder sont acceptees a part.
fn indexeur(ecoute: TcpListener, codes: Vec<u16>) -> Receiver<(String, String, String)> {
    recevoir(ecoute, codes, false)
}

fn recevoir(
    ecoute: TcpListener,
    codes: Vec<u16>,
    annonces: bool,
) -> Receiver<(String, String, String)> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut codes = codes.into_iter();
        for flux in ecoute.incoming().flatten() {
            let mut l = BufReader::new(flux);
            let mut ligne = String::new();
            l.read_line(&mut ligne).unwrap();
            let chemin = ligne.split(' ').nth(1).unwrap().to_string();
            let (mut jeton, mut taille) = (String::new(), 0);
            loop {
                let mut h = String::new();
                l.read_line(&mut h).unwrap();
                let Some((nom, v)) = h.trim().split_once(": ") else {
                    break;
                };
                match nom.to_lowercase().as_str() {
                    "authorization" => jeton = v.to_string(),
                    "content-length" => taille = v.parse().unwrap(),
                    _ => {}
                }
            }
            let mut corps = vec![0; taille];
            l.read_exact(&mut corps).unwrap();
            let corps = String::from_utf8(corps).unwrap();
            let annonce = corps.contains("group=tcpin_connections");
            let code = match annonce {
                true => 200,
                false => codes.next().unwrap_or(200),
            };
            let r =
                format!("HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
            l.get_mut().write_all(r.as_bytes()).unwrap();
            if annonce && !annonces {
                continue;
            }
            if tx.send((chemin, jeton, corps)).is_err() {
                return;
            }
        }
    });
    rx
}

#[test]
fn un_refus_est_retente_et_un_redemarrage_ne_renvoie_rien() {
    let rep = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-forwarder/envoi");
    let _ = std::fs::remove_dir_all(&rep);
    let local = rep.join("etc/system/local");
    std::fs::create_dir_all(&local).unwrap();
    let launch = rep.join("etc/splunk-launch.conf");
    std::fs::write(launch, "SPLUNK_BINDIP=127.0.0.1\n").unwrap();
    let journal = rep.join("app.log");
    std::fs::write(&journal, "un\ndeux\n").unwrap();
    let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecoute.local_addr().unwrap().port();
    std::fs::write(
        local.join("inputs.conf"),
        format!(
            "[monitor://{}]\nindex = web\nsourcetype = app\nhost = h1\n",
            journal.display()
        ),
    )
    .unwrap();
    // Le premier indexeur n'existe pas : le second prend le relais.
    std::fs::write(
        local.join("outputs.conf"),
        format!("[httpout]\nhttpEventCollectorToken = abc\nuri = http://127.0.0.1:1, http://127.0.0.1:{port}\nbatchTimeout = 0\n"),
    )
    .unwrap();
    let recus = indexeur(ecoute, vec![503]);
    let suivant = || recus.recv_timeout(Duration::from_secs(30)).unwrap();

    let f = lancer(&rep);
    for _ in 0..2 {
        let (chemin, jeton, corps) = suivant();
        assert!(
            chemin.starts_with("/services/collector/raw?host=h1&source="),
            "{chemin}"
        );
        assert!(chemin.ends_with("&sourcetype=app&index=web"), "{chemin}");
        assert_eq!(
            (jeton.as_str(), corps.as_str()),
            ("Splunk abc", "un\ndeux\n")
        );
    }
    // Le temps d'enregistrer la position.
    std::thread::sleep(Duration::from_millis(500));
    drop(f);
    let mut ouvert = std::fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap();
    ouvert.write_all(b"trois\n").unwrap();
    let _f = lancer(&rep);
    assert_eq!(suivant().2, "trois\n");
    assert!(recus.recv_timeout(Duration::from_secs(3)).is_err());
}

#[test]
fn une_panne_de_l_indexeur_ne_perd_ni_ne_repete_rien() {
    let rep = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-forwarder/panne");
    let _ = std::fs::remove_dir_all(&rep);
    let local = rep.join("etc/system/local");
    std::fs::create_dir_all(&local).unwrap();
    let launch = rep.join("etc/splunk-launch.conf");
    std::fs::write(launch, "SPLUNK_BINDIP=127.0.0.1\n").unwrap();
    let journal = rep.join("app.log");
    std::fs::write(&journal, "2026-12-26 10:00:00 un\n").unwrap();
    let port = {
        let libre = TcpListener::bind("127.0.0.1:0").unwrap();
        libre.local_addr().unwrap().port()
    };
    std::fs::write(
        local.join("inputs.conf"),
        format!("[monitor://{}]\nsourcetype = app\n", journal.display()),
    )
    .unwrap();
    std::fs::write(
        local.join("outputs.conf"),
        format!("[httpout]\nhttpEventCollectorToken = abc\nuri = http://127.0.0.1:{port}\nbatchTimeout = 0\n"),
    )
    .unwrap();
    // L'indexeur est absent, le forwarder redemarre, et le fichier grandit.
    let f = lancer(&rep);
    std::thread::sleep(Duration::from_secs(3));
    drop(f);
    let mut ouvert = std::fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap();
    ouvert
        .write_all(b"2026-12-26 10:00:01 deux\n  suite\n")
        .unwrap();
    let _f = lancer(&rep);
    std::thread::sleep(Duration::from_secs(3));
    let recus = indexeur(TcpListener::bind(("127.0.0.1", port)).unwrap(), Vec::new());
    let mut texte = String::new();
    while let Ok((_, _, corps)) = recus.recv_timeout(Duration::from_secs(8)) {
        // Un envoi ne coupe pas un evenement.
        assert!(corps.starts_with("2026-12-26 "), "{corps}");
        texte += &corps;
        if !texte.ends_with('\n') {
            texte.push('\n');
        }
    }
    assert_eq!(
        texte,
        "2026-12-26 10:00:00 un\n2026-12-26 10:00:01 deux\n  suite\n"
    );
}

#[test]
fn le_forwarder_s_annonce_sous_le_meme_guid() {
    let rep = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-forwarder/annonce");
    let _ = std::fs::remove_dir_all(&rep);
    let local = rep.join("etc/system/local");
    std::fs::create_dir_all(&local).unwrap();
    let launch = rep.join("etc/splunk-launch.conf");
    std::fs::write(launch, "SPLUNK_BINDIP=127.0.0.1\n").unwrap();
    std::fs::write(
        local.join("server.conf"),
        "[general]\nserverName = web-01\n",
    )
    .unwrap();
    let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecoute.local_addr().unwrap().port();
    let journal = rep.join("vide.log");
    std::fs::write(&journal, "").unwrap();
    std::fs::write(
        local.join("inputs.conf"),
        format!("[monitor://{}]\n", journal.display()),
    )
    .unwrap();
    std::fs::write(
        local.join("outputs.conf"),
        format!("[httpout]\nhttpEventCollectorToken = abc\nuri = http://127.0.0.1:{port}\n"),
    )
    .unwrap();
    let recus = recevoir(ecoute, Vec::new(), true);
    let mut guids = Vec::new();
    for _ in 0..2 {
        let _f = lancer(&rep);
        let (chemin, _, corps) = recus.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(chemin, "/services/collector/event");
        for morceau in [
            "\"index\":\"_internal\"",
            "hostname=web-01,",
            "sourceIp=127.0.0.1,",
        ] {
            assert!(corps.contains(morceau), "{morceau} : {corps}");
        }
        let guid = corps.split("guid=").nth(1).unwrap().split(',').next();
        guids.push(guid.unwrap().to_string());
    }
    assert_eq!((guids[0].len(), &guids[0]), (36, &guids[1]));
}

/// Un recepteur S2S : lit une connexion, accuse ou non, rend le texte recu.
fn recepteur(ecoute: &TcpListener, accuse: bool) -> String {
    use urbex_core::s2s::{accuser, ecrire_message, Lecteur, Trame, CAPACITES};
    let (mut flux, _) = ecoute.accept().unwrap();
    flux.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (mut l, mut texte, mut octets) = (Lecteur::d_un_emetteur(), String::new(), [0; 4096]);
    let mut numeros = Vec::new();
    while let Ok(n) = flux.read(&mut octets) {
        if n == 0 {
            break;
        }
        l.ajouter(&octets[..n]).unwrap();
        while let Some(t) = l.suivante().unwrap() {
            match t {
                Trame::Capacites(_) => {
                    let r = ecrire_message(&[("__s2s_control_msg", CAPACITES)]);
                    flux.write_all(&r).unwrap();
                }
                Trame::Evenement(e) => {
                    texte += &String::from_utf8(e.brut).unwrap();
                    numeros.push(e.numero);
                }
                _ => {}
            }
        }
        if !texte.is_empty() && !accuse {
            break;
        }
        flux.write_all(&accuser(&mut numeros, true)).unwrap();
    }
    texte
}

#[test]
fn sans_accuse_tout_est_renvoye_meme_apres_un_redemarrage() {
    let rep = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-forwarder/tcpout");
    let _ = std::fs::remove_dir_all(&rep);
    let local = rep.join("etc/system/local");
    std::fs::create_dir_all(&local).unwrap();
    let launch = rep.join("etc/splunk-launch.conf");
    std::fs::write(launch, "SPLUNK_BINDIP=127.0.0.1\n").unwrap();
    let journal = rep.join("app.log");
    std::fs::write(&journal, "un\ndeux\n").unwrap();
    let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecoute.local_addr().unwrap().port();
    let inputs = format!("[monitor://{}]\nsourcetype = app\n", journal.display());
    std::fs::write(local.join("inputs.conf"), inputs).unwrap();
    let outputs = format!("[tcpout:a]\nserver = 127.0.0.1:{port}\nuseACK = true\n");
    std::fs::write(local.join("outputs.conf"), outputs).unwrap();
    let f = lancer(&rep);
    // La veille peut ouvrir la connexion avant les donnees.
    let suivant = |accuse| loop {
        let t = recepteur(&ecoute, accuse);
        if !t.is_empty() {
            return t.replace('\r', "").trim_end().to_string();
        }
    };
    assert_eq!(suivant(false), "un\ndeux");
    assert_eq!(suivant(false), "un\ndeux");
    drop(f);
    let f = lancer(&rep);
    assert_eq!(suivant(true), "un\ndeux");
    drop(f);
    let mut ouvert = std::fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap();
    ouvert.write_all(b"trois\n").unwrap();
    let _f = lancer(&rep);
    assert_eq!(suivant(true), "trois");
}
