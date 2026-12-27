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

/// Repond `codes` tour a tour, puis 200 ; rend (chemin, jeton, corps).
fn indexeur(ecoute: TcpListener, codes: Vec<u16>) -> Receiver<(String, String, String)> {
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
            let code = codes.next().unwrap_or(200);
            let r =
                format!("HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
            l.get_mut().write_all(r.as_bytes()).unwrap();
            let corps = String::from_utf8(corps).unwrap();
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
