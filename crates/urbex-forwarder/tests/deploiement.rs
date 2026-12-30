//! `urbex-forwarder` facing a simulated deployment server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::Duration;
use urbex_core::deploiement::paquet::somme;

/// A tar of a single file.
fn paquet(nom: &str, texte: &str) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..nom.len()].copy_from_slice(nom.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{:011o}", texte.len()).as_bytes());
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[148..156].fill(b' ');
    let somme: u32 = h.iter().map(|o| u32::from(*o)).sum();
    h[148..155].copy_from_slice(format!("{somme:06o}\0").as_bytes());
    let mut o = h.to_vec();
    o.extend(texte.as_bytes());
    o.resize(o.len().div_ceil(512) * 512 + 1024, 0);
    o
}

/// A machine that only has `deploymentclient.conf` receives its inputs, restarts
/// and sends, without installing anything twice.
#[test]
fn une_machine_neuve_recoit_tout_et_envoie() {
    let rep = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-forwarder/neuve");
    let _ = std::fs::remove_dir_all(&rep);
    let local = rep.join("etc/system/local");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(rep.join("a.log"), "bonjour\n").unwrap();
    let ecoute = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ecoute.local_addr().unwrap().port();
    std::fs::write(
        local.join("deploymentclient.conf"),
        format!("[deployment-client]\nphoneHomeIntervalInSecs = 1\n[target-broker:deploymentServer]\ntargetUri = http://127.0.0.1:{port}\n"),
    )
    .unwrap();
    // A single application carries the inputs and the output.
    let conf = format!(
        "[monitor://{}]\nindex = web\n",
        rep.join("a.log").canonicalize().unwrap().display()
    );
    let sortie = format!(
        "[httpout]\nhttpEventCollectorToken = j\nuri = http://127.0.0.1:{port}\nbatchTimeout = 1\n"
    );
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let echappe = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;");
        let (entree, sortie) = (
            paquet("default/inputs.conf", &conf),
            paquet("local/outputs.conf", &sortie),
        );
        let liste = format!("<deployResponse restartSplunkd=\"true\" repositoryLocation=\"$SPLUNK_HOME/etc/apps\">\
                     <serverClass name=\"c\"><app name=\"entree\" checksum=\"{}\" stateOnClient=\"noop\"/>\
                     <app name=\"sortie\" checksum=\"{}\"/></serverClass></deployResponse>", somme(&entree), somme(&sortie));
        for flux in ecoute.incoming().flatten() {
            let mut l = BufReader::new(flux);
            let mut ligne = String::new();
            l.read_line(&mut ligne).unwrap();
            let chemin = ligne.split(' ').nth(1).unwrap_or_default().to_string();
            let mut taille = 0;
            loop {
                let mut h = String::new();
                l.read_line(&mut h).unwrap();
                let Some((nom, v)) = h.trim().split_once(": ") else {
                    break;
                };
                if nom.eq_ignore_ascii_case("content-length") {
                    taille = v.parse().unwrap();
                }
            }
            let mut corps = vec![0; taille];
            l.read_exact(&mut corps).unwrap();
            let corps = String::from_utf8_lossy(&corps).into_owned();
            let message = |t: &str| {
                format!(
                    "<messages status=\"ok\"><message>{}</message></messages>",
                    echappe(t)
                )
            };
            let rep: Vec<u8> = if chemin.contains("/broker/connect/") {
                b"<msg status=\"ok\">id%64</msg>".to_vec()
            } else if chemin.contains("/channel/subscribe/id%2564/") {
                b"<msg status=\"ok\"/>".to_vec()
            } else if chemin.ends_with(":entree") {
                entree.clone()
            } else if chemin.ends_with(":sortie") {
                sortie.clone()
            } else if corps.contains("handshake") {
                message("<tenancy><status>ok</status></tenancy>").into_bytes()
            } else if corps.contains("phonehome") {
                message(&liste).into_bytes()
            } else {
                b"<messages status=\"ok\"/>".to_vec()
            };
            let mut f = l.into_inner();
            let tete = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", rep.len());
            let _ = f.write_all(tete.as_bytes()).and_then(|_| f.write_all(&rep));
            let _ = tx.send((chemin, corps));
        }
    });
    let mut forwarder = Command::new(env!("CARGO_BIN_EXE_urbex-forwarder"))
        .args(["start", "--etc"])
        .arg(rep.join("etc"))
        .arg("--data")
        .arg(rep.join("data"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (mut telecharges, mut bilans, mut connexions, mut recu) = (0, 0, 0, None);
    while let Ok((chemin, corps)) = rx.recv_timeout(Duration::from_secs(30)) {
        telecharges += usize::from(chemin.contains("/streams/deployment"));
        connexions += usize::from(chemin.contains("/connect/"));
        bilans += corps.matches("event=install, status=ok").count();
        if chemin.starts_with("/services/collector/raw") {
            recu = Some((chemin, corps));
            // It has had time to read its list again.
            if connexions == 2 {
                break;
            }
        }
    }
    // The restarted forwarder is the child of the first one, on Windows.
    #[cfg(windows)]
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &forwarder.id().to_string()])
        .output();
    let _ = forwarder.kill();
    let _ = forwarder.wait();
    let (chemin, corps) = recu.expect("un envoi");
    assert!(chemin.contains("index=web"), "{chemin}");
    assert_eq!(corps, "bonjour\n");
    assert_eq!((telecharges, bilans, connexions), (2, 2, 2));
}
