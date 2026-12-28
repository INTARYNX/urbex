//! PostgreSQL. Une requete de l'utilisateur se lit dans une transaction en lecture seule, par
//! un curseur : seule une instruction `SELECT` ou `VALUES` y passe.

use super::dialecte::{self, Dialecte};
use super::{Base, Classe, Colonne, Connexion, Rangee};
use crate::tls::{config_client, Confiance};
use anyhow::{anyhow, Context, Result};
use postgres::config::SslMode;
use postgres::types::{Kind, Type};
use postgres::{Client, Config, NoTls, SimpleQueryMessage};
use std::path::Path;
use std::time::Duration;

/// Lignes demandees a chaque lecture du curseur.
const LOT: usize = 10_000;

pub struct Postgres(Client);

/// Texte de l'erreur, avec l'indication du serveur.
fn dire(e: postgres::Error) -> anyhow::Error {
    match e.as_db_error() {
        Some(d) => match d.hint() {
            Some(h) => anyhow!("{} ({h})", d.message()),
            None => anyhow!("{}", d.message()),
        },
        None => anyhow!(e),
    }
}

fn classe(t: &Type) -> Classe {
    if let Kind::Domain(t) = t.kind() {
        return classe(t);
    }
    if let Kind::Enum(_) = t.kind() {
        return Classe::Texte;
    }
    match *t {
        Type::INT2 | Type::INT4 | Type::INT8 => Classe::Entier,
        Type::NUMERIC => Classe::Decimal,
        Type::FLOAT8 => Classe::Double,
        Type::FLOAT4 => Classe::Simple,
        Type::TEXT | Type::VARCHAR | Type::NAME => Classe::Texte,
        Type::DATE => Classe::Date,
        Type::TIMESTAMP | Type::TIMESTAMPTZ => Classe::Instant,
        Type::BOOL => Classe::Booleen,
        _ => Classe::Autre,
    }
}

impl Postgres {
    pub fn ouvrir(
        c: &Connexion,
        mot_de_passe: &str,
        autorite: Option<&Path>,
        delai: u64,
    ) -> Result<Postgres> {
        let mut config = Config::new();
        config
            .host(&c.hote)
            .port(c.port.unwrap_or(5432))
            .dbname(&c.base)
            .user(&c.utilisateur)
            .password(mot_de_passe)
            .application_name("urbex")
            .connect_timeout(Duration::from_secs(10));
        let client = if c.ssl {
            let autorite = autorite
                .map(|f| std::fs::read(f).with_context(|| format!("lecture de {}", f.display())))
                .transpose()?;
            let tls = config_client(&Confiance {
                autorite,
                verifier: true,
            })?;
            config.ssl_mode(SslMode::Require);
            config.connect(tokio_postgres_rustls::MakeRustlsConnect::new(
                tls.as_ref().clone(),
            ))
        } else {
            config.ssl_mode(SslMode::Disable).connect(NoTls)
        };
        let mut client = client.map_err(dire)?;
        // Les dates s'ecrivent en ISO et en UTC, les flottants au plus court.
        client
            .batch_execute(&format!(
                "SET statement_timeout = {}; SET TIME ZONE 'UTC'; SET DateStyle = 'ISO'; \
                 SET extra_float_digits = 1; SET standard_conforming_strings = on",
                delai.saturating_mul(1000).min(i32::MAX as u64)
            ))
            .map_err(dire)?;
        Ok(Postgres(client))
    }
}

impl Base for Postgres {
    fn dialecte(&self) -> &'static dyn Dialecte {
        &dialecte::Postgres
    }

    fn decrire(&mut self, sql: &str) -> Result<Vec<Colonne>> {
        // La preparation refuse plusieurs instructions : aucun `COMMIT` ne peut
        // donc sortir de la transaction en lecture seule.
        let s = self.0.prepare(sql).map_err(dire)?;
        Ok(s.columns()
            .iter()
            .map(|c| Colonne {
                situee: *c.type_() == Type::TIMESTAMPTZ,
                ..Colonne::new(c.name(), classe(c.type_()))
            })
            .collect())
    }

    fn lire(&mut self, sql: &str, max: usize) -> Result<Vec<Rangee>> {
        let booleens: Vec<bool> = self
            .decrire(sql)?
            .iter()
            .map(|c| c.classe == Classe::Booleen)
            .collect();
        let mut t = self
            .0
            .build_transaction()
            .read_only(true)
            .start()
            .map_err(dire)?;
        t.batch_execute(&format!("DECLARE urbex NO SCROLL CURSOR FOR {sql}"))
            .map_err(dire)?;
        let mut out: Vec<Rangee> = Vec::new();
        while out.len() < max {
            let n = LOT.min(max - out.len());
            let avant = out.len();
            let l = t
                .simple_query(&format!("FETCH {n} FROM urbex"))
                .map_err(dire)?;
            for m in l {
                let SimpleQueryMessage::Row(r) = m else {
                    continue;
                };
                let valeur = |(i, est_bool): (usize, &bool)| match r.get(i) {
                    Some("t") if *est_bool => Some("true".to_string()),
                    Some("f") if *est_bool => Some("false".to_string()),
                    v => v.map(String::from),
                };
                out.push(booleens.iter().enumerate().map(valeur).collect());
            }
            if out.len() - avant < n {
                break;
            }
        }
        // Rien n'a ete ecrit : la transaction s'annule en sortant.
        Ok(out)
    }

    fn ecrire(&mut self, textes: &[String]) -> Result<()> {
        // Annulee en sortant si elle n'aboutit pas.
        let mut t = self.0.transaction().map_err(dire)?;
        for s in textes {
            t.batch_execute(s).map_err(dire)?;
        }
        t.commit().map_err(dire)
    }
}
