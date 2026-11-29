#![forbid(unsafe_code)]
//! Lightweight pure-Rust collaborative CRDT sync server (`zeus-sync`).

use std::{path::PathBuf, process::ExitCode};
use zeus_core::collab::{CrdtLog, MutationKind, SyncAuthConfig, SyncClient, ZeusSyncServer};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut listen = "127.0.0.1:23457".to_owned();
    let mut token: Option<String> = None;
    let mut tokens_spec: Option<String> = None;
    let mut persist_dir: Option<PathBuf> = None;
    let mut self_test = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = v;
                } else {
                    eprintln!("--listen requires HOST:PORT");
                    return ExitCode::FAILURE;
                }
            }
            "--token" => {
                if let Some(v) = args.next() {
                    token = Some(v);
                } else {
                    eprintln!("--token requires SECRET");
                    return ExitCode::FAILURE;
                }
            }
            "--tokens" => {
                if let Some(v) = args.next() {
                    tokens_spec = Some(v);
                } else {
                    eprintln!("--tokens requires 'tok1=viewer,tok2=analyst,tok3=admin'");
                    return ExitCode::FAILURE;
                }
            }
            "--persist-dir" => {
                if let Some(v) = args.next() {
                    persist_dir = Some(PathBuf::from(v));
                } else {
                    eprintln!("--persist-dir requires DIRECTORY");
                    return ExitCode::FAILURE;
                }
            }
            "--self-test" => self_test = true,
            "-h" | "--help" => {
                println!(
                    "zeus-sync [--listen 127.0.0.1:23457] [--token SECRET] [--tokens SPEC] [--persist-dir DIR] [--self-test]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let mut auth_cfg = SyncAuthConfig::from_token_and_env(token.clone());
    if let Some(spec) = tokens_spec {
        match SyncAuthConfig::parse_tokens_spec(&spec) {
            Ok(parsed) => {
                for (tok, role) in parsed {
                    auth_cfg.scoped_tokens.insert(tok, role);
                }
            }
            Err(e) => {
                eprintln!("Invalid --tokens specification: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if self_test {
        let srv = match ZeusSyncServer::spawn_with_config("127.0.0.1:0", auth_cfg, persist_dir) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("zeus-sync self-test spawn failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let client = SyncClient::new(srv.url(), token);
        if let Err(e) = client.health() {
            eprintln!("zeus-sync self-test health failed: {e}");
            return ExitCode::FAILURE;
        }
        let mut a = CrdtLog::new("selftest_sha256", "alice");
        a.record_local(
            1,
            MutationKind::SetComment {
                address: 0x1000,
                comment: "self-test".into(),
            },
        );
        if let Err(e) = client.push(&a) {
            eprintln!("zeus-sync self-test push failed: {e}");
            return ExitCode::FAILURE;
        }
        let mut b = CrdtLog::new("selftest_sha256", "bob");
        match client.pull(&mut b, None) {
            Ok(pull) if pull.accepted == 1 && b.project() == a.project() => {
                println!("zeus-sync self-test passed on {}", srv.addr);
                srv.shutdown();
                return ExitCode::SUCCESS;
            }
            Ok(pull) => {
                eprintln!("zeus-sync self-test unexpected pull: {pull:?}");
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("zeus-sync self-test pull failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    match ZeusSyncServer::spawn_with_config(&listen, auth_cfg, persist_dir) {
        Ok(srv) => {
            println!("zeus-sync listening on http://{}", srv.addr);
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Err(e) => {
            eprintln!("zeus-sync failed to start on {listen}: {e}");
            ExitCode::FAILURE
        }
    }
}
