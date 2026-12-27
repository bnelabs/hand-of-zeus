#![forbid(unsafe_code)]

use std::process::ExitCode;
use zeus_stub::NativeProcessHandle;
use zeus_stub::remote_stub::{StubTargetState, ZeusStubServer};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut listen = "127.0.0.1:23456".to_owned();
    let mut arch = std::env::consts::ARCH.to_owned();
    let mut self_test = false;
    let mut attach_pid: Option<u32> = None;
    let mut spawn_path: Option<String> = None;
    let mut spawn_args: Vec<String> = Vec::new();
    let mut explicit_consent = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--self-test" => self_test = true,
            "--consent" => explicit_consent = true,
            "--attach" => {
                if let Some(v) = args.next()
                    && let Ok(pid) = v.parse::<u32>()
                {
                    attach_pid = Some(pid);
                } else {
                    eprintln!("--attach requires numeric <pid>");
                    return ExitCode::FAILURE;
                }
            }
            "--spawn" => {
                if let Some(v) = args.next() {
                    spawn_path = Some(v);
                } else {
                    eprintln!("--spawn requires <path>");
                    return ExitCode::FAILURE;
                }
            }
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = v;
                }
            }
            "--arch" => {
                if let Some(v) = args.next() {
                    arch = v;
                }
            }
            "--" => {
                spawn_args.extend(args);
                break;
            }
            "-V" | "--version" => {
                println!("zeus-stub {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!(
                    "zeus-stub [--listen 127.0.0.1:23456] [--arch arm64|x86_64] [--self-test] [--attach <pid> --consent] [--spawn <path> --consent [-- args...]]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(pid) = attach_pid {
        match NativeProcessHandle::attach(pid, explicit_consent)
            .and_then(|h| ZeusStubServer::spawn_live(&listen, h))
        {
            Ok(srv) => {
                println!("zeus-stub live-attached pid {pid} on {}", srv.addr);
                let sig = zeus_stub::signal::wait_for_shutdown_signal();
                eprintln!("zeus-stub received {sig}, shutting down");
                srv.stop();
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("zeus-stub live attach failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(path) = spawn_path {
        match NativeProcessHandle::spawn_traced(&path, &spawn_args, explicit_consent)
            .and_then(|h| ZeusStubServer::spawn_live(&listen, h))
        {
            Ok(srv) => {
                println!("zeus-stub live-spawned {path} on {}", srv.addr);
                let sig = zeus_stub::signal::wait_for_shutdown_signal();
                eprintln!("zeus-stub received {sig}, shutting down");
                srv.stop();
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("zeus-stub live spawn failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let entry_pc = 0x1000_0400u64;
    let demo_code = if arch.contains("arm64") || arch.contains("aarch64") {
        vec![0x40, 0x05, 0x80, 0xD2, 0xC0, 0x03, 0x5F, 0xD6] // mov x0, #42; ret
    } else {
        vec![0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3] // mov eax, 42; ret
    };
    let state = StubTargetState::demo(&arch, entry_pc, demo_code);

    if self_test {
        match ZeusStubServer::spawn("127.0.0.1:0", state) {
            Ok(srv) => {
                let addr = srv.addr;
                let mut client =
                    match zeus_stub::GdbRspClient::connect(addr, std::time::Duration::from_secs(2))
                    {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("zeus-stub self-test connect failed: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let sup = client.query_supported().unwrap_or_default();
                let info = client.command("qZeus.Info").unwrap_or_default();
                let _ = client.detach();
                srv.stop();
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": sup.contains("zeus-probe+"),
                        "addr": addr.to_string(),
                        "supported": sup,
                        "info": info,
                    })
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("zeus-stub self-test failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    match ZeusStubServer::spawn(&listen, state) {
        Ok(srv) => {
            println!("zeus-stub listening on {}", srv.addr);
            let sig = zeus_stub::signal::wait_for_shutdown_signal();
            eprintln!("zeus-stub received {sig}, shutting down");
            srv.stop();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("zeus-stub failed: {e}");
            ExitCode::FAILURE
        }
    }
}
