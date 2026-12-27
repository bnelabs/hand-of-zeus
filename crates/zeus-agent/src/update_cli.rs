#![forbid(unsafe_code)]
//! CLI handler for `zeus update` / `zeus-headless update`.

use crate::CliOutput;
use serde_json::json;
use std::{
    ffi::OsString,
    io::{self, BufRead, Write},
};
use zeus_core::updater::{self, ApplyOutcome, UpdateSource};

const UPDATE_USAGE: &str = "\
Usage: zeus update [--check] [--yes | -y] [--force] [--source auto|github|gitlab] [--json]
  --check                  Check for a newer release without downloading
  --yes, -y                Apply update without interactive confirmation
  --force                  Download/reinstall even if already on the latest version
  --source auto|github|gitlab  Select release mirror (default: auto)
  --json                   Output structured JSON";

pub(crate) fn run_update_cli(args: impl Iterator<Item = OsString>) -> Result<CliOutput, String> {
    let mut check_only = false;
    let mut yes = false;
    let mut force = false;
    let mut json_mode = false;
    let mut source = UpdateSource::Auto;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let Some(flag) = arg.to_str() else {
            return Err(format!(
                "Invalid non-UTF-8 argument to update.\n{UPDATE_USAGE}"
            ));
        };
        match flag {
            "--check" => check_only = true,
            "--yes" | "-y" => yes = true,
            "--force" => force = true,
            "--json" => json_mode = true,
            "--source" => {
                let value = iter.next().ok_or_else(|| {
                    "Supply a value after --source (auto|github|gitlab).".to_owned()
                })?;
                let text = value
                    .into_string()
                    .map_err(|_| "Expected UTF-8 text after --source.".to_owned())?;
                source = text.parse::<UpdateSource>()?;
            }
            "--help" | "-h" => return Ok(CliOutput::Text(UPDATE_USAGE.to_owned())),
            other => {
                return Err(format!("Unknown update option '{other}'.\n{UPDATE_USAGE}"));
            }
        }
    }

    let check = updater::check_for_updates(source)?;
    if check_only {
        if json_mode {
            return serde_json::to_value(&check)
                .map(CliOutput::Json)
                .map_err(|e| e.to_string());
        }
        return Ok(CliOutput::Text(format_check_text(&check)));
    }

    if !check.update_available && !force {
        if json_mode {
            return Ok(CliOutput::Json(json!({
                "status": "up_to_date",
                "check": check,
            })));
        }
        return Ok(CliOutput::Text(format!(
            "Hand of Zeus is up to date ({}).",
            check.current_version
        )));
    }

    if !yes && !json_mode {
        let asset_name = check
            .selected_asset
            .as_ref()
            .map(|a| a.name.as_str())
            .unwrap_or("none");
        let mut stderr = io::stderr().lock();
        write!(
            stderr,
            "Proceed with update {} -> {} ({asset_name}) from {}? [y/N] ",
            check.current_version, check.latest_tag, check.source
        )
        .map_err(|e| e.to_string())?;
        stderr.flush().map_err(|e| e.to_string())?;

        let mut reply = String::new();
        io::stdin()
            .lock()
            .read_line(&mut reply)
            .map_err(|e| format!("Could not read confirmation: {e}"))?;
        let accepted = matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !accepted {
            return Ok(CliOutput::Text("Update cancelled.".into()));
        }
    }

    let outcome = updater::apply_update(&check, None)?;
    if json_mode {
        return Ok(CliOutput::Json(json!({
            "status": "updated",
            "check": check,
            "outcome": outcome,
        })));
    }
    Ok(CliOutput::Text(format_outcome_text(&check, &outcome)))
}

fn format_check_text(check: &updater::UpdateCheck) -> String {
    let mut out = String::new();
    out.push_str(&format!("Current version: {}\n", check.current_version));
    out.push_str(&format!(
        "Latest version:  {} ({})\n",
        check.latest_version, check.latest_tag
    ));
    out.push_str(&format!(
        "Status:          {}\n",
        if check.update_available {
            "update available"
        } else {
            "up to date"
        }
    ));
    out.push_str(&format!("Source:          {}\n", check.source));
    out.push_str(&format!(
        "Install kind:    {}\n",
        check.install_kind.label()
    ));
    if let Some(asset) = &check.selected_asset {
        out.push_str(&format!("Package:         {}\n", asset.name));
    }
    out.push_str(&format!("Release page:    {}", check.release_url));
    out
}

fn format_outcome_text(check: &updater::UpdateCheck, outcome: &ApplyOutcome) -> String {
    match outcome {
        ApplyOutcome::ReplacedInPlace {
            updated_binaries,
            target_dir,
            sha256,
            ..
        } => {
            format!(
                "Updated to {} in {} ({}).\nSHA-256 verified: {}\nRestart Hand of Zeus to use the new version.",
                check.latest_tag,
                target_dir.display(),
                updated_binaries.join(", "),
                &sha256[..16.min(sha256.len())]
            )
        }
        ApplyOutcome::LaunchedInstaller {
            sha256, message, ..
        }
        | ApplyOutcome::OpenedInstaller {
            sha256, message, ..
        } => {
            format!(
                "{message}\nSHA-256 verified: {}",
                &sha256[..16.min(sha256.len())]
            )
        }
        ApplyOutcome::DownloadedPackage {
            path,
            sha256,
            install_command,
        } => {
            format!(
                "Downloaded verified package to {}.\nSHA-256 verified: {}\nRun:\n  {install_command}",
                path.display(),
                &sha256[..16.min(sha256.len())]
            )
        }
    }
}
