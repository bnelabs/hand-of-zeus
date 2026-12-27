#![forbid(unsafe_code)]

use super::regular_file;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};
use zeus_core::{sha256_hex, sha256_reader};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IviManifest {
    pub domains: Vec<IviDomainSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IviDomainSpec {
    pub name: String,
    pub vintf: Vec<PathBuf>,
    pub init: Vec<PathBuf>,
    pub files_root: Option<PathBuf>,
    pub perfetto_binder_csv: Option<PathBuf>,
    #[serde(default)]
    pub clients: Vec<PathBuf>,
}

#[derive(Serialize)]
pub struct IviReport {
    pub services: Vec<IviService>,
    pub observations: Vec<BinderObservation>,
}

#[derive(Serialize)]
pub struct IviService {
    pub domain: String,
    pub format: String,
    pub interface: String,
    pub instance: String,
    pub versions: Vec<String>,
    pub declarations: Vec<ConfigSource>,
    pub providers: Vec<IviProvider>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ConfigSource {
    pub file: PathBuf,
    pub sha256: String,
    pub line: u32,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct IviProvider {
    pub service: String,
    pub executable: String,
    pub source: ConfigSource,
    pub artifact: Option<IviArtifact>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct IviArtifact {
    pub sha256: String,
    pub size: u64,
    pub elf_machine: Option<u16>,
}

#[derive(Serialize)]
pub struct BinderObservation {
    pub domain: String,
    pub trace_sha256: String,
    pub transaction_id: u64,
    pub client: String,
    pub server: String,
    pub client_time: u64,
    pub server_time: u64,
    pub interface: String,
    pub method: String,
    /// Populated only when the trace and declarations identify a unique instance.
    pub instance: Option<String>,
    pub provider: Option<String>,
}

pub fn inspect_ivi(manifest: &IviManifest, directory: &Path) -> Result<IviReport, String> {
    if manifest.domains.is_empty() || manifest.domains.len() > 64 {
        return Err("Supply 1–64 infotainment domains.".into());
    }
    let mut names = BTreeSet::new();
    let mut report = IviReport {
        services: Vec::new(),
        observations: Vec::new(),
    };
    for spec in &manifest.domains {
        if spec.name.trim().is_empty()
            || !names.insert(&spec.name)
            || spec.vintf.len() > 128
            || spec.init.len() > 128
        {
            return Err("Invalid infotainment domain or configuration file count.".into());
        }
        let root = spec
            .files_root
            .as_ref()
            .map(|path| directory.join(path).canonicalize())
            .transpose()
            .map_err(|e| e.to_string())?;
        if root.as_ref().is_some_and(|root| !root.is_dir()) {
            return Err("Infotainment file root must be a directory.".into());
        }
        let mut declarations = BTreeMap::new();
        for path in &spec.vintf {
            let file = directory.join(path);
            let text = read_text(&file, 2 * 1024 * 1024)?;
            read_vintf(&text, path, &spec.name, &mut declarations)?;
        }
        let mut executables = BTreeMap::<String, Option<IviArtifact>>::new();
        for path in &spec.init {
            let text = read_text(&directory.join(path), 2 * 1024 * 1024)?;
            read_init(&text, path, &mut declarations)?;
        }
        for service in declarations.values_mut() {
            service.providers.sort_unstable();
            service.providers.dedup();
            for provider in &mut service.providers {
                if let Some(root) = &root {
                    let artifact = if let Some(cached) = executables.get(&provider.executable) {
                        cached.clone()
                    } else {
                        let value = identify_file(root, &provider.executable)?;
                        executables.insert(provider.executable.clone(), value.clone());
                        value
                    };
                    provider.artifact = artifact;
                }
            }
        }
        if let Some(trace) = &spec.perfetto_binder_csv {
            let content = read_text(&directory.join(trace), 8 * 1024 * 1024)?;
            read_binder(
                &content,
                &spec.name,
                &declarations,
                &mut report.observations,
            )?;
        }
        report.services.extend(declarations.into_values());
    }
    Ok(report)
}

type Services = BTreeMap<(String, String, String), IviService>;

fn read_vintf(
    source: &str,
    path: &Path,
    domain: &str,
    services: &mut Services,
) -> Result<(), String> {
    let document =
        roxmltree::Document::parse(source).map_err(|e| format!("Invalid VINTF manifest. {e}"))?;
    let root = document.root_element();
    if root.tag_name().name() != "manifest" {
        return Err("Expected a VINTF manifest XML document.".into());
    }
    let hash = sha256_hex(source.as_bytes());
    for hal in elements(root, "hal") {
        let format = hal.attribute("format").unwrap_or("hidl");
        if !matches!(format, "aidl" | "hidl") {
            continue;
        }
        let package = child_text(hal, "name").ok_or("Missing VINTF HAL name.")?;
        let mut versions: Vec<_> = elements(hal, "version")
            .filter_map(|n| n.text().map(str::trim))
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        if format == "aidl" && versions.is_empty() {
            versions.push("1".to_owned());
        }
        let mut entries = Vec::new();
        for item in elements(hal, "interface") {
            let interface = child_text(item, "name").ok_or("Missing VINTF interface name.")?;
            for instance in elements(item, "instance") {
                let instance_name = instance
                    .text()
                    .map(str::trim)
                    .ok_or("Missing VINTF instance name.")?;
                entries.push((interface, instance_name, None, instance));
            }
        }
        for fqname in elements(hal, "fqname") {
            let value = fqname
                .text()
                .map(str::trim)
                .ok_or("Missing VINTF fqname.")?;
            let (interface, instance) = value.split_once('/').ok_or("Invalid VINTF fqname.")?;
            let (version, interface) = interface
                .strip_prefix('@')
                .and_then(|text| text.split_once("::"))
                .map_or((None, interface), |(v, name)| (Some(v), name));
            entries.push((interface, instance, version, fqname));
        }
        for (interface, instance, version, node) in entries {
            if interface.is_empty() || instance.is_empty() {
                return Err("Invalid VINTF service instance.".into());
            }
            let interfaces: Vec<_> = if format == "hidl" {
                version
                    .into_iter()
                    .chain(
                        versions
                            .iter()
                            .map(String::as_str)
                            .filter(|_| version.is_none()),
                    )
                    .map(|v| (format!("{package}@{v}::{interface}"), vec![v.to_owned()]))
                    .collect()
            } else {
                vec![(format!("{package}.{interface}"), versions.clone())]
            };
            for (interface, versions) in interfaces {
                if services.len() >= 8192 {
                    return Err("VINTF instance budget exceeded.".into());
                }
                let key = (format.to_owned(), interface.clone(), instance.to_owned());
                let service = services.entry(key).or_insert_with(|| IviService {
                    domain: domain.to_owned(),
                    format: format.to_owned(),
                    interface,
                    instance: instance.to_owned(),
                    versions: Vec::new(),
                    declarations: Vec::new(),
                    providers: Vec::new(),
                });
                service.versions.extend(versions);
                service.versions.sort_unstable();
                service.versions.dedup();
                service.declarations.push(ConfigSource {
                    file: path.to_owned(),
                    sha256: hash.clone(),
                    line: document.text_pos_at(node.range().start).row,
                });
            }
        }
    }
    Ok(())
}

fn elements<'a, 'input: 'a>(
    node: roxmltree::Node<'a, 'input>,
    name: &'static str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.has_tag_name(name))
}

fn child_text<'a>(node: roxmltree::Node<'a, '_>, name: &'static str) -> Option<&'a str> {
    elements(node, name)
        .find_map(|node| node.text().map(str::trim))
        .filter(|value| !value.is_empty())
}

fn read_init(source: &str, path: &Path, services: &mut Services) -> Result<(), String> {
    let hash = sha256_hex(source.as_bytes());
    let mut current = None;
    for (line, text) in source.lines().enumerate() {
        let words: Vec<_> = text
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        match words.as_slice() {
            ["service", service, executable, ..] => current = Some((*service, *executable)),
            ["on" | "import", ..] => current = None,
            ["interface", "aidl", fqname] => {
                let (interface, instance) = fqname
                    .split_once('/')
                    .ok_or("Invalid init AIDL interface.")?;
                add_provider(
                    services,
                    current,
                    ("aidl", interface, instance),
                    path,
                    &hash,
                    line,
                );
            }
            ["interface", interface, instance] => {
                add_provider(
                    services,
                    current,
                    ("hidl", interface, instance),
                    path,
                    &hash,
                    line,
                );
            }
            _ => {}
        }
    }
    Ok(())
}

fn add_provider(
    services: &mut Services,
    current: Option<(&str, &str)>,
    key: (&str, &str, &str),
    path: &Path,
    hash: &str,
    line: usize,
) {
    if let Some((service, executable)) = current
        && let Some(target) =
            services.get_mut(&(key.0.to_owned(), key.1.to_owned(), key.2.to_owned()))
    {
        target.providers.push(IviProvider {
            service: service.to_owned(),
            executable: executable.to_owned(),
            artifact: None,
            source: ConfigSource {
                file: path.to_owned(),
                sha256: hash.to_owned(),
                line: (line + 1) as u32,
            },
        });
    }
}

fn identify_file(root: &Path, executable: &str) -> Result<Option<IviArtifact>, String> {
    let Ok(path) = Path::new(executable).strip_prefix("/") else {
        return Ok(None);
    };
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Ok(None);
    }
    let file = match root.join(path).canonicalize() {
        Ok(path) if path.starts_with(root) => path,
        Ok(_) => return Err("Infotainment executable resolves outside its image root.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut input = regular_file(&file)?;
    let size = input.metadata().map_err(|e| e.to_string())?.len();
    let mut header = [0; 20];
    let elf_machine = if size >= header.len() as u64 {
        input.read_exact(&mut header).map_err(|e| e.to_string())?;
        if &header[..4] == b"\x7fELF" {
            match header[5] {
                1 => Some(u16::from_le_bytes([header[18], header[19]])),
                2 => Some(u16::from_be_bytes([header[18], header[19]])),
                _ => None,
            }
        } else {
            None
        }
    } else {
        None
    };
    input.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let sha256 = sha256_reader(input).map_err(|e| e.to_string())?;
    Ok(Some(IviArtifact {
        sha256,
        size,
        elf_machine,
    }))
}

fn read_binder(
    content: &str,
    domain: &str,
    services: &Services,
    out: &mut Vec<BinderObservation>,
) -> Result<(), String> {
    let mut rows = content.lines().filter(|line| !line.trim().is_empty());
    let header = csv_row(rows.next().ok_or("Empty Perfetto Binder CSV.")?)?;
    let column = |name: &str| {
        header
            .iter()
            .position(|value| value == name)
            .ok_or_else(|| format!("Missing Perfetto Binder column {name}."))
    };
    let [
        id,
        interface,
        method,
        client,
        server,
        client_time,
        server_time,
    ] = [
        column("binder_txn_id")?,
        column("interface")?,
        column("method_name")?,
        column("client_process")?,
        column("server_process")?,
        column("client_ts")?,
        column("server_ts")?,
    ];
    let hash = sha256_hex(content.as_bytes());
    let mut ids = BTreeSet::new();
    for row in rows {
        if out.len() >= 65_536 {
            return Err("Binder observation budget exceeded.".into());
        }
        let row = csv_row(row)?;
        if row.len() != header.len() {
            return Err("Perfetto Binder CSV row width mismatch.".into());
        }
        let number = |at: usize| {
            row[at]
                .parse::<u64>()
                .map_err(|_| "Invalid Perfetto Binder integer.")
        };
        let transaction_id = number(id)?;
        if !ids.insert(transaction_id) {
            return Err("Duplicate Perfetto Binder transaction ID in one domain.".into());
        }
        let (client_time, server_time) = (number(client_time)?, number(server_time)?);
        if server_time < client_time {
            return Err("Binder server timestamp precedes its client.".into());
        }
        let server_process = row[server].as_str();
        let mut candidates = services
            .values()
            .filter(|service| service.format == "aidl" && service.interface == row[interface])
            .flat_map(|service| {
                service.providers.iter().filter_map(move |provider| {
                    let executable = Path::new(&provider.executable);
                    let matches = provider.executable == server_process
                        || (!server_process.contains('/')
                            && executable.file_name().and_then(|name| name.to_str())
                                == Some(server_process));
                    matches.then_some((service, provider))
                })
            });
        let unique = candidates.next().filter(|_| candidates.next().is_none());
        out.push(BinderObservation {
            domain: domain.to_owned(),
            trace_sha256: hash.clone(),
            transaction_id,
            client: row[client].clone(),
            server: row[server].clone(),
            client_time,
            server_time,
            interface: row[interface].clone(),
            method: row[method].clone(),
            instance: unique.map(|(service, _)| service.instance.clone()),
            provider: unique.map(|(_, provider)| provider.executable.clone()),
        });
    }
    Ok(())
}

fn csv_row(line: &str) -> Result<Vec<String>, String> {
    let mut columns = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next() {
                    Some('"') if chars.next_if_eq(&'"').is_none() => break,
                    Some(character) => field.push(character),
                    None => return Err("Unterminated Perfetto CSV field.".into()),
                }
            }
        } else {
            while let Some(character) = chars.next_if(|&character| character != ',') {
                if character == '"' {
                    return Err("Unexpected quote in Perfetto CSV field.".into());
                }
                field.push(character);
            }
        }
        columns.push(field);
        match chars.next() {
            None => return Ok(columns),
            Some(',') => {}
            _ => return Err("Unexpected data after quoted Perfetto CSV field.".into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InitServiceDef {
    pub name: String,
    pub executable: String,
    pub user: Option<String>,
    pub group: Option<String>,
    pub seclabel: Option<String>,
    pub capabilities: Vec<String>,
    pub sockets: Vec<String>,
    pub interfaces: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VintfHalDef {
    pub format: String,
    pub interface: String,
    pub instance: String,
    pub versions: Vec<String>,
}

/// Parse `init.*.rc` service blocks (including `user`, `group`, `seclabel`, `capabilities`, `socket`, `interface`).
pub fn parse_init_services_text(source: &str) -> Vec<InitServiceDef> {
    let mut services = Vec::new();
    let mut current: Option<InitServiceDef> = None;
    for text in source.lines() {
        let words: Vec<_> = text
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        match words.as_slice() {
            ["service", name, executable, ..] => {
                if let Some(prev) = current.take() {
                    services.push(prev);
                }
                current = Some(InitServiceDef {
                    name: (*name).to_owned(),
                    executable: (*executable).to_owned(),
                    user: None,
                    group: None,
                    seclabel: None,
                    capabilities: Vec::new(),
                    sockets: Vec::new(),
                    interfaces: Vec::new(),
                });
            }
            ["on" | "import", ..] => {
                if let Some(prev) = current.take() {
                    services.push(prev);
                }
            }
            ["user", user, ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.user = Some((*user).to_owned());
                }
            }
            ["group", group, ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.group = Some((*group).to_owned());
                }
            }
            ["seclabel", label, ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.seclabel = Some((*label).to_owned());
                }
            }
            ["capabilities", caps @ ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.capabilities
                        .extend(caps.iter().map(|c| (*c).to_owned()));
                }
            }
            ["socket", sock, ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.sockets.push((*sock).to_owned());
                }
            }
            ["interface", "aidl", fqname, ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.interfaces.push((*fqname).to_owned());
                }
            }
            ["interface", iface, inst, ..] => {
                if let Some(svc) = current.as_mut() {
                    svc.interfaces.push(format!("{iface}/{inst}"));
                }
            }
            _ => {}
        }
    }
    if let Some(last) = current {
        services.push(last);
    }
    services
}

/// Parse a VINTF XML manifest string into normalized HAL entries.
pub fn parse_vintf_hals_text(source: &str) -> Result<Vec<VintfHalDef>, String> {
    let mut services = Services::new();
    read_vintf(source, Path::new("vintf.xml"), "aaos", &mut services)?;
    Ok(services
        .into_values()
        .map(|s| VintfHalDef {
            format: s.format,
            interface: s.interface,
            instance: s.instance,
            versions: s.versions,
        })
        .collect())
}

fn read_text(path: &Path, limit: u64) -> Result<String, String> {
    let mut bytes = Vec::new();
    regular_file(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "Configuration file exceeds its size budget. {}",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("Configuration is not UTF-8. {} {e}", path.display()))
}
