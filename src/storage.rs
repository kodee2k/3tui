use std::{
    env, fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::{
    app::{AppData, Contact, GroupChat, MultiDeviceSettings},
    identity_backup::ImportedIdentity,
};

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_file: PathBuf,
    pub history_file: PathBuf,
    pub downloads_dir: PathBuf,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ConfigFile {
    identity: Option<ImportedIdentity>,
    #[serde(default)]
    multi_device: Option<MultiDeviceSettings>,
    contacts: Vec<Contact>,
    #[serde(default)]
    groups: Vec<GroupChat>,
}

impl Paths {
    pub fn resolve() -> Result<Self> {
        if let Ok(home) = env::var("THREEMA_TUI_HOME") {
            let base = PathBuf::from(home);
            fs::create_dir_all(&base).with_context(|| {
                format!("Could not create THREEMA_TUI_HOME at {}", base.display())
            })?;
            fs::create_dir_all(base.join("downloads")).with_context(|| {
                format!(
                    "Could not create downloads directory {}",
                    base.join("downloads").display()
                )
            })?;
            return Ok(Self {
                config_file: base.join("config.toml"),
                history_file: base.join("history.json"),
                downloads_dir: base.join("downloads"),
            });
        }

        let dirs = ProjectDirs::from("dev", "codex", "threema-tui")
            .context("Could not resolve a platform config directory")?;
        fs::create_dir_all(dirs.config_dir()).with_context(|| {
            format!(
                "Could not create config directory {}",
                dirs.config_dir().display()
            )
        })?;
        fs::create_dir_all(dirs.data_dir()).with_context(|| {
            format!(
                "Could not create data directory {}",
                dirs.data_dir().display()
            )
        })?;
        fs::create_dir_all(dirs.data_dir().join("downloads")).with_context(|| {
            format!(
                "Could not create downloads directory {}",
                dirs.data_dir().join("downloads").display()
            )
        })?;

        Ok(Self {
            config_file: dirs.config_dir().join("config.toml"),
            history_file: dirs.data_dir().join("history.json"),
            downloads_dir: dirs.data_dir().join("downloads"),
        })
    }
}

pub fn load(paths: &Paths) -> Result<AppData> {
    let config = read_toml(&paths.config_file)?.unwrap_or_default();
    let messages = read_json(&paths.history_file)?.unwrap_or_default();

    Ok(AppData {
        identity: config.identity,
        multi_device: config.multi_device,
        contacts: config.contacts,
        groups: config.groups,
        messages,
    })
}

pub fn save(paths: &Paths, data: &AppData) -> Result<()> {
    if let Some(parent) = paths.config_file.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = paths.history_file.parent() {
        fs::create_dir_all(parent)?;
    }

    let config = ConfigFile {
        identity: data.identity.clone(),
        multi_device: data.multi_device.clone(),
        contacts: data.contacts.clone(),
        groups: data.groups.clone(),
    };

    fs::write(&paths.config_file, toml::to_string_pretty(&config)?).with_context(|| {
        format!(
            "Could not write config file {}",
            paths.config_file.display()
        )
    })?;
    fs::write(
        &paths.history_file,
        serde_json::to_string_pretty(&data.messages)?,
    )
    .with_context(|| {
        format!(
            "Could not write history file {}",
            paths.history_file.display()
        )
    })?;

    Ok(())
}

fn read_toml(path: &Path) -> Result<Option<ConfigFile>> {
    if !path.exists() {
        return Ok(None);
    }
    let contents =
        fs::read_to_string(path).with_context(|| format!("Could not read {}", path.display()))?;
    Ok(Some(toml::from_str(&contents).with_context(|| {
        format!("Could not parse {}", path.display())
    })?))
}

fn read_json<T>(path: &Path) -> Result<Option<T>>
where
    T: for<'de> Deserialize<'de>,
{
    if !path.exists() {
        return Ok(None);
    }
    let contents =
        fs::read_to_string(path).with_context(|| format!("Could not read {}", path.display()))?;
    Ok(Some(serde_json::from_str(&contents).with_context(
        || format!("Could not parse {}", path.display()),
    )?))
}
