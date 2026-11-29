use crate::protocol::{DEFAULT_TIMEOUT_SECS, MAX_TIMEOUT_SECS};
use anyhow::{Context, Result, ensure};
use glob::Pattern;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    daemon: DaemonSettings,
    frontend: FrontendSettings,
    serve: BTreeMap<String, Serve>,
    hook: Option<Hook>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DaemonSettings {
    max_pending_secs: Option<u64>,
    // The setting is reserved for the audit implementation.
    #[serde(rename = "audit_log")]
    _audit_log: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FrontendSettings {
    allow_cgroups: Option<Vec<String>>,
    deny_cgroups: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Pinentry,
    Exec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Serve {
    pub mode: Mode,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hook {
    pub on_request: Vec<String>,
    #[serde(default = "default_hook_timeout")]
    pub timeout_secs: u64,
}

fn default_hook_timeout() -> u64 {
    5
}

fn default_hook() -> Hook {
    let script = Path::new("/usr/libexec/upe/upe-signal");
    let exe = std::env::current_exe().ok();
    let packaged = exe.as_deref() == Some(Path::new("/usr/bin/upe"));
    let on_request = if packaged && script.is_file() {
        vec![script.display().to_string()]
    } else {
        // Resolve the executable path rather than /proc/<pid>/exe, which becomes
        // unreadable to launched children when uped sets PR_SET_DUMPABLE=0.
        let program = exe
            .and_then(|path| path.into_os_string().into_string().ok())
            .unwrap_or_else(|| "/proc/self/exe".into());
        vec![program, "signal-ttys".into()]
    };
    Hook {
        on_request,
        timeout_secs: default_hook_timeout(),
    }
}

pub struct Config {
    pub max_pending_secs: u64,
    allow_cgroups: Option<Vec<Pattern>>,
    deny_cgroups: Vec<Pattern>,
    pub serve: BTreeMap<String, Arc<Serve>>,
    pub hook: Option<Arc<Hook>>,
}

impl Config {
    pub fn load(max_pending_override: Option<u64>) -> Result<Self> {
        let mut config = match config_path() {
            Some(path) => Self::read(&path, max_pending_override),
            None => Self::new(Settings::default(), max_pending_override),
        }?;
        config.hook.get_or_insert_with(|| Arc::new(default_hook()));
        Ok(config)
    }

    #[cfg(test)]
    pub(crate) fn for_test(max_pending_secs: u64) -> Result<Self> {
        Self::new(Settings::default(), Some(max_pending_secs))
    }

    fn read(path: &Path, max_pending_override: Option<u64>) -> Result<Self> {
        let read = std::fs::read_to_string(path);
        let settings = match read {
            Ok(text) => {
                toml::from_str(&text).map_err(|error| anyhow::anyhow!("{}", error.message()))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Settings::default()),
            Err(error) => Err(error.into()),
        };
        settings
            .and_then(|settings| Self::new(settings, max_pending_override))
            .with_context(|| format!("loading {}", path.display()))
    }

    fn new(settings: Settings, max_pending_override: Option<u64>) -> Result<Self> {
        let max_pending_secs = max_pending_override
            .or(settings.daemon.max_pending_secs)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        ensure!(
            (1..=MAX_TIMEOUT_SECS).contains(&max_pending_secs),
            "maximum pending time must be between 1 and {MAX_TIMEOUT_SECS} seconds"
        );
        for (name, serve) in &settings.serve {
            ensure!(!name.is_empty(), "empty serve name");
            ensure!(
                valid_command(&serve.command),
                "serve {name} requires a nonempty command with valid arguments"
            );
            ensure!(
                serve.env.iter().all(|(name, value)| !name.is_empty()
                    && !name.contains(['=', '\0'])
                    && !value.contains('\0')),
                "serve {name} contains an invalid environment entry"
            );
        }
        if let Some(hook) = &settings.hook {
            ensure!(
                valid_command(&hook.on_request),
                "hook.on_request requires a nonempty command with valid arguments"
            );
            ensure!(hook.timeout_secs > 0, "hook.timeout_secs must be positive");
        }
        Ok(Self {
            max_pending_secs,
            allow_cgroups: settings
                .frontend
                .allow_cgroups
                .map(compile_patterns)
                .transpose()?,
            deny_cgroups: compile_patterns(settings.frontend.deny_cgroups)?,
            serve: settings
                .serve
                .into_iter()
                .map(|(name, serve)| (name, Arc::new(serve)))
                .collect(),
            hook: settings.hook.map(Arc::new),
        })
    }

    pub fn frontend_allowed(&self, cgroup: Option<&str>) -> bool {
        let matches = |patterns: &[Pattern]| {
            cgroup.is_some_and(|path| {
                patterns.iter().any(|pattern| {
                    if pattern.as_str().starts_with('/') {
                        pattern.matches(path)
                    } else {
                        path.split('/')
                            .filter(|part| !part.is_empty())
                            .any(|part| pattern.matches(part))
                    }
                })
            })
        };
        if self.allow_cgroups.is_none() && self.deny_cgroups.is_empty() {
            return true;
        }
        cgroup.is_some()
            && !matches(&self.deny_cgroups)
            && self.allow_cgroups.as_deref().is_none_or(matches)
    }
}

fn valid_command(command: &[String]) -> bool {
    command.first().is_some_and(|program| !program.is_empty())
        && command.iter().all(|argument| !argument.contains('\0'))
}

fn config_path() -> Option<PathBuf> {
    let absolute_env = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let base = absolute_env("XDG_CONFIG_HOME")
        .or_else(|| absolute_env("HOME").map(|home| home.join(".config")))?;
    Some(base.join("upe/config.toml"))
}

fn compile_patterns(patterns: Vec<String>) -> Result<Vec<Pattern>> {
    patterns
        .iter()
        .map(|pattern| Pattern::new(pattern).context("invalid frontend cgroup glob"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_rejects_removed_routing_options() {
        for text in [
            "[[route]]\nto = ['deny']",
            "[serve.old]\nmode = 'notify'\ncommand = ['/bin/true']",
            "[serve.old]\nmode = 'exec'\ncommand = ['/bin/true']\nwhen = '!away'",
        ] {
            assert!(toml::from_str::<Settings>(text).is_err(), "{text}");
        }
    }

    #[test]
    fn hook_command_requires_valid_arguments_and_a_positive_timeout() {
        let valid = "[hook]\non_request = ['/bin/true']";
        let settings = toml::from_str::<Settings>(valid).unwrap();
        let config = Config::new(settings, None).unwrap();
        assert_eq!(config.hook.unwrap().timeout_secs, 5);
        for text in [
            "[hook]\non_request = []",
            "[hook]\non_request = ['']",
            "[hook]\non_request = [\"a\\u0000b\"]",
            "[hook]\non_request = ['/bin/true']\ntimeout_secs = 0",
        ] {
            let settings = toml::from_str::<Settings>(text).unwrap();
            assert!(Config::new(settings, None).is_err(), "{text}");
        }
    }

    #[test]
    fn default_hook_targets_current_binary_signal_ttys_when_uninstalled() {
        let hook = default_hook();
        let expected = std::env::current_exe()
            .unwrap()
            .into_os_string()
            .into_string()
            .unwrap();
        assert_eq!(hook.timeout_secs, 5);
        assert_eq!(hook.on_request, vec![expected, "signal-ttys".to_owned()]);
    }
}
