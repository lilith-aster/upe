use crate::protocol::{DEFAULT_TIMEOUT_SECS, Kind, MAX_TIMEOUT_SECS, Source};
use anyhow::{Context, Result, bail, ensure};
use glob::Pattern;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_CACHE_TTL_SECS: u64 = 365 * 86_400;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    daemon: DaemonSettings,
    frontend: FrontendSettings,
    serve: BTreeMap<String, Serve>,
    hook: Option<Hook>,
    cache: Vec<CacheRuleSettings>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DaemonSettings {
    max_pending_secs: Option<u64>,
    audit_log: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum CacheKeyField {
    #[serde(rename = "source")]
    Source,
    #[serde(rename = "kind")]
    Kind,
    #[serde(rename = "gpg.keygrip")]
    GpgKeygrip,
    #[serde(rename = "polkit_action", alias = "polkit.action")]
    PolkitAction,
    #[serde(rename = "unit")]
    Unit,
    #[serde(rename = "prompt")]
    Prompt,
    #[serde(rename = "title")]
    Title,
    #[serde(rename = "description")]
    Description,
    #[serde(rename = "origin.exe")]
    OriginExe,
    #[serde(rename = "origin.parent_exe")]
    OriginParentExe,
    #[serde(rename = "ask_password.id")]
    AskPasswordId,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CacheMatchSettings {
    source: Option<Source>,
    kind: Option<Kind>,
    polkit_action: Option<String>,
    unit: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheRuleSettings {
    #[serde(default, rename = "match")]
    matcher: CacheMatchSettings,
    key: Vec<CacheKeyField>,
    ttl_secs: u64,
    max_uses: u32,
}

#[derive(Clone)]
pub struct CacheMatch {
    pub source: Option<Source>,
    pub kind: Option<Kind>,
    pub polkit_action: Option<Pattern>,
    pub unit: Option<Pattern>,
}

#[derive(Clone)]
pub struct CacheRule {
    pub matcher: CacheMatch,
    pub key: Vec<CacheKeyField>,
    pub ttl_secs: u64,
    pub max_uses: u32,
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
    pub audit_log: Option<PathBuf>,
    allow_cgroups: Option<Vec<Pattern>>,
    deny_cgroups: Vec<Pattern>,
    pub serve: BTreeMap<String, Arc<Serve>>,
    pub hook: Option<Arc<Hook>>,
    pub cache: Vec<CacheRule>,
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

    #[cfg(test)]
    pub(crate) fn from_str_for_test(text: &str, max_pending_override: Option<u64>) -> Result<Self> {
        let settings =
            toml::from_str(text).map_err(|error| anyhow::anyhow!("{}", error.message()))?;
        Self::new(settings, max_pending_override)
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
        let audit_log = settings
            .daemon
            .audit_log
            .map(expand_audit_log)
            .transpose()?;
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
        let cache = settings
            .cache
            .into_iter()
            .map(compile_cache_rule)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            max_pending_secs,
            audit_log,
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
            cache,
        })
    }

    pub fn frontend_allowed(&self, cgroup: Option<&str>) -> bool {
        let matches = |patterns: &[Pattern]| {
            cgroup.is_some_and(|path| {
                patterns.iter().any(|pattern| {
                    let mut parts = path.split('/').filter(|part| !part.is_empty()).peekable();
                    // The root of a cgroup namespace ("/") has no component
                    // to match, so it is matched as a whole rather than
                    // slipping past every deny pattern.
                    if pattern.as_str().starts_with('/') || parts.peek().is_none() {
                        pattern.matches(path)
                    } else {
                        parts.any(|part| pattern.matches(part))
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

fn expand_audit_log(path: PathBuf) -> Result<PathBuf> {
    let raw = path.to_string_lossy();
    ensure!(
        !path.as_os_str().is_empty(),
        "daemon.audit_log must not be empty"
    );
    ensure!(
        !raw.contains('\0'),
        "daemon.audit_log must not contain NUL bytes"
    );
    let expanded = if path == Path::new("~") {
        bail!("daemon.audit_log must name a file, not the home directory");
    } else if let Ok(rest) = path.strip_prefix("~") {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .context("daemon.audit_log with ~/ requires an absolute HOME")?;
        ensure!(
            !rest.as_os_str().is_empty(),
            "daemon.audit_log must name a file"
        );
        home.join(rest)
    } else {
        ensure!(
            !raw.starts_with('~'),
            "daemon.audit_log only supports ~/ home expansion"
        );
        path
    };
    ensure!(
        expanded.is_absolute(),
        "daemon.audit_log must be an absolute path or start with ~/"
    );
    ensure!(
        expanded.file_name().is_some(),
        "daemon.audit_log must name a file"
    );
    Ok(expanded)
}

fn compile_cache_rule(rule: CacheRuleSettings) -> Result<CacheRule> {
    ensure!(!rule.key.is_empty(), "cache rule key must not be empty");
    ensure!(
        (1..=MAX_CACHE_TTL_SECS).contains(&rule.ttl_secs),
        "cache rule ttl_secs must be between 1 and {MAX_CACHE_TTL_SECS} seconds"
    );
    ensure!(rule.max_uses > 0, "cache rule max_uses must be positive");
    let compile_optional = |value: Option<String>, field: &str| -> Result<Option<Pattern>> {
        value
            .map(|text| {
                ensure!(!text.is_empty(), "cache match {field} must not be empty");
                Pattern::new(&text).with_context(|| format!("invalid cache match {field} glob"))
            })
            .transpose()
    };
    Ok(CacheRule {
        matcher: CacheMatch {
            source: rule.matcher.source,
            kind: rule.matcher.kind,
            polkit_action: compile_optional(rule.matcher.polkit_action, "polkit_action")?,
            unit: compile_optional(rule.matcher.unit, "unit")?,
        },
        key: rule.key,
        ttl_secs: rule.ttl_secs,
        max_uses: rule.max_uses,
    })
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
    fn frontend_cgroup_patterns_cover_the_namespace_root() {
        let deny_all = Config::from_str_for_test("[frontend]\ndeny_cgroups = ['*']", None).unwrap();
        assert!(!deny_all.frontend_allowed(Some("/")));
        assert!(!deny_all.frontend_allowed(Some("/user.slice/session-1.scope")));

        let scoped = Config::from_str_for_test(
            "[frontend]\nallow_cgroups = ['session-*.scope']\ndeny_cgroups = ['*agent*']",
            None,
        )
        .unwrap();
        assert!(!scoped.frontend_allowed(Some("/")));
        assert!(!scoped.frontend_allowed(None));
        assert!(scoped.frontend_allowed(Some("/user.slice/session-1.scope")));
        assert!(!scoped.frontend_allowed(Some("/user.slice/session-1.scope/agent")));

        let open = Config::for_test(60).unwrap();
        assert!(open.frontend_allowed(Some("/")));
        assert!(open.frontend_allowed(None));
    }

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

    #[test]
    fn cache_configuration_validates_fields_and_rejects_clear_on() {
        let valid = r#"
[[cache]]
match = { source = "pinentry", kind = "secret" }
key = ["source", "gpg.keygrip"]
ttl_secs = 600
max_uses = 20

[[cache]]
match = { source = "polkit", polkit_action = "org.freedesktop.systemd1.*", unit = "session-*.scope" }
key = ["source", "polkit_action", "unit"]
ttl_secs = 60
max_uses = 2
"#;
        let config = Config::from_str_for_test(valid, None).unwrap();
        assert_eq!(config.cache.len(), 2);
        assert_eq!(config.cache[0].matcher.source, Some(Source::Pinentry));
        assert_eq!(config.cache[0].ttl_secs, 600);
        assert_eq!(config.cache[0].max_uses, 20);
        assert_eq!(
            config.cache[0].key,
            vec![CacheKeyField::Source, CacheKeyField::GpgKeygrip]
        );

        for invalid in [
            // clear_on must not be accepted
            "[[cache]]\nmatch = { source = 'pinentry' }\nkey = ['source']\nttl_secs = 60\nmax_uses = 1\nclear_on = ['error']",
            // empty key
            "[[cache]]\nmatch = { source = 'pinentry' }\nkey = []\nttl_secs = 60\nmax_uses = 1",
            // unknown key field
            "[[cache]]\nmatch = { source = 'pinentry' }\nkey = ['unknown']\nttl_secs = 60\nmax_uses = 1",
            // zero ttl
            "[[cache]]\nmatch = { source = 'pinentry' }\nkey = ['source']\nttl_secs = 0\nmax_uses = 1",
            // excessive ttl
            "[[cache]]\nmatch = { source = 'pinentry' }\nkey = ['source']\nttl_secs = 999999999\nmax_uses = 1",
            // zero max_uses
            "[[cache]]\nmatch = { source = 'pinentry' }\nkey = ['source']\nttl_secs = 60\nmax_uses = 0",
            // empty match pattern
            "[[cache]]\nmatch = { unit = '' }\nkey = ['source']\nttl_secs = 60\nmax_uses = 1",
            // unknown match field
            "[[cache]]\nmatch = { unknown = 'x' }\nkey = ['source']\nttl_secs = 60\nmax_uses = 1",
        ] {
            assert!(
                Config::from_str_for_test(invalid, None).is_err(),
                "expected invalid cache config: {invalid}"
            );
        }
    }

    #[test]
    fn audit_log_expands_tilde_and_rejects_relative_or_empty_paths() {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap();
        let expanded = expand_audit_log(PathBuf::from("~/.local/state/upe/audit.jsonl")).unwrap();
        assert_eq!(expanded, home.join(".local/state/upe/audit.jsonl"));
        assert_eq!(
            expand_audit_log(PathBuf::from("/var/tmp/upe-audit.jsonl")).unwrap(),
            PathBuf::from("/var/tmp/upe-audit.jsonl")
        );
        for invalid in [
            "",
            "~",
            "~/",
            "~other/audit.jsonl",
            "relative/audit.jsonl",
            "/",
        ] {
            assert!(
                expand_audit_log(PathBuf::from(invalid)).is_err(),
                "expected invalid audit_log path: {invalid:?}"
            );
        }
    }
}
