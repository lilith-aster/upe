use crate::protocol::{
    DEFAULT_TIMEOUT_SECS, Kind, MAX_TIMEOUT_SECS, Request, SessionState, TuiState,
};
use anyhow::{Context, Result, bail, ensure};
use glob::Pattern;
use serde::{Deserialize, Deserializer, de};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    daemon: DaemonSettings,
    frontend: FrontendSettings,
    serve: BTreeMap<String, Serve>,
    route: Vec<Route>,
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
    Notify,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Serve {
    pub mode: Mode,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    when: Option<Expression>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    #[serde(default, rename = "match")]
    condition: RouteMatch,
    to: Vec<Target>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RouteMatch {
    source: Option<String>,
    kind: Option<Kind>,
    polkit_action: Option<String>,
    unit: Option<String>,
    state: Option<Expression>,
}

impl RouteMatch {
    fn matches(&self, request: &Request, state: RouteState) -> bool {
        let submission = &request.submission;
        self.source
            .as_ref()
            .is_none_or(|source| source == submission.source.as_str())
            && self.kind.is_none_or(|kind| kind == submission.kind)
            && self
                .polkit_action
                .as_ref()
                .is_none_or(|action| submission.context.polkit_action.as_ref() == Some(action))
            && self
                .unit
                .as_ref()
                .is_none_or(|unit| request.origin.unit.as_ref() == Some(unit))
            && self
                .state
                .as_ref()
                .is_none_or(|expression| expression.eval(state))
    }
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
enum Target {
    Tui,
    Serve(String),
    Deny,
}

impl TryFrom<String> for Target {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "tui" => Ok(Self::Tui),
            "deny" => Ok(Self::Deny),
            _ => value
                .strip_prefix("serve:")
                .filter(|name| !name.is_empty())
                .map(|name| Self::Serve(name.to_owned()))
                .ok_or("route target must be tui, deny, or serve:<name>"),
        }
    }
}

#[derive(Default)]
pub struct Targets {
    pub tui: bool,
    pub deny: bool,
    pub serve: BTreeSet<String>,
}

pub struct Config {
    pub max_pending_secs: u64,
    allow_cgroups: Option<Vec<Pattern>>,
    deny_cgroups: Vec<Pattern>,
    pub serve: BTreeMap<String, Arc<Serve>>,
    routes: Vec<Route>,
}

impl Config {
    pub fn load(max_pending_override: Option<u64>) -> Result<Self> {
        match config_path() {
            Some(path) => Self::read(&path, max_pending_override),
            None => Self::new(Settings::default(), max_pending_override),
        }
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
                serve
                    .command
                    .first()
                    .is_some_and(|program| !program.is_empty())
                    && serve.command.iter().all(|part| !part.contains('\0')),
                "serve {name} requires a nonempty command with valid arguments"
            );
            ensure!(
                serve.env.iter().all(|(name, value)| !name.is_empty()
                    && !name.contains(['=', '\0'])
                    && !value.contains('\0')),
                "serve {name} contains an invalid environment entry"
            );
        }
        for route in &settings.route {
            if let Some(source) = &route.condition.source {
                ensure!(
                    matches!(
                        source.as_str(),
                        "cli" | "pinentry" | "askpass" | "polkit" | "ask-password" | "sysagent"
                    ),
                    "unknown route source {source}"
                );
            }
            for target in &route.to {
                if let Target::Serve(name) = target {
                    ensure!(
                        settings.serve.contains_key(name),
                        "unknown serve target {name}"
                    );
                }
            }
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
            routes: settings.route,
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

    pub fn targets(&self, request: &Request, state: RouteState) -> Targets {
        let mut targets = Targets::default();
        if self.routes.is_empty() {
            targets.tui = true;
            if !state.tui.remote {
                let notify = !(state.session.active && !state.session.locked && !state.away);
                targets.serve.extend(
                    self.serve
                        .iter()
                        .filter(|(_, serve)| {
                            (serve.mode == Mode::Notify) == notify && serve.available(state)
                        })
                        .map(|(name, _)| name.clone()),
                );
            }
        } else if let Some(route) = self
            .routes
            .iter()
            .find(|route| route.condition.matches(request, state))
        {
            for target in &route.to {
                match target {
                    Target::Tui => targets.tui = true,
                    Target::Deny => targets.deny = true,
                    Target::Serve(name) if self.serve[name].available(state) => {
                        targets.serve.insert(name.clone());
                    }
                    Target::Serve(_) => {}
                }
            }
        }
        targets
    }
}

impl Serve {
    fn available(&self, state: RouteState) -> bool {
        self.when
            .as_ref()
            .is_none_or(|expression| expression.eval(state))
    }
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

#[derive(Clone, Copy)]
pub struct RouteState {
    pub tui: TuiState,
    pub session: SessionState,
    pub away: bool,
}

enum Expression {
    Flag(Flag),
    Not(Box<Self>),
    And(Vec<Self>),
    Or(Vec<Self>),
}

enum Flag {
    TuiAttached,
    TuiRemote,
    SessionActive,
    SessionLocked,
    Away,
    Idle,
}

impl Expression {
    fn eval(&self, state: RouteState) -> bool {
        match self {
            Self::Flag(flag) => match flag {
                Flag::TuiAttached => state.tui.attached,
                Flag::TuiRemote => state.tui.remote,
                Flag::SessionActive => state.session.active,
                Flag::SessionLocked => state.session.locked,
                Flag::Away => state.away,
                Flag::Idle => state.session.idle,
            },
            Self::Not(expression) => !expression.eval(state),
            Self::And(expressions) => expressions.iter().all(|expression| expression.eval(state)),
            Self::Or(expressions) => expressions.iter().any(|expression| expression.eval(state)),
        }
    }
}

impl<'de> Deserialize<'de> for Expression {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let mut parser = Parser(&text);
        let expression = parser.or(0).map_err(de::Error::custom)?;
        if !parser.0.trim().is_empty() {
            return Err(de::Error::custom("unexpected text after state expression"));
        }
        Ok(expression)
    }
}

struct Parser<'a>(&'a str);

impl Parser<'_> {
    fn token(&mut self, token: &str) -> bool {
        let text = self.0.trim_start();
        if let Some(rest) = text.strip_prefix(token) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn or(&mut self, depth: usize) -> Result<Expression> {
        let first = self.and(depth)?;
        if !self.token("||") {
            return Ok(first);
        }
        let mut items = vec![first, self.and(depth)?];
        while self.token("||") {
            items.push(self.and(depth)?);
        }
        Ok(Expression::Or(items))
    }

    fn and(&mut self, depth: usize) -> Result<Expression> {
        let first = self.term(depth)?;
        if !self.token("&&") {
            return Ok(first);
        }
        let mut items = vec![first, self.term(depth)?];
        while self.token("&&") {
            items.push(self.term(depth)?);
        }
        Ok(Expression::And(items))
    }

    fn term(&mut self, depth: usize) -> Result<Expression> {
        ensure!(depth < 32, "state expression is nested too deeply");
        if self.token("!") {
            return Ok(Expression::Not(Box::new(self.term(depth + 1)?)));
        }
        if self.token("(") {
            let expression = self.or(depth + 1)?;
            ensure!(
                self.token(")"),
                "missing closing parenthesis in state expression"
            );
            return Ok(expression);
        }
        let input = self.0.trim_start();
        let len = input
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'))
            .count();
        let (name, rest) = input.split_at(len);
        self.0 = rest;
        let flag = match name {
            "tui.attached" => Flag::TuiAttached,
            "tui.remote" => Flag::TuiRemote,
            "session.active" => Flag::SessionActive,
            "session.locked" => Flag::SessionLocked,
            "away" => Flag::Away,
            "idle" | "session.idle" => Flag::Idle,
            "" => bail!("expected a state flag"),
            _ => bail!("unknown state flag {name}"),
        };
        Ok(Expression::Flag(flag))
    }
}
