use crate::config::{CacheKeyField, CacheRule};
use crate::protocol::{Kind, MAX_SECRET, Request, Secret, Source};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ptr::NonNull;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Maximum number of cached secrets held in locked memory across all rules.
pub const MAX_CACHE_ENTRIES: usize = 64;

/// A preallocated, page-aligned, mlock-pinned anonymous memory region for cached secrets.
///
/// Pages are marked `MADV_DONTDUMP` and `MADV_DONTFORK` so secrets are excluded from core
/// dumps and never inherited across `fork()` by spawned serve or hook children.
struct LockedArena {
    ptr: NonNull<u8>,
    len: usize,
    locked: bool,
}

// SAFETY: LockedArena owns its private anonymous mapping exclusively and is only
// accessed while holding the daemon state mutex.
unsafe impl Send for LockedArena {}
unsafe impl Sync for LockedArena {}

impl LockedArena {
    fn new() -> Result<Self> {
        // Query page size dynamically so alignment holds on 4K/16K/64K kernels.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        ensure!(page_size > 0, "invalid system page size");
        let page_size = page_size as usize;
        let raw_len = MAX_CACHE_ENTRIES
            .checked_mul(MAX_SECRET)
            .context("cache arena size overflow")?;
        let len = raw_len.next_multiple_of(page_size);

        // SAFETY: Anonymous private mapping with null hint lets the kernel choose an
        // independent page-aligned region detached from the Rust heap allocator.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("mmap cache arena failed");
        }
        let ptr = NonNull::new(addr.cast::<u8>()).context("mmap returned null pointer")?;
        let mut arena = Self {
            ptr,
            len,
            locked: false,
        };

        // Mark DONTDUMP and DONTFORK before locking and writing any secret data.
        let rc = unsafe { libc::madvise(addr, len, libc::MADV_DONTDUMP) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("madvise(MADV_DONTDUMP) failed");
        }
        let rc = unsafe { libc::madvise(addr, len, libc::MADV_DONTFORK) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("madvise(MADV_DONTFORK) failed");
        }
        let rc = unsafe { libc::mlock(addr, len) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("mlock cache arena failed");
        }
        arena.locked = true;
        // Fault and explicitly clear all locked pages before storing entries.
        arena.slice_mut().zeroize();
        Ok(arena)
    }

    fn slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a live, exclusively owned mapping of `self.len` bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    fn slice_mut(&mut self) -> &mut [u8] {
        // SAFETY: `&mut self` guarantees exclusive access to the mapping.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    fn slot(&self, index: usize) -> &[u8] {
        let start = index * MAX_SECRET;
        &self.slice()[start..start + MAX_SECRET]
    }

    fn slot_mut(&mut self, index: usize) -> &mut [u8] {
        let start = index * MAX_SECRET;
        &mut self.slice_mut()[start..start + MAX_SECRET]
    }

    fn write_slot(&mut self, index: usize, bytes: &[u8]) {
        assert!(bytes.len() <= MAX_SECRET);
        let slot = self.slot_mut(index);
        slot.zeroize();
        slot[..bytes.len()].copy_from_slice(bytes);
    }

    fn read_slot(&self, index: usize, len: usize) -> Result<Secret> {
        ensure!(len <= MAX_SECRET, "corrupt cached secret length");
        let mut bytes = Zeroizing::new(Vec::with_capacity(len));
        bytes.extend_from_slice(&self.slot(index)[..len]);
        Secret::new(bytes)
    }

    fn wipe_slot(&mut self, index: usize) {
        self.slot_mut(index).zeroize();
    }

    fn wipe_all(&mut self) {
        self.slice_mut().zeroize();
    }

    #[cfg(test)]
    fn address_range(&self) -> (usize, usize) {
        let start = self.ptr.as_ptr() as usize;
        (start, start + self.len)
    }
}

impl Drop for LockedArena {
    fn drop(&mut self) {
        self.wipe_all();
        if self.locked {
            // SAFETY: `self.ptr` and `self.len` match the prior `mlock` call.
            unsafe {
                libc::munlock(self.ptr.as_ptr().cast(), self.len);
            }
            self.locked = false;
        }
        // SAFETY: `self.ptr` and `self.len` match the `mmap` allocation.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SourceTag {
    Cli,
    Pinentry,
    Askpass,
    AskPassword,
    Sysagent,
    Polkit,
}

impl From<Source> for SourceTag {
    fn from(source: Source) -> Self {
        match source {
            Source::Cli => Self::Cli,
            Source::Pinentry => Self::Pinentry,
            Source::Askpass => Self::Askpass,
            Source::AskPassword => Self::AskPassword,
            Source::Sysagent => Self::Sysagent,
            Source::Polkit => Self::Polkit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum KindTag {
    Secret,
    Confirm,
    Message,
}

impl From<Kind> for KindTag {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Secret => Self::Secret,
            Kind::Confirm => Self::Confirm,
            Kind::Message => Self::Message,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum KeygripKind {
    Normal,
    Ssh,
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_gpg_keygrip(keyinfo: &str) -> Option<(KeygripKind, [u8; 20])> {
    let (kind, hex) = if let Some(rest) = keyinfo.strip_prefix("n/") {
        (KeygripKind::Normal, rest)
    } else {
        (KeygripKind::Ssh, keyinfo.strip_prefix("s/")?)
    };
    let bytes = hex.as_bytes();
    if bytes.len() != 40 || !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0u8; 20];
    for (index, slot) in digest.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[index * 2])?;
        let lo = hex_nibble(bytes[index * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some((kind, digest))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum SourcePartition {
    PinentryKeygrip {
        origin_exe: Option<String>,
    },
    Polkit {
        identity: String,
        prompt: String,
        origin_exe: Option<String>,
        parent_exe: Option<String>,
    },
    SystemdAsk {
        source: SourceTag,
        origin_exe: Option<String>,
        parent_exe: Option<String>,
        requester_exe: Option<String>,
        requester_unit: Option<String>,
    },
    Normal {
        source: SourceTag,
        origin_exe: Option<String>,
        parent_exe: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum KeyValue {
    Source(SourceTag),
    Kind(KindTag),
    GpgKeygrip(KeygripKind, [u8; 20]),
    PolkitAction(String),
    Unit(String),
    Prompt(String),
    Title(String),
    Description(String),
    OriginExe(String),
    OriginParentExe(String),
    AskPasswordId(String),
}

/// Strongly typed cache lookup key isolated per matching rule and request provenance.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    rule_index: usize,
    partition: SourcePartition,
    fields: Vec<KeyValue>,
}

/// Metadata retained for an in-flight request eligible to store a delivered answer.
#[derive(Clone)]
pub struct CacheTicket {
    pub key: CacheKey,
    pub ttl_secs: u64,
    pub max_uses: u32,
}

/// Cache action computed for an incoming request before publish/serve/hook dispatch.
pub enum RequestCachePlan {
    Bypass,
    InvalidateOnly { key: CacheKey },
    InvalidateAndRetry { ticket: CacheTicket },
    LookupOrStore { ticket: CacheTicket },
}

fn rule_matches(rule: &CacheRule, request: &Request) -> bool {
    let sub = &request.submission;
    if sub.kind != Kind::Secret {
        return false;
    }
    if rule
        .matcher
        .source
        .is_some_and(|source| sub.source != source)
    {
        return false;
    }
    if rule.matcher.kind.is_some_and(|kind| sub.kind != kind) {
        return false;
    }
    if let Some(pattern) = &rule.matcher.polkit_action {
        let Some(action) = sub.context.polkit_action.as_deref() else {
            return false;
        };
        if !pattern.matches(action) {
            return false;
        }
    }
    if let Some(pattern) = &rule.matcher.unit {
        let Some(unit) = request.requester_unit() else {
            return false;
        };
        if !pattern.matches(unit) {
            return false;
        }
    }
    true
}

fn build_key(rule_index: usize, rule: &CacheRule, request: &Request) -> Option<CacheKey> {
    let sub = &request.submission;
    let mut fields = Vec::with_capacity(rule.key.len());
    for field in &rule.key {
        let value = match field {
            CacheKeyField::Source => KeyValue::Source(sub.source.into()),
            CacheKeyField::Kind => KeyValue::Kind(sub.kind.into()),
            CacheKeyField::GpgKeygrip => {
                if sub.source != Source::Pinentry {
                    return None;
                }
                let (kind, digest) = parse_gpg_keygrip(sub.context.keyinfo.as_deref()?)?;
                KeyValue::GpgKeygrip(kind, digest)
            }
            CacheKeyField::PolkitAction => KeyValue::PolkitAction(
                sub.context
                    .polkit_action
                    .as_deref()
                    .filter(|s| !s.is_empty())?
                    .to_owned(),
            ),
            CacheKeyField::Unit => KeyValue::Unit(
                request
                    .requester_unit()
                    .filter(|s| !s.is_empty())?
                    .to_owned(),
            ),
            CacheKeyField::Prompt => {
                KeyValue::Prompt((!sub.prompt.is_empty()).then(|| sub.prompt.clone())?)
            }
            CacheKeyField::Title => {
                KeyValue::Title((!sub.title.is_empty()).then(|| sub.title.clone())?)
            }
            CacheKeyField::Description => KeyValue::Description(
                (!sub.description.is_empty()).then(|| sub.description.clone())?,
            ),
            CacheKeyField::OriginExe => KeyValue::OriginExe(
                request
                    .requester_exe()
                    .filter(|s| !s.is_empty())?
                    .to_owned(),
            ),
            CacheKeyField::OriginParentExe => KeyValue::OriginParentExe(
                request
                    .origin
                    .parent_exe
                    .as_deref()
                    .filter(|s| !s.is_empty())?
                    .to_owned(),
            ),
            CacheKeyField::AskPasswordId => KeyValue::AskPasswordId(
                sub.context
                    .ask_password
                    .as_ref()
                    .and_then(|hint| hint.id.as_deref())
                    .filter(|s| !s.is_empty())?
                    .to_owned(),
            ),
        };
        fields.push(value);
    }

    let uses_keygrip = rule.key.contains(&CacheKeyField::GpgKeygrip);
    let partition = match sub.source {
        Source::Pinentry if uses_keygrip => SourcePartition::PinentryKeygrip {
            origin_exe: request.origin.exe.clone(),
        },
        Source::Polkit => {
            // Distinguish PAM authentication identity (title) and individual PAM prompts.
            if sub.prompt.is_empty() {
                return None;
            }
            SourcePartition::Polkit {
                identity: sub.title.clone(),
                prompt: sub.prompt.clone(),
                origin_exe: request.origin.exe.clone(),
                parent_exe: request.origin.parent_exe.clone(),
            }
        }
        Source::AskPassword | Source::Sysagent => SourcePartition::SystemdAsk {
            source: sub.source.into(),
            origin_exe: request.origin.exe.clone(),
            parent_exe: request.origin.parent_exe.clone(),
            requester_exe: sub
                .context
                .ask_password
                .as_ref()
                .and_then(|hint| hint.exe.clone()),
            requester_unit: sub
                .context
                .ask_password
                .as_ref()
                .and_then(|hint| hint.unit.clone()),
        },
        _ => SourcePartition::Normal {
            source: sub.source.into(),
            origin_exe: request.origin.exe.clone(),
            parent_exe: request.origin.parent_exe.clone(),
        },
    };

    Some(CacheKey {
        rule_index,
        partition,
        fields,
    })
}

/// Evaluate cache policy for `request` against ordered `rules`.
pub fn plan_request(rules: &[CacheRule], request: &Request) -> RequestCachePlan {
    if request.submission.kind != Kind::Secret {
        return RequestCachePlan::Bypass;
    }
    let Some((rule_index, rule)) = rules
        .iter()
        .enumerate()
        .find(|(_, rule)| rule_matches(rule, request))
    else {
        return RequestCachePlan::Bypass;
    };
    let Some(key) = build_key(rule_index, rule, request) else {
        return RequestCachePlan::Bypass;
    };
    let sub = &request.submission;
    let has_error = !sub.error.is_empty();
    let protocol_allows_cache = match sub.source {
        Source::Pinentry => {
            sub.context.allow_external_password_cache && !sub.context.pinentry_repeat
        }
        _ => true,
    };
    if !protocol_allows_cache {
        return if has_error {
            RequestCachePlan::InvalidateOnly { key }
        } else {
            RequestCachePlan::Bypass
        };
    }
    let ticket = CacheTicket {
        key,
        ttl_secs: rule.ttl_secs,
        max_uses: rule.max_uses,
    };
    if has_error {
        RequestCachePlan::InvalidateAndRetry { ticket }
    } else {
        RequestCachePlan::LookupOrStore { ticket }
    }
}

struct CacheEntry {
    slot: usize,
    len: usize,
    expires_at: Instant,
    remaining_uses: u32,
}

/// Locked-memory secret cache with bounded entries, active expiry, and reinsert guards.
pub struct CacheStore {
    arena: LockedArena,
    entries: HashMap<CacheKey, CacheEntry>,
    lru: VecDeque<CacheKey>,
    free_slots: Vec<usize>,
    in_flight: BTreeMap<Uuid, CacheTicket>,
}

impl CacheStore {
    pub fn new() -> Result<Self> {
        let arena = LockedArena::new()?;
        Ok(Self {
            arena,
            entries: HashMap::new(),
            lru: VecDeque::new(),
            free_slots: (0..MAX_CACHE_ENTRIES).rev().collect(),
            in_flight: BTreeMap::new(),
        })
    }

    pub fn lookup(&mut self, key: &CacheKey, now: Instant) -> Option<Secret> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires_at <= now);
        if expired {
            self.remove_entry(key);
            return None;
        }
        let (slot, len, exhausted) = {
            let entry = self.entries.get_mut(key)?;
            entry.remaining_uses = entry.remaining_uses.saturating_sub(1);
            (entry.slot, entry.len, entry.remaining_uses == 0)
        };
        let secret = self.arena.read_slot(slot, len).ok();
        if exhausted || secret.is_none() {
            self.remove_entry(key);
        } else {
            self.touch_lru(key);
        }
        secret
    }

    pub fn register_in_flight(&mut self, id: Uuid, ticket: CacheTicket) {
        self.in_flight.insert(id, ticket);
    }

    pub fn remove_in_flight(&mut self, id: &Uuid) {
        self.in_flight.remove(id);
    }

    pub fn invalidate(&mut self, key: &CacheKey) {
        self.remove_entry(key);
        self.in_flight.retain(|_, ticket| &ticket.key != key);
    }

    pub fn clear(&mut self) {
        self.arena.wipe_all();
        self.entries.clear();
        self.lru.clear();
        self.free_slots = (0..MAX_CACHE_ENTRIES).rev().collect();
        self.in_flight.clear();
    }

    pub fn purge_expired(&mut self, now: Instant) {
        let expired: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.remove_entry(&key);
        }
    }

    pub fn next_expiry(&self) -> Option<Instant> {
        self.entries.values().map(|entry| entry.expires_at).min()
    }

    pub fn store_delivered(&mut self, id: Uuid, secret: &Secret, now: Instant) {
        let Some(ticket) = self.in_flight.remove(&id) else {
            return;
        };
        if secret.bytes().len() > MAX_SECRET {
            return;
        }
        self.purge_expired(now);
        let Some(expires_at) = now.checked_add(Duration::from_secs(ticket.ttl_secs)) else {
            return;
        };
        if self.entries.contains_key(&ticket.key) {
            self.remove_entry(&ticket.key);
        }
        if self.free_slots.is_empty()
            && let Some(oldest) = self.lru.pop_front()
        {
            self.remove_entry(&oldest);
        }
        let Some(slot) = self.free_slots.pop() else {
            return;
        };
        self.arena.write_slot(slot, secret.bytes());
        self.entries.insert(
            ticket.key.clone(),
            CacheEntry {
                slot,
                len: secret.bytes().len(),
                expires_at,
                remaining_uses: ticket.max_uses,
            },
        );
        self.lru.push_back(ticket.key);
    }

    fn remove_entry(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.arena.wipe_slot(entry.slot);
            self.free_slots.push(entry.slot);
        }
        if let Some(pos) = self.lru.iter().position(|existing| existing == key) {
            self.lru.remove(pos);
        }
    }

    fn touch_lru(&mut self, key: &CacheKey) {
        if let Some(pos) = self.lru.iter().position(|existing| existing == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.clone());
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn arena_contains_nonzero(&self) -> bool {
        self.arena.slice().iter().any(|&byte| byte != 0)
    }

    #[cfg(test)]
    pub(crate) fn arena_address_range(&self) -> (usize, usize) {
        self.arena.address_range()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::protocol::{AskPasswordHint, ContextHint, Origin, Status, Submission};

    fn test_request(source: Source, kind: Kind, prompt: &str) -> Request {
        let mut submission = Submission::new(kind, source, prompt.to_owned());
        submission.context = ContextHint::default();
        Request {
            id: Uuid::new_v4(),
            submission,
            origin: Origin {
                pid: Some(100),
                exe: Some("/usr/bin/upe".to_owned()),
                cgroup: Some("/user.slice/session-1.scope".to_owned()),
                unit: Some("session-1.scope".to_owned()),
                parent_exe: Some("/usr/bin/gpg-agent".to_owned()),
            },
            created_ms: 0,
            deadline_ms: 10_000,
            state: Status::Pending,
        }
    }

    #[test]
    fn locked_arena_sets_mlock_dontdump_and_dontfork_and_wipes_on_clear() {
        let mut store = CacheStore::new().unwrap();
        let (start, end) = store.arena_address_range();
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let lines: Vec<_> = smaps.lines().collect();
        // Tests run in parallel, and the kernel merges the arena with an
        // adjacent arena of another store that has the same flags, so look
        // for the mapping that contains it rather than one that equals it.
        let vma_range = |line: &str| {
            let (low, high) = line.split_whitespace().next()?.split_once('-')?;
            Some((
                usize::from_str_radix(low, 16).ok()?,
                usize::from_str_radix(high, 16).ok()?,
            ))
        };
        let (idx, (vma_start, vma_end)) = lines
            .iter()
            .enumerate()
            .find_map(|(idx, line)| {
                vma_range(line)
                    .filter(|&(low, high)| low <= start && end <= high)
                    .map(|range| (idx, range))
            })
            .expect("missing cache arena in /proc/self/smaps");
        let block = lines[idx..]
            .iter()
            .skip(1)
            .take_while(|line| !line.split_whitespace().next().unwrap_or("").contains('-'))
            .copied()
            .collect::<Vec<_>>();
        let locked_line = block
            .iter()
            .find(|line| line.starts_with("Locked:"))
            .expect("missing Locked line");
        let locked_kb: usize = locked_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(locked_kb * 1024, vma_end - vma_start);
        let flags_line = block
            .iter()
            .find(|line| line.starts_with("VmFlags:"))
            .expect("missing VmFlags line");
        let flags: Vec<_> = flags_line.split_whitespace().collect();
        assert!(
            flags.contains(&"lo"),
            "missing VM_LOCKED flag: {flags_line}"
        );
        assert!(
            flags.contains(&"dd"),
            "missing VM_DONTDUMP flag: {flags_line}"
        );
        assert!(
            flags.contains(&"dc"),
            "missing VM_DONTCOPY (MADV_DONTFORK) flag: {flags_line}"
        );

        let config = Config::from_str_for_test(
            r#"
[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 60
max_uses = 3
"#,
            None,
        )
        .unwrap();
        let mut req = test_request(Source::Pinentry, Kind::Secret, "PIN:");
        req.submission.context.allow_external_password_cache = true;
        req.submission.context.keyinfo =
            Some("n/0123456789ABCDEF0123456789ABCDEF01234567".to_owned());
        let RequestCachePlan::LookupOrStore { ticket } = plan_request(&config.cache, &req) else {
            panic!("expected LookupOrStore");
        };
        let secret = Secret::new(Zeroizing::new(b"locked-dummy-secret".to_vec())).unwrap();
        store.register_in_flight(req.id, ticket);
        store.store_delivered(req.id, &secret, Instant::now());
        assert!(store.arena_contains_nonzero());

        // Verify forked children never inherit the MADV_DONTFORK cache mapping.
        // SAFETY: Child only executes async-signal-safe open/read/close/_exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let mut found = false;
            let fd = unsafe { libc::open(c"/proc/self/maps".as_ptr(), libc::O_RDONLY) };
            if fd >= 0 {
                let mut buf = [0u8; 65536];
                let mut total = 0usize;
                loop {
                    let n = unsafe {
                        libc::read(
                            fd,
                            buf[total..].as_mut_ptr().cast(),
                            buf.len().saturating_sub(total),
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                    total += n as usize;
                    if total == buf.len() {
                        break;
                    }
                }
                unsafe { libc::close(fd) };
                if let Ok(text) = std::str::from_utf8(&buf[..total]) {
                    found = text
                        .lines()
                        .any(|line| line.starts_with(&format!("{start:x}-")));
                }
            }
            unsafe { libc::_exit(i32::from(found)) };
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);

        store.clear();
        assert!(!store.arena_contains_nonzero());
    }

    #[test]
    fn keygrip_validation_normalizes_hex_and_separates_n_and_s() {
        assert_eq!(
            parse_gpg_keygrip("n/0123456789ABCDEF0123456789abcdef01234567"),
            parse_gpg_keygrip("n/0123456789abcdef0123456789ABCDEF01234567")
        );
        assert_ne!(
            parse_gpg_keygrip("n/0123456789abcdef0123456789abcdef01234567"),
            parse_gpg_keygrip("s/0123456789abcdef0123456789abcdef01234567")
        );
        for bad in [
            "",
            "--clear",
            "n/test",
            "x/0123456789abcdef0123456789abcdef01234567",
            "N/0123456789abcdef0123456789abcdef01234567",
            "n/0123456789abcdef0123456789abcdef0123456",
            "n/0123456789abcdef0123456789abcdef012345678",
            "n/0123456789abcdef0123456789abcdef0123456g",
        ] {
            assert!(
                parse_gpg_keygrip(bad).is_none(),
                "expected None for {bad:?}"
            );
        }
    }

    #[test]
    fn rule_matching_gating_and_partitioning_enforced() {
        let config = Config::from_str_for_test(
            r#"
[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 60
max_uses = 2

[[cache]]
match = { source = "polkit", polkit_action = "org.example.*" }
key = ["source", "polkit_action", "unit"]
ttl_secs = 60
max_uses = 2

[[cache]]
match = { source = "askpass" }
key = ["source", "prompt"]
ttl_secs = 60
max_uses = 2
"#,
            None,
        )
        .unwrap();

        // Confirm & message never cache.
        for kind in [Kind::Confirm, Kind::Message] {
            let mut req = test_request(Source::Pinentry, kind, "Confirm?");
            req.submission.context.allow_external_password_cache = true;
            req.submission.context.keyinfo =
                Some("n/0123456789abcdef0123456789abcdef01234567".to_owned());
            assert!(matches!(
                plan_request(&config.cache, &req),
                RequestCachePlan::Bypass
            ));
        }

        // Pinentry requires allow-external-password-cache and rejects SETREPEAT and bad keygrips.
        let mut pin = test_request(Source::Pinentry, Kind::Secret, "PIN:");
        pin.submission.context.keyinfo =
            Some("n/0123456789abcdef0123456789abcdef01234567".to_owned());
        assert!(matches!(
            plan_request(&config.cache, &pin),
            RequestCachePlan::Bypass
        ));
        pin.submission.context.allow_external_password_cache = true;
        assert!(matches!(
            plan_request(&config.cache, &pin),
            RequestCachePlan::LookupOrStore { .. }
        ));
        pin.submission.context.pinentry_repeat = true;
        assert!(matches!(
            plan_request(&config.cache, &pin),
            RequestCachePlan::Bypass
        ));
        pin.submission.context.pinentry_repeat = false;
        pin.submission.error = "Bad passphrase".to_owned();
        assert!(matches!(
            plan_request(&config.cache, &pin),
            RequestCachePlan::InvalidateAndRetry { .. }
        ));
        pin.submission.error.clear();
        pin.submission.context.keyinfo = Some("n/not-a-keygrip".to_owned());
        assert!(matches!(
            plan_request(&config.cache, &pin),
            RequestCachePlan::Bypass
        ));

        // Polkit partitions identity (title) and prompt, and invalidates on protocol error text.
        let mut pk1 = test_request(Source::Polkit, Kind::Secret, "Password:");
        pk1.submission.title = "Authentication as alice".to_owned();
        pk1.submission.context.polkit_action = Some("org.example.action".to_owned());
        let mut pk2 = pk1.clone();
        pk2.submission.title = "Authentication as bob".to_owned();
        let mut pk3 = pk1.clone();
        pk3.submission.prompt = "Code 2:".to_owned();
        let RequestCachePlan::LookupOrStore { ticket: t1 } = plan_request(&config.cache, &pk1)
        else {
            panic!();
        };
        let RequestCachePlan::LookupOrStore { ticket: t2 } = plan_request(&config.cache, &pk2)
        else {
            panic!();
        };
        let RequestCachePlan::LookupOrStore { ticket: t3 } = plan_request(&config.cache, &pk3)
        else {
            panic!();
        };
        assert_ne!(t1.key, t2.key);
        assert_ne!(t1.key, t3.key);

        // Normal rules partition additionally by origin.exe and immediate caller (parent_exe).
        let mut ask1 = test_request(Source::Askpass, Kind::Secret, "Password:");
        ask1.origin.parent_exe = Some("/usr/bin/ssh".to_owned());
        let mut ask2 = ask1.clone();
        ask2.origin.parent_exe = Some("/usr/bin/sudo".to_owned());
        let RequestCachePlan::LookupOrStore { ticket: a1 } = plan_request(&config.cache, &ask1)
        else {
            panic!();
        };
        let RequestCachePlan::LookupOrStore { ticket: a2 } = plan_request(&config.cache, &ask2)
        else {
            panic!();
        };
        assert_ne!(a1.key, a2.key);

        // AskPassword hint unit is used rather than agent unit.
        let ask_cfg = Config::from_str_for_test(
            r#"
[[cache]]
match = { source = "ask-password", unit = "crypt.service" }
key = ["source", "unit"]
ttl_secs = 60
max_uses = 1
"#,
            None,
        )
        .unwrap();
        let mut sd = test_request(Source::AskPassword, Kind::Secret, "Disk:");
        sd.origin.unit = Some("upe-ask-password-agent.service".to_owned());
        sd.submission.context.ask_password = Some(AskPasswordHint {
            pid: 555,
            exe: Some("/usr/bin/systemd-cryptsetup".to_owned()),
            unit: Some("crypt.service".to_owned()),
            id: Some("cryptsetup:/dev/vda2".to_owned()),
            silent: true,
        });
        assert!(matches!(
            plan_request(&ask_cfg.cache, &sd),
            RequestCachePlan::LookupOrStore { .. }
        ));
    }

    #[test]
    fn ttl_max_uses_capacity_bound_and_reinsert_prevention_work() {
        let config = Config::from_str_for_test(
            r#"
[[cache]]
match = { source = "cli" }
key = ["source", "prompt"]
ttl_secs = 10
max_uses = 2
"#,
            None,
        )
        .unwrap();
        let mut store = CacheStore::new().unwrap();
        let base = Instant::now();

        let make_req = |prompt: &str| test_request(Source::Cli, Kind::Secret, prompt);
        let req = make_req("one");
        let RequestCachePlan::LookupOrStore { ticket } = plan_request(&config.cache, &req) else {
            panic!();
        };
        let secret = Secret::new(Zeroizing::new(b"secret-one".to_vec())).unwrap();
        store.register_in_flight(req.id, ticket.clone());
        store.store_delivered(req.id, &secret, base);
        assert_eq!(store.len(), 1);

        // Hit 1 and Hit 2 (max_uses = 2 -> wiped immediately on hit 2).
        assert_eq!(
            store
                .lookup(&ticket.key, base + Duration::from_secs(1))
                .unwrap()
                .bytes(),
            b"secret-one"
        );
        assert_eq!(store.len(), 1);
        assert_eq!(
            store
                .lookup(&ticket.key, base + Duration::from_secs(2))
                .unwrap()
                .bytes(),
            b"secret-one"
        );
        assert_eq!(store.len(), 0);
        assert!(!store.arena_contains_nonzero());

        // TTL expiry actively wipes slot without requiring lookup.
        let req2 = make_req("two");
        let RequestCachePlan::LookupOrStore { ticket: t2 } = plan_request(&config.cache, &req2)
        else {
            panic!();
        };
        store.register_in_flight(req2.id, t2.clone());
        store.store_delivered(req2.id, &secret, base);
        assert_eq!(store.next_expiry(), Some(base + Duration::from_secs(10)));
        store.purge_expired(base + Duration::from_secs(10));
        assert_eq!(store.len(), 0);
        assert!(!store.arena_contains_nonzero());

        // Reinsert blocked after clear or invalidate.
        let req3 = make_req("three");
        let RequestCachePlan::LookupOrStore { ticket: t3 } = plan_request(&config.cache, &req3)
        else {
            panic!();
        };
        store.register_in_flight(req3.id, t3.clone());
        store.clear();
        store.store_delivered(req3.id, &secret, base);
        assert_eq!(store.len(), 0);

        let req4 = make_req("four");
        let RequestCachePlan::LookupOrStore { ticket: t4 } = plan_request(&config.cache, &req4)
        else {
            panic!();
        };
        store.register_in_flight(req4.id, t4.clone());
        store.invalidate(&t4.key);
        store.store_delivered(req4.id, &secret, base);
        assert_eq!(store.len(), 0);

        // Capacity bound evicts LRU and never exceeds MAX_CACHE_ENTRIES.
        for idx in 0..=MAX_CACHE_ENTRIES {
            let prompt = format!("cap-{idx}");
            let r = make_req(&prompt);
            let RequestCachePlan::LookupOrStore { ticket } = plan_request(&config.cache, &r) else {
                panic!();
            };
            store.register_in_flight(r.id, ticket);
            store.store_delivered(r.id, &secret, base);
        }
        assert_eq!(store.len(), MAX_CACHE_ENTRIES);
        let first_req = make_req("cap-0");
        let RequestCachePlan::LookupOrStore { ticket: first_t } =
            plan_request(&config.cache, &first_req)
        else {
            panic!();
        };
        assert!(store.lookup(&first_t.key, base).is_none());
    }
}
