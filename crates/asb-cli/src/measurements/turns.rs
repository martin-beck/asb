//! Adapter-observed turn boundaries and conservative interval attribution.
use serde::{Deserialize, Serialize};

/// Equal Linux boot identities and equal monotonic namespace offsets identify
/// the same numerical clock even when Docker uses a distinct time namespace.
pub(crate) fn clock_domain() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        KernelMonotonicClock::for_pid(std::process::id()).map(|clock| clock.domain)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Transcript-free proof of a Linux monotonic time namespace. The boot
/// identity is hashed before publication; the numerical offset is required to
/// convert timestamps between two proven namespaces on the same boot.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct MonotonicClockEvidence {
    pub boot_domain: String,
    pub offset_seconds: i64,
    pub offset_nanos: u32,
}

#[cfg(target_os = "linux")]
pub(crate) fn current_monotonic_clock_evidence() -> Option<MonotonicClockEvidence> {
    use std::io::Read;
    let mut boot = String::new();
    std::fs::File::open("/proc/sys/kernel/random/boot_id")
        .ok()?
        .take(65)
        .read_to_string(&mut boot)
        .ok()?;
    let mut offsets = String::new();
    std::fs::File::open("/proc/self/timens_offsets")
        .ok()?
        .take(1025)
        .read_to_string(&mut offsets)
        .ok()?;
    let boot = boot.trim();
    let fields = offsets
        .lines()
        .filter(|line| line.split_whitespace().next() == Some("monotonic"))
        .collect::<Vec<_>>();
    let fields = fields.first()?.split_whitespace().collect::<Vec<_>>();
    let seconds = fields.get(1)?.parse::<i64>().ok()?;
    let nanos = fields.get(2)?.parse::<u32>().ok()?;
    let boot_domain = boot_domain_from(boot)?;
    (fields.len() == 3 && nanos < 1_000_000_000).then_some(MonotonicClockEvidence {
        boot_domain,
        offset_seconds: seconds,
        offset_nanos: nanos,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn current_monotonic_clock_evidence() -> Option<MonotonicClockEvidence> {
    None
}

/// A kernel `CLOCK_MONOTONIC` timestamp normalized to one agent root's time
/// namespace. eBPF programs run in the host kernel clock, while an agent can
/// report its turn boundaries from a nested time namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KernelMonotonicClock {
    pub(crate) domain: String,
    offset_ns: i128,
}

impl KernelMonotonicClock {
    pub(crate) fn from_recorded_domain(domain: String, seconds: i64, nanos: u32) -> Option<Self> {
        (domain.len() == 64
            && domain.bytes().all(|byte| byte.is_ascii_hexdigit())
            && nanos < 1_000_000_000)
            .then_some(Self {
                domain,
                offset_ns: seconds as i128 * 1_000_000_000 + nanos as i128,
            })
    }
    #[cfg(test)]
    pub(crate) fn new(boot: &str, seconds: i64, nanos: u32) -> Result<Self, String> {
        Self::from_evidence(boot, &format!("monotonic {seconds} {nanos}"))
            .ok_or_else(|| "invalid reference-agent monotonic clock evidence".into())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn for_pid(pid: u32) -> Option<Self> {
        use std::io::Read;
        let mut boot = String::new();
        std::fs::File::open("/proc/sys/kernel/random/boot_id")
            .ok()?
            .take(65)
            .read_to_string(&mut boot)
            .ok()?;
        let mut offsets = String::new();
        std::fs::File::open(format!("/proc/{pid}/timens_offsets"))
            .ok()?
            .take(1025)
            .read_to_string(&mut offsets)
            .ok()?;
        Self::from_evidence(&boot, &offsets)
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn for_pid(_: u32) -> Option<Self> {
        None
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn from_evidence(boot: &str, offsets: &str) -> Option<Self> {
        let domain = clock_domain_from(boot, offsets)?;
        let fields = offsets
            .lines()
            .filter(|line| line.split_whitespace().next() == Some("monotonic"))
            .collect::<Vec<_>>();
        let fields = fields.first()?.split_whitespace().collect::<Vec<_>>();
        let seconds = fields.get(1)?.parse::<i64>().ok()?;
        let nanos = fields.get(2)?.parse::<u32>().ok()?;
        (nanos < 1_000_000_000).then_some(Self {
            domain,
            offset_ns: seconds as i128 * 1_000_000_000 + nanos as i128,
        })
    }

    pub(crate) fn normalize(&self, kernel_ns: u64) -> Option<u64> {
        u64::try_from(kernel_ns as i128 + self.offset_ns).ok()
    }

    pub(crate) fn interval_turn(
        &self,
        boundaries: &Boundaries,
        start_kernel_ns: u64,
        end_kernel_ns: u64,
    ) -> Option<u64> {
        boundaries.interval_turn(
            &self.domain,
            self.normalize(start_kernel_ns)?,
            self.normalize(end_kernel_ns)?,
        )
    }
}

/// Require independent root-process and adapter boundary witnesses to agree.
pub(crate) fn qualified_turn_clock(
    root: Option<&KernelMonotonicClock>,
    boundary: Option<KernelMonotonicClock>,
) -> Option<KernelMonotonicClock> {
    let root = root?;
    let boundary = boundary?;
    (root.domain == boundary.domain).then_some(boundary)
}

#[cfg(test)]
thread_local! {
    static TEST_BOUNDARY_BOOT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestBoundaryBoot;

#[cfg(test)]
impl TestBoundaryBoot {
    pub(crate) fn new(boot: &str) -> Self {
        TEST_BOUNDARY_BOOT.with(|value| {
            assert!(value.borrow().is_none());
            *value.borrow_mut() = Some(boot.to_owned());
        });
        Self
    }
}

#[cfg(test)]
impl Drop for TestBoundaryBoot {
    fn drop(&mut self) {
        TEST_BOUNDARY_BOOT.with(|value| *value.borrow_mut() = None);
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn clock_domain_from(boot: &str, offsets: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let boot = boot.trim();
    if boot.len() != 36
        || !boot.bytes().enumerate().all(|(index, b)| {
            if [8, 13, 18, 23].contains(&index) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || offsets.len() > 1024
    {
        return None;
    }
    let fields = offsets
        .lines()
        .filter(|line| line.split_whitespace().next() == Some("monotonic"))
        .collect::<Vec<_>>();
    if fields.len() != 1 {
        return None;
    }
    let fields = fields[0].split_whitespace().collect::<Vec<_>>();
    if fields.len() != 3 {
        return None;
    }
    let seconds = fields[1].parse::<i64>().ok()?;
    let nanos = fields[2].parse::<u32>().ok()?;
    if nanos >= 1_000_000_000 {
        return None;
    }
    Some(format!(
        "{:x}",
        Sha256::digest(format!("asb-turn-monotonic-v1\0{boot}\0{seconds}\0{nanos}"))
    ))
}

#[cfg(any(target_os = "linux", test))]
fn boot_domain_from(boot: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let boot = boot.trim();
    if boot.len() != 36
        || !boot.bytes().enumerate().all(|(index, b)| {
            if [8, 13, 18, 23].contains(&index) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    Some(format!(
        "{:x}",
        Sha256::digest(format!("asb-turn-boot-v1\0{boot}"))
    ))
}

/// A completed turn includes inference and the tools performed in that turn.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Turn {
    pub index: u64,
    pub start_ns: u64,
    pub end_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<u64>,
}

/// Adapter-observed session lifecycles, not proof of kernel event ownership.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionTimeline {
    schema_version: u32,
    source: String,
    clock: String,
    clock_domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publication: Option<String>,
    sessions: Vec<ObservedSession>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservedSession {
    id: u64,
    parent: Option<u64>,
    completed: bool,
    turns: Vec<Turn>,
}

impl SessionTimeline {
    pub(super) fn observed_session_ids(&self) -> std::collections::BTreeSet<u64> {
        self.sessions.iter().map(|session| session.id).collect()
    }

    /// Completed turns remain useful observations even if a child session is active.
    pub(crate) fn observed_temporal_windows(
        &self,
        boundaries: &Boundaries,
    ) -> Result<Vec<super::turn_attribution::TurnWindow>, String> {
        self.validate(boundaries)?;
        Ok(self
            .sessions
            .iter()
            .flat_map(|session| {
                session
                    .turns
                    .iter()
                    .map(move |turn| super::turn_attribution::TurnWindow {
                        id: super::turn_attribution::TurnId {
                            session: session.id,
                            turn: turn.index,
                        },
                        interval: super::turn_attribution::Interval {
                            start: turn.start_ns,
                            end: turn.end_ns,
                        },
                    })
            })
            .collect())
    }

    pub(crate) fn temporal_source(&self) -> &str {
        &self.source
    }

    pub(crate) fn publication(&self) -> Option<&str> {
        self.publication.as_deref()
    }

    pub(crate) fn contains_turn(&self, session: u64, turn: u64) -> bool {
        self.sessions
            .iter()
            .any(|entry| entry.id == session && entry.turns.iter().any(|item| item.index == turn))
    }

    pub(crate) fn incomplete_sessions(&self) -> bool {
        self.sessions.iter().any(|session| !session.completed)
    }

    /// Pi observes only its root session; this does not assert no delegation.
    pub(crate) fn pi_root(boundaries: &Boundaries) -> Self {
        Self {
            schema_version: 1,
            source: PI_OPERATION_SOURCE.into(),
            clock: boundaries.clock.clone(),
            clock_domain: boundaries.clock_domain.clone(),
            publication: None,
            sessions: vec![ObservedSession {
                id: 1,
                parent: None,
                completed: boundaries.completed,
                turns: boundaries.turns.clone(),
            }],
        }
    }

    pub(crate) fn validate(&self, boundaries: &Boundaries) -> Result<(), String> {
        if self.schema_version != 1
            || !matches!(
                self.source.as_str(),
                OPENCODE_OPERATION_SOURCE | PI_OPERATION_SOURCE
            )
            || self.clock != boundaries.clock
            || self.clock_domain != boundaries.clock_domain
            || self.sessions.is_empty()
            || self.sessions.len() > 1024
        {
            return Err("invalid session timeline source, clock or size".into());
        }
        let mut total = 0usize;
        for (index, session) in self.sessions.iter().enumerate() {
            let id = index as u64 + 1;
            if session.id != id
                || (id == 1 && session.parent.is_some())
                || (id > 1
                    && !session
                        .parent
                        .is_some_and(|parent| parent > 0 && parent < id))
            {
                return Err("invalid session timeline ancestry".into());
            }
            total = total.saturating_add(session.turns.len());
            if total > 4096 {
                return Err("session timeline exceeds turn limit".into());
            }
            let mut last_end = 0;
            for (position, turn) in session.turns.iter().enumerate() {
                if turn.index != position as u64 + 1
                    || turn.start_ns == 0
                    || turn.end_ns <= turn.start_ns
                    || turn.start_ns < last_end
                    || turn
                        .tool_calls
                        .is_some_and(|count| count > MAX_TOOLS_PER_TURN)
                {
                    return Err("invalid session turn interval".into());
                }
                last_end = turn.end_ns;
            }
        }
        if self.sessions[0].completed != boundaries.completed
            || self.sessions[0].turns != boundaries.turns
        {
            return Err("root session does not match root turn evidence".into());
        }
        Ok(())
    }
}

const PI_OPERATION_SOURCE: &str = "pi-extension-turn-end-v1";
const OPENCODE_OPERATION_SOURCE: &str = "opencode-step-finish-v1";
const MAX_TOOLS_PER_TURN: u64 = 64;
const MAX_OPERATION_DOCUMENT_RECORDS: usize = 65_536;
const MAX_OPERATION_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;

/// Adapter-owned evidence that the active agent phase started before the
/// first logical turn or ended after the last one. It never changes the raw
/// lifecycle timestamps; it only permits collector attribution at the two
/// outer edges of a completed run.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EdgeAttributionEnvelope {
    pub source: String,
    pub start_ns: u64,
    pub end_ns: u64,
}

/// Versioned, transcript-free evidence supplied by an agent lifecycle hook.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Boundaries {
    pub schema_version: u32,
    pub clock: String,
    pub clock_domain: String,
    /// The agent's `timens_offsets` monotonic tuple. It lets a host-kernel
    /// collector normalize eBPF timestamps into the agent's clock domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_monotonic_offset_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_monotonic_offset_nanos: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_monotonic_boot_domain: Option<String>,
    /// Optional adapter-owned evidence for collector attribution at the first
    /// and final turn edges. Raw `turns` remain the logical lifecycle record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_attribution_envelope: Option<EdgeAttributionEnvelope>,
    pub completed: bool,
    pub turn_end_events: u64,
    pub total_turns: u64,
    pub turns: Vec<Turn>,
}

impl Boundaries {
    pub(crate) fn kernel_monotonic_clock(&self) -> Option<KernelMonotonicClock> {
        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            let seconds = self.kernel_monotonic_offset_seconds?;
            let nanos = self.kernel_monotonic_offset_nanos?;
            #[cfg(test)]
            if let Some(boot) = TEST_BOUNDARY_BOOT.with(|value| value.borrow().clone()) {
                return kernel_monotonic_clock_from_evidence(
                    &boot,
                    seconds,
                    nanos,
                    &self.clock_domain,
                );
            }
            let mut boot = String::new();
            std::fs::File::open("/proc/sys/kernel/random/boot_id")
                .ok()?
                .take(65)
                .read_to_string(&mut boot)
                .ok()?;
            kernel_monotonic_clock_from_evidence(&boot, seconds, nanos, &self.clock_domain)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub(crate) fn validate(&self, reported_turns: Option<u64>) -> Result<(), String> {
        self.validate_with_tool_limit(reported_turns, true)
    }

    /// Old semantic reports were published before the per-turn tool cap.
    pub(crate) fn validate_historical(&self, reported_turns: Option<u64>) -> Result<(), String> {
        self.validate_with_tool_limit(reported_turns, false)
    }

    fn validate_with_tool_limit(
        &self,
        reported_turns: Option<u64>,
        enforce_tool_limit: bool,
    ) -> Result<(), String> {
        if self.schema_version != 1 || self.clock != "CLOCK_MONOTONIC" {
            return Err("unsupported agent turn clock or schema".into());
        }
        if self.clock_domain.len() != 64
            || !self.clock_domain.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("agent turn clock domain is unavailable or malformed".into());
        }
        if !self.completed || self.turns.is_empty() || self.turns.len() > 4096 {
            return Err("agent turn stream is incomplete, empty or exceeds 4096 turns".into());
        }
        if self.turn_end_events != self.total_turns
            || self.total_turns != self.turns.len() as u64
            || reported_turns != Some(self.total_turns)
        {
            return Err(format!(
                "agent turn count mismatch: {} turn_end events, {} reported total turns, {} completed intervals, adapter total {:?}",
                self.turn_end_events,
                self.total_turns,
                self.turns.len(),
                reported_turns
            ));
        }
        let mut previous_end = 0;
        for (index, turn) in self.turns.iter().enumerate() {
            if turn.index != index as u64 + 1
                || turn.start_ns == 0
                || turn.end_ns <= turn.start_ns
                || turn.start_ns < previous_end
                || (enforce_tool_limit
                    && turn
                        .tool_calls
                        .is_some_and(|count| count > MAX_TOOLS_PER_TURN))
            {
                return Err(
                    "agent turns must be ordered, nonoverlapping completed intervals".into(),
                );
            }
            previous_end = turn.end_ns;
        }
        if let Some(envelope) = &self.edge_attribution_envelope {
            let first = &self.turns[0];
            let last = self.turns.last().expect("nonempty turns");
            if !matches!(
                envelope.source.as_str(),
                "pi-extension-active-phase-v1" | "asb-controller-execution-phase-v1"
            ) || envelope.start_ns == 0
                || envelope.end_ns <= envelope.start_ns
                || envelope.start_ns > first.start_ns
                || envelope.end_ns < last.end_ns
            {
                return Err(
                    "agent edge attribution envelope is malformed or does not enclose raw turn edges"
                        .into(),
                );
            }
        }
        if self
            .kernel_monotonic_boot_domain
            .as_deref()
            .is_some_and(|domain| {
                domain.len() != 64 || !domain.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err("agent turn boot identity is malformed".into());
        }
        Ok(())
    }

    /// Logical lifecycle turns, widened only at the outer edges when an
    /// adapter supplied validated active-phase evidence. Interior gaps remain
    /// deliberately unassigned.
    pub(crate) fn attribution_turns(&self) -> Vec<Turn> {
        let mut turns = self.turns.clone();
        if let Some(envelope) = &self.edge_attribution_envelope {
            turns[0].start_ns = envelope.start_ns;
            let last = turns.len() - 1;
            turns[last].end_ns = envelope.end_ns;
        }
        turns
    }

    pub(crate) fn with_edge_attribution_envelope(
        &self,
        envelope: Option<EdgeAttributionEnvelope>,
    ) -> Self {
        let mut copy = self.clone();
        copy.edge_attribution_envelope = envelope;
        copy
    }

    /// Rates/deltas cover the entire observed interval; a crossing interval
    /// cannot be assigned by just its end timestamp or split proportionally.
    /// Callers must validate the boundaries before lookup; binary search
    /// requires ordered, nonoverlapping turns and a validated edge envelope.
    pub(crate) fn interval_turn(&self, domain: &str, start: u64, end: u64) -> Option<u64> {
        if domain != self.clock_domain || end <= start {
            return None;
        }
        let first = self.turns.first()?;
        let next = self.turns.partition_point(|turn| turn.start_ns <= start);
        let index = next.saturating_sub(1);
        let turn = &self.turns[index];
        let effective_start = if index == 0 {
            self.edge_attribution_envelope
                .as_ref()
                .map_or(first.start_ns, |envelope| envelope.start_ns)
        } else {
            turn.start_ns
        };
        let effective_end = if index + 1 == self.turns.len() {
            self.edge_attribution_envelope
                .as_ref()
                .map_or(turn.end_ns, |envelope| envelope.end_ns)
        } else {
            turn.end_ns
        };
        (start >= effective_start && end <= effective_end).then_some(turn.index)
    }
}

/// A temporal classification, not a claim that the turn caused the event.
/// Lifecycle overhead can be allocated to an adjacent turn for accounting,
/// but that allocation is deliberately distinct from `turn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct TurnContext {
    pub phase: &'static str,
    pub turn: Option<u64>,
    pub adjacent_turns: Vec<u64>,
    pub allocated_turn: Option<u64>,
    pub allocation_basis: Option<&'static str>,
    pub causal_ownership: &'static str,
}

impl TurnContext {
    fn new(
        phase: &'static str,
        turn: Option<u64>,
        adjacent_turns: Vec<u64>,
        allocated_turn: Option<u64>,
        allocation_basis: Option<&'static str>,
    ) -> Self {
        Self {
            phase,
            turn,
            adjacent_turns,
            allocated_turn,
            allocation_basis,
            causal_ownership: "unknown",
        }
    }
}

/// The same validated timeline can be used by every agent adapter and collector.
/// Half-open event intervals are only assigned when fully inside a raw turn.
pub(crate) struct ContextTimeline {
    boundaries: Boundaries,
    execution: Option<EdgeAttributionEnvelope>,
}

impl ContextTimeline {
    pub(crate) fn new(
        boundaries: &Boundaries,
        execution: Option<EdgeAttributionEnvelope>,
    ) -> Option<Self> {
        let boundaries = boundaries.with_edge_attribution_envelope(None);
        boundaries.validate(Some(boundaries.total_turns)).ok()?;
        if let Some(envelope) = &execution {
            boundaries
                .with_edge_attribution_envelope(Some(envelope.clone()))
                .validate(Some(boundaries.total_turns))
                .ok()?;
        }
        Some(Self {
            boundaries,
            execution,
        })
    }

    pub(crate) fn classify(&self, domain: &str, start: u64, end: u64) -> TurnContext {
        if domain != self.boundaries.clock_domain || end <= start {
            return TurnContext::new("clock-unavailable", None, vec![], None, None);
        }
        let turns = &self.boundaries.turns;
        let next = turns.partition_point(|turn| turn.start_ns <= start);
        if next > 0 && end <= turns[next - 1].end_ns {
            let turn = turns[next - 1].index;
            return TurnContext::new(
                "turn",
                Some(turn),
                vec![turn],
                Some(turn),
                Some("raw-turn-window"),
            );
        }
        let first_overlap = turns.partition_point(|turn| turn.end_ns <= start);
        let after_overlap = turns.partition_point(|turn| turn.start_ns < end);
        let overlaps = turns[first_overlap..after_overlap.max(first_overlap)]
            .iter()
            .map(|turn| turn.index)
            .collect::<Vec<_>>();
        if !overlaps.is_empty() {
            return TurnContext::new("boundary-crossing", None, overlaps, None, None);
        }
        let first = &turns[0];
        let last = turns.last().expect("validated nonempty turns");
        if end <= first.start_ns {
            return match &self.execution {
                Some(envelope) if start >= envelope.start_ns => TurnContext::new(
                    "startup",
                    None,
                    vec![first.index],
                    Some(first.index),
                    Some("startup-to-first-turn"),
                ),
                Some(envelope) if end > envelope.start_ns => TurnContext::new(
                    "execution-boundary-crossing",
                    None,
                    vec![first.index],
                    None,
                    None,
                ),
                Some(_) => TurnContext::new("outside-execution", None, vec![], None, None),
                None => TurnContext::new("before-first-turn", None, vec![first.index], None, None),
            };
        }
        if start >= last.end_ns {
            return match &self.execution {
                Some(envelope) if end <= envelope.end_ns => TurnContext::new(
                    "teardown",
                    None,
                    vec![last.index],
                    Some(last.index),
                    Some("teardown-to-last-turn"),
                ),
                Some(envelope) if start < envelope.end_ns => TurnContext::new(
                    "execution-boundary-crossing",
                    None,
                    vec![last.index],
                    None,
                    None,
                ),
                Some(_) => TurnContext::new("outside-execution", None, vec![], None, None),
                None => TurnContext::new("after-last-turn", None, vec![last.index], None, None),
            };
        }
        if next > 0 && next < turns.len() {
            let pair = &turns[next - 1..=next];
            if start >= pair[0].end_ns && end <= pair[1].start_ns {
                return TurnContext::new(
                    "inter-turn",
                    None,
                    vec![pair[0].index, pair[1].index],
                    Some(pair[0].index),
                    Some("inter-turn-to-previous-turn"),
                );
            }
        }
        TurnContext::new("unclassified", None, vec![], None, None)
    }
}

fn kernel_monotonic_clock_from_evidence(
    boot: &str,
    seconds: i64,
    nanos: u32,
    domain: &str,
) -> Option<KernelMonotonicClock> {
    if nanos >= 1_000_000_000 {
        return None;
    }
    let expected = clock_domain_from(boot, &format!("monotonic {seconds} {nanos}"))?;
    (expected == domain).then_some(KernelMonotonicClock {
        domain: expected,
        offset_ns: seconds as i128 * 1_000_000_000 + nanos as i128,
    })
}

/// A collector owns the measurement semantics and the source clock proof.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Observation {
    pub turn: u64,
    pub metric: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub value: f64,
    pub unit: Unit,
    pub semantics: Semantics,
}

/// Bounded adapter-owned event detail, independent of numeric aggregation.
/// The event interval obeys the same clock/scope rules as an observation.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Event {
    /// Stable, nonzero sequence within this collector's capture.
    pub id: u64,
    pub turn: u64,
    pub start_ns: u64,
    pub end_ns: u64,
    pub name: String,
    pub fields: std::collections::BTreeMap<String, serde_json::Value>,
}

/// A reference to an event in one collector capture, not a causal operation ID.
pub(crate) fn observed_operation(
    number: usize,
    collector: &str,
    event: &Event,
) -> serde_json::Value {
    serde_json::json!({
        "id":format!("observed-{number}"), "turn":event.turn,
        "kind":"other", "evidence":"observed",
        "source":{"collector":collector,"event_id":event.id},
    })
}

pub(crate) fn validate_observed_operation(
    operation: &serde_json::Value,
    number: u64,
    collector: &str,
    event: &serde_json::Value,
    provenance: bool,
) -> Result<(), String> {
    if operation["id"] != format!("observed-{number}")
        || operation["turn"] != event["turn"]
        || operation["kind"] != "other"
        || operation["evidence"] != "observed"
    {
        return Err("observed operation differs from collector event".into());
    }
    match (provenance, operation.get("source")) {
        (false, None) => Ok(()),
        (true, Some(source))
            if event["id"].as_u64().is_some_and(|id| id > 0)
                && *source == serde_json::json!({"collector":collector,"event_id":event["id"]}) =>
        {
            Ok(())
        }
        _ => Err("observed operation source differs from collector event".into()),
    }
}

pub(crate) fn observed_provenance_version(document: &serde_json::Value) -> Result<bool, String> {
    match document.get("observed_source_version") {
        None => {
            if document["observed_operations"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item.get("source").is_some()))
            {
                Err("observed operation source version is missing".into())
            } else {
                Ok(false)
            }
        }
        Some(value) if value == 1 => Ok(true),
        _ => Err("unsupported observed operation source version".into()),
    }
}

/// Validate links against turn events without assigning any causal meaning.
pub(crate) fn validate_observed_sources(
    directory: &std::path::Path,
    operations: &serde_json::Value,
    turns: &serde_json::Value,
) -> Result<bool, String> {
    let provenance = observed_provenance_version(operations)?;
    if operations["status"] == "unavailable" && !provenance {
        return Ok(false);
    }
    let collectors = turns["collectors"]
        .as_object()
        .ok_or("turn collectors missing")?;
    let order = operations["observed_collector_order"]
        .as_array()
        .ok_or("observed collector order missing")?;
    let inline = operations["observed_operations"]
        .as_array()
        .ok_or("inline observed operations missing")?;
    let manifest = operations
        .get("observed_operation_pages")
        .filter(|value| !value.is_null());
    let mut inline_operations = inline.iter();
    let mut names = std::collections::BTreeSet::new();
    let mut source_ids = std::collections::BTreeSet::new();
    let mut expected = 1u64;
    let mut paged_first = None;
    let mut paged_events = None;
    for name in order {
        let name = name.as_str().ok_or("invalid observed collector order")?;
        if !names.insert(name) {
            return Err("duplicate observed collector order entry".into());
        }
        let collector = collectors.get(name).ok_or("unknown observed collector")?;
        let event_pages = collector
            .get("event_pages")
            .filter(|value| !value.is_null());
        if let Some(event_pages) = event_pages {
            if name != "landlock" || manifest.is_none() || paged_first.is_some() {
                return Err("unsupported observed operation page layout".into());
            }
            let count = collector["event_coverage"]["accepted_events"]
                .as_u64()
                .ok_or("paged event count missing")?;
            if count > 1_000_000 {
                return Err("paged source count exceeds its bound".into());
            }
            paged_first = Some(expected);
            paged_events = Some((event_pages, count));
            expected = expected
                .checked_add(count)
                .ok_or("observed operation count overflow")?;
        } else {
            for event in collector["events"]
                .as_array()
                .ok_or("inline collector events missing")?
            {
                let operation = inline_operations
                    .next()
                    .ok_or("inline observed operations incomplete")?;
                validate_observed_operation(operation, expected, name, event, provenance)?;
                if provenance && !source_ids.insert((name, event["id"].as_u64().unwrap())) {
                    return Err("duplicate observed operation source".into());
                }
                expected = expected
                    .checked_add(1)
                    .ok_or("observed operation count overflow")?;
            }
        }
    }
    if names.len() != collectors.len() || inline_operations.next().is_some() {
        return Err("inline observed operations differ from collector events".into());
    }
    match (manifest, paged_events, paged_first) {
        (None, None, None) => {}
        (Some(manifest), Some((events, count)), Some(first)) => {
            if manifest["directory"] != "landlock-observed-operations"
                || events["directory"] != "landlock-turn-details"
            {
                return Err("invalid observed operation page directories".into());
            }
            let mut ids = std::collections::BTreeMap::new();
            crate::collectors::adapters::landlock::implementation::visit_pages(
                directory,
                events,
                |page| {
                    for entry in page {
                        if entry["partition"] == "assigned" {
                            let event = &entry["event"];
                            let id = event["id"]
                                .as_u64()
                                .filter(|id| *id > 0)
                                .ok_or("invalid paged source id")?;
                            if ids.insert(id, event["turn"].clone()).is_some() {
                                return Err("duplicate paged source id".into());
                            }
                            if ids.len() > count as usize {
                                return Err("paged source count exceeds recorded bound".into());
                            }
                        }
                    }
                    Ok(())
                },
            )?;
            if ids.len() as u64 != count {
                return Err("paged source count mismatch".into());
            }
            let mut n = 0u64;
            crate::collectors::adapters::landlock::implementation::visit_pages(
                directory,
                manifest,
                |page| {
                    for operation in page {
                        let id = if provenance {
                            operation["source"]["event_id"]
                                .as_u64()
                                .ok_or("invalid paged operation source")?
                        } else {
                            0
                        };
                        let event = if provenance {
                            let turn = ids
                                .remove(&id)
                                .ok_or("paged operation source missing or duplicated")?;
                            serde_json::json!({"id":id,"turn":turn})
                        } else {
                            serde_json::json!({"turn":operation["turn"]})
                        };
                        validate_observed_operation(
                            operation,
                            first
                                .checked_add(n)
                                .ok_or("observed operation count overflow")?,
                            "landlock",
                            &event,
                            provenance,
                        )?;
                        n = n
                            .checked_add(1)
                            .ok_or("observed operation count overflow")?;
                    }
                    Ok(())
                },
            )?;
            if n != count || (provenance && !ids.is_empty()) {
                return Err("paged observed operations incomplete".into());
            }
        }
        _ => return Err("observed operation page layout mismatch".into()),
    }
    Ok(provenance)
}

/// An admitted collector event retained outside the exclusive per-turn view.
/// It is evidence, not a dropped measurement: `reason` explains why it could
/// not truthfully be assigned to exactly one completed turn.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct UnattributedEvent {
    pub id: u64,
    pub start_ns: u64,
    pub end_ns: u64,
    pub name: String,
    pub fields: std::collections::BTreeMap<String, serde_json::Value>,
    pub reason: UnattributedReason,
    /// Completed turns touched by the interval, retained for inspection but
    /// never used to allocate a value to either turn.
    pub adjacent_turns: Vec<u64>,
}

pub(crate) struct StreamedEvents {
    pub event_pages: serde_json::Value,
    pub operation_pages: serde_json::Value,
    pub assigned: usize,
    pub retained: usize,
    pub crossing: usize,
    pub turns: std::collections::BTreeSet<u64>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum UnattributedReason {
    CrossesTurnBoundary,
    OutsideCompletedTurn,
}

fn validate_events(
    events: &[Event],
    boundaries: &Boundaries,
    source: &Source,
) -> Result<(), String> {
    validate_events_with_limit(events, boundaries, source, 8 * 1024 * 1024)
}

fn validate_events_with_limit(
    events: &[Event],
    boundaries: &Boundaries,
    source: &Source,
    byte_limit: usize,
) -> Result<(), String> {
    let mut bytes = 0usize;
    let mut ids = std::collections::BTreeSet::new();
    let event_limit = if byte_limit > 8 * 1024 * 1024 {
        1_000_000
    } else {
        65_536
    };
    if events.len() > event_limit {
        return Err(format!("more than {event_limit} attributed events"));
    }
    for event in events {
        let payload = serde_json::to_string(&event.fields).map_err(|error| error.to_string())?;
        if event.id == 0
            || !ids.insert(event.id)
            || event.name.is_empty()
            || event.name.len() > 256
            || event.fields.len() > 32
            || event.fields.iter().any(|(key, value)| {
                key.is_empty()
                    || key.len() > 128
                    || serde_json::to_string(value).map_or(true, |value| value.len() > 8192)
            })
            || boundaries.interval_turn(
                source.clock_domain.as_deref().unwrap_or(""),
                event.start_ns,
                event.end_ns,
            ) != Some(event.turn)
        {
            return Err("malformed, excessive or uncorrelated attributed event".into());
        }
        bytes += event.name.len() + payload.len();
        if bytes > byte_limit {
            return Err(format!(
                "attributed event details exceed {byte_limit} bytes"
            ));
        }
    }
    Ok(())
}

fn validate_unattributed_events(
    events: &[UnattributedEvent],
    boundaries: &Boundaries,
    source: &Source,
) -> Result<(), String> {
    validate_unattributed_events_with_limit(events, boundaries, source, 8 * 1024 * 1024)
}

fn validate_unattributed_events_with_limit(
    events: &[UnattributedEvent],
    boundaries: &Boundaries,
    source: &Source,
    byte_limit: usize,
) -> Result<(), String> {
    if !events.is_empty()
        && source.clock_domain.as_deref() != Some(boundaries.clock_domain.as_str())
    {
        return Err("retained events require proof of the agent turn clock domain".into());
    }
    let mut bytes = 0usize;
    let mut ids = std::collections::BTreeSet::new();
    let event_limit = if byte_limit > 8 * 1024 * 1024 {
        1_000_000
    } else {
        65_536
    };
    if events.len() > event_limit {
        return Err(format!(
            "more than {event_limit} retained non-exclusive events"
        ));
    }
    for event in events {
        let payload = serde_json::to_string(&event.fields).map_err(|error| error.to_string())?;
        let domain = source.clock_domain.as_deref().unwrap_or("");
        let expected_turns = boundaries
            .attribution_turns()
            .iter()
            .filter(|turn| event.start_ns < turn.end_ns && event.end_ns > turn.start_ns)
            .map(|turn| turn.index)
            .collect::<Vec<_>>();
        if event.id == 0
            || !ids.insert(event.id)
            || event.name.is_empty()
            || event.name.len() > 256
            || event.end_ns <= event.start_ns
            || event.fields.len() > 32
            || event.fields.iter().any(|(key, value)| {
                key.is_empty()
                    || key.len() > 128
                    || serde_json::to_string(value).map_or(true, |value| value.len() > 8192)
            })
            || boundaries
                .interval_turn(domain, event.start_ns, event.end_ns)
                .is_some()
            || event.adjacent_turns != expected_turns
            || matches!(event.reason, UnattributedReason::CrossesTurnBoundary)
                == expected_turns.is_empty()
        {
            return Err("malformed or falsely classified retained non-exclusive event".into());
        }
        bytes += event.name.len() + payload.len();
        if bytes > byte_limit {
            return Err(format!(
                "retained non-exclusive event details exceed {byte_limit} bytes"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Unit {
    Milliseconds,
    Bytes,
    Count,
    Samples,
    Percent,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Semantics {
    Delta,
    Gauge,
}

/// Collector-owned scope and interval coverage; retained independently from
/// whether any one turn was long enough to contain an observation.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Source {
    pub scope: String,
    pub source: String,
    pub clock_domain: Option<String>,
    pub intervals_observed: usize,
    /// Number of admitted event records decoded by the collector before turn
    /// classification. When present, every record must be published exactly
    /// once as either exclusive or retained non-exclusive evidence.
    pub events_observed: Option<usize>,
    /// Optional collector-specific qualification for the counted event subset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<SourceClassification>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct SourceClassification {
    /// Classification only; not a claim of capture, attribution, or causal completeness.
    pub complete: Option<bool>,
    pub count_scope: &'static str,
}

/// Explicit adapter semantic evidence. It deliberately contains no prompt,
/// arguments, paths, command output, or tool result payloads.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SemanticOperation {
    pub id: String,
    pub turn: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub kind: String,
    pub source: String,
    /// Ephemeral keyed tool result call ID digest, never the ID or tool input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_call_id_sha256: Option<String>,
    /// Attempt-keyed exact native call identity; never retained in reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_call_id_sha256: Option<String>,
}

impl SemanticOperation {
    fn validate(&self, turns: &std::collections::BTreeSet<u64>) -> Result<(), String> {
        if !matches!(
            self.source.as_str(),
            PI_OPERATION_SOURCE | OPENCODE_OPERATION_SOURCE
        ) || !matches!(
            self.kind.as_str(),
            "agent.turn"
                | "model.response"
                | "tool.call"
                | "filesystem.read"
                | "filesystem.write"
                | "process.execute"
                | "network.request"
                | "source_control.operation"
                | "package.install"
                | "build.execute"
                | "test.execute"
                | "agent.delegate"
                | "other"
        ) || !turns.contains(&self.turn)
            || [
                self.proxy_call_id_sha256.as_ref(),
                self.native_call_id_sha256.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|digest| {
                matches!(self.kind.as_str(), "agent.turn" | "model.response")
                    || digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return Err(
                "semantic operation has an unsupported kind, malformed identity or unknown turn"
                    .into(),
            );
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct State {
    pub boundaries: Option<Boundaries>,
    pub sessions: Option<SessionTimeline>,
    pub operations: Vec<SemanticOperation>,
    pub semantic_markers: Option<SemanticMarkers>,
    pub semantic_marker_timing: Option<SemanticMarkerTiming>,
    pub delegated_callbacks: Option<DelegatedCallbacks>,
    pub proxy_call_key: Option<[u8; 32]>,
    pub replay_observation: Option<NativeReplayIdentity>,
    pub replay_attempt: Option<String>,
}

/// Adapter-observed child session callbacks, without kernel causal ownership.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DelegatedCallbacks {
    schema_version: u8,
    source: String,
    clock: String,
    clock_domain: String,
    kernel_monotonic_offset_seconds: i64,
    kernel_monotonic_offset_nanos: u32,
    kernel_monotonic_boot_domain: String,
    timestamp_origin: String,
    causal_ownership: String,
    pub(super) quality: String,
    observed_sequences: u64,
    pub(super) overflow: bool,
    pub(super) events: Vec<DelegatedEvent>,
    pub(super) bindings: Vec<DelegatedBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DelegatedEvent {
    sequence: u64,
    pub(super) session: u64,
    pub(super) turn: u64,
    pub(super) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) operation: Option<String>,
    pub(super) timestamp_ns: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DelegatedBinding {
    pub(super) session: u64,
    pub(super) turn: u64,
    pub(super) operation: String,
    pub(super) semantic_operation: String,
}

impl DelegatedCallbacks {
    pub(super) fn valid(&self, boundaries: &Boundaries, sessions: &SessionTimeline) -> bool {
        if self.schema_version != 1
            || self.source != "opencode-plugin-child-callback-v1"
            || self.clock != boundaries.clock
            || self.clock_domain != boundaries.clock_domain
            || Some(self.kernel_monotonic_offset_seconds)
                != boundaries.kernel_monotonic_offset_seconds
            || Some(self.kernel_monotonic_offset_nanos) != boundaries.kernel_monotonic_offset_nanos
            || Some(&self.kernel_monotonic_boot_domain)
                != boundaries.kernel_monotonic_boot_domain.as_ref()
            || self.timestamp_origin != "adapter-callback-observed"
            || self.causal_ownership != "unproven"
            || !matches!(self.quality.as_str(), "observed" | "incomplete")
            || self.events.len() > 4096
            || self.bindings.len() > 2048
            || self.observed_sequences < self.events.len() as u64
            || (self.observed_sequences > self.events.len() as u64 && !self.overflow)
            || (self.quality == "observed" && self.overflow)
            || (self.quality == "observed"
                && sessions.sessions.iter().skip(1).any(|s| !s.completed))
            || sessions.validate(boundaries).is_err()
        {
            return false;
        }
        // Even incomplete evidence must be a consistent prefix. A truncated
        // stream may leave turns or tools open, but cannot reverse or reuse IDs.
        let mut active_turns = std::collections::BTreeMap::new();
        let mut next_turns = std::collections::BTreeMap::new();
        let mut observed_turns = std::collections::BTreeSet::new();
        let mut active_tools = std::collections::BTreeMap::new();
        let mut started_tools = std::collections::BTreeSet::new();
        let mut completed_tools = std::collections::BTreeSet::new();
        for event in &self.events {
            match event.kind.as_str() {
                "turn-start"
                    if event.turn == *next_turns.get(&event.session).unwrap_or(&1)
                        && observed_turns.insert((event.session, event.turn))
                        && active_turns.insert(event.session, event.turn).is_none() => {}
                "turn-end"
                    if active_turns.remove(&event.session) == Some(event.turn)
                        && !active_tools
                            .values()
                            .any(|(session, _)| *session == event.session) =>
                {
                    let Some(next) = event.turn.checked_add(1) else {
                        return false;
                    };
                    next_turns.insert(event.session, next);
                }
                "tool-start"
                    if active_turns.get(&event.session) == Some(&event.turn)
                        && event.operation.as_ref().is_some_and(|id| {
                            started_tools.insert(id.clone())
                                && active_tools
                                    .insert(id.clone(), (event.session, event.turn))
                                    .is_none()
                        }) => {}
                "tool-end"
                    if active_turns.get(&event.session) == Some(&event.turn)
                        && event.operation.as_ref().is_some_and(|id| {
                            active_tools.remove(id) == Some((event.session, event.turn))
                                && completed_tools.insert(id.clone())
                        }) => {}
                _ => return false,
            }
        }
        if self.quality == "observed"
            && (!active_turns.is_empty()
                || !active_tools.is_empty()
                || completed_tools.len() != self.bindings.len()
                || sessions.sessions.iter().skip(1).any(|session| {
                    session
                        .turns
                        .iter()
                        .any(|turn| !observed_turns.contains(&(session.id, turn.index)))
                }))
        {
            return false;
        }
        // A missing active turn is permitted only as an incomplete callback
        // prefix with a unique, ordered turn start and no completed turn end.
        let mut active_prefixes = std::collections::BTreeSet::new();
        for event in &self.events {
            let Some(session) = sessions
                .sessions
                .iter()
                .find(|session| session.id == event.session)
            else {
                return false;
            };
            if event.turn > session.turns.len() as u64 {
                if event.kind == "turn-start" {
                    if !active_prefixes.insert((event.session, event.turn)) {
                        return false;
                    }
                } else if !active_prefixes.contains(&(event.session, event.turn)) {
                    return false;
                }
                if event
                    .timestamp_ns
                    .is_some_and(|time| session.turns.last().is_some_and(|turn| time < turn.end_ns))
                {
                    return false;
                }
            }
        }
        // A claimed observed stream cannot be reconstructed if timestamps or
        // callback pairs are absent. Partial streams stay explicitly partial.
        let mut previous = 0;
        for (index, event) in self.events.iter().enumerate() {
            if event.sequence != index as u64 + 1
                || event.session < 2
                || !sessions.sessions.iter().any(|session| {
                    if session.id != event.session || event.turn == 0 {
                        return false;
                    }
                    let Some(turn) = usize::try_from(event.turn - 1)
                        .ok()
                        .and_then(|index| session.turns.get(index))
                    else {
                        return self.quality == "incomplete"
                            && !session.completed
                            && event.turn == session.turns.len() as u64 + 1
                            && event.kind != "turn-end";
                    };
                    event
                        .timestamp_ns
                        .is_none_or(|time| match event.kind.as_str() {
                            // The observer takes its callback timestamp after sampling the
                            // corresponding turn boundary.
                            "turn-start" => time >= turn.start_ns && time <= turn.end_ns,
                            "turn-end" => time >= turn.end_ns,
                            _ => time >= turn.start_ns && time <= turn.end_ns,
                        })
                })
                || (event.kind == "turn-end"
                    && sessions.sessions.iter().any(|session| {
                        session.id == event.session
                            && usize::try_from(event.turn)
                                .ok()
                                .and_then(|index| session.turns.get(index))
                                .is_some_and(|next| {
                                    event.timestamp_ns.is_some_and(|time| time > next.start_ns)
                                })
                    }))
                || !matches!(
                    event.kind.as_str(),
                    "turn-start" | "turn-end" | "tool-start" | "tool-end"
                )
                || matches!(event.kind.as_str(), "tool-start" | "tool-end")
                    != event.operation.is_some()
            {
                return false;
            }
            if let Some(operation) = &event.operation
                && !operation
                    .strip_prefix("child-tool-")
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|n| n > 0 && operation == &format!("child-tool-{n}"))
            {
                return false;
            }
            match event.timestamp_ns {
                Some(time) if time > 0 && time <= 9_007_199_254_740_991 && time >= previous => {
                    previous = time
                }
                None if self.quality == "incomplete" => {}
                _ => return false,
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut seen_semantic = std::collections::BTreeSet::new();
        for binding in &self.bindings {
            let mut matching = self
                .events
                .iter()
                .filter(|event| event.operation.as_ref() == Some(&binding.operation));
            let start = matching.next();
            let end = matching.next();
            if !seen.insert(&binding.operation)
                || !seen_semantic.insert(&binding.semantic_operation)
                || !matches!((start, end), (Some(start), Some(end)) if start.kind == "tool-start" && end.kind == "tool-end" && start.session == binding.session && end.session == binding.session && start.turn == binding.turn && end.turn == binding.turn)
                || matching.next().is_some()
                || !binding
                    .semantic_operation
                    .strip_prefix(&format!(
                        "session-{}-turn-{}-tool-",
                        binding.session, binding.turn
                    ))
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|n| {
                        n > 0
                            && binding.semantic_operation
                                == format!(
                                    "session-{}-turn-{}-tool-{n}",
                                    binding.session, binding.turn
                                )
                    })
            {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReplayIdentity {
    schema_version: u8,
    agent: String,
    completed_exchanges: u64,
    overflow: bool,
    assigned: Vec<NativeReplayAssignment>,
    unassigned_count: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NativeReplayAssignment {
    ordinal: u64,
    semantic_operation: String,
    turn: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    broker_observed_snapshot_sequence: Option<u64>,
}

const REPLAY_IDENTITY_PAGE_ENTRIES: usize = 64;
const REPLAY_IDENTITY_PAGE_LIMIT: usize = 16 * 1024;
const REPLAY_IDENTITY_BYTES_LIMIT: usize = 1024 * 1024;
const REPLAY_IDENTITY_DIRECTORY: &str = "native-replay-identity-pages";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayIdentityPage {
    schema_version: u8,
    index: usize,
    assigned: Vec<NativeReplayAssignment>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayIdentityPages {
    schema_version: u8,
    agent: String,
    completed_exchanges: u64,
    overflow: bool,
    unassigned_count: u64,
    assigned_count: usize,
    pages: Vec<ReplayIdentityPage>,
}

impl NativeReplayIdentity {
    /// Validated projection only; it is not proof of broker or controller custody.
    pub(crate) fn matches_operation(&self, operation: &SemanticOperation) -> bool {
        let expected = match self.agent.as_str() {
            "pi" => PI_OPERATION_SOURCE,
            "opencode" => OPENCODE_OPERATION_SOURCE,
            _ => return false,
        };
        operation.source == expected
            && !matches!(operation.kind.as_str(), "agent.turn" | "model.response")
    }

    /// Retain duplicate counts so ambiguous assignments remain unqualified.
    pub(crate) fn operation_match_counts<'a>(
        &self,
        operations: &'a [SemanticOperation],
    ) -> std::collections::BTreeMap<(&'a str, u64), usize> {
        let mut counts = std::collections::BTreeMap::new();
        for operation in operations
            .iter()
            .filter(|item| self.matches_operation(item))
        {
            *counts
                .entry((operation.id.as_str(), operation.turn))
                .or_default() += 1;
        }
        counts
    }

    pub(crate) fn join_assignments(&self) -> impl Iterator<Item = (u64, &str, u64, Option<u64>)> {
        self.assigned.iter().map(|item| {
            (
                item.ordinal,
                item.semantic_operation.as_str(),
                item.turn,
                item.broker_observed_snapshot_sequence,
            )
        })
    }

    pub(crate) fn encode_pages(&self) -> Result<Vec<u8>, String> {
        if !self.valid() {
            return Err("invalid replay identity".into());
        }
        let pages = self
            .assigned
            .chunks(REPLAY_IDENTITY_PAGE_ENTRIES)
            .enumerate()
            .map(|(index, assigned)| ReplayIdentityPage {
                schema_version: 1,
                index,
                assigned: assigned.to_vec(),
            })
            .collect();
        let encoded = serde_json::to_vec(&ReplayIdentityPages {
            schema_version: 1,
            agent: self.agent.clone(),
            completed_exchanges: self.completed_exchanges,
            overflow: self.overflow,
            unassigned_count: self.unassigned_count,
            assigned_count: self.assigned.len(),
            pages,
        })
        .map_err(|error| error.to_string())?;
        if encoded.len() > REPLAY_IDENTITY_BYTES_LIMIT {
            return Err("replay identity pages exceed their bound".into());
        }
        Ok(encoded)
    }

    pub(crate) fn decode_pages(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > REPLAY_IDENTITY_BYTES_LIMIT {
            return Err("replay identity pages exceed their bound".into());
        }
        let value: ReplayIdentityPages =
            serde_json::from_slice(bytes).map_err(|_| "malformed replay identity pages")?;
        if value.schema_version != 1
            || value.pages.len()
                > crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS
                    .div_ceil(REPLAY_IDENTITY_PAGE_ENTRIES)
        {
            return Err("invalid replay identity page count".into());
        }
        let mut assigned = Vec::new();
        let page_count = value.pages.len();
        for (index, page) in value.pages.into_iter().enumerate() {
            if page.schema_version != 1
                || page.index != index
                || page.assigned.is_empty()
                || page.assigned.len() > REPLAY_IDENTITY_PAGE_ENTRIES
                || assigned.len().saturating_add(page.assigned.len())
                    > crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS
                || (index + 1 < page_count && page.assigned.len() != REPLAY_IDENTITY_PAGE_ENTRIES)
            {
                return Err("invalid replay identity page order or size".into());
            }
            assigned.extend(page.assigned);
        }
        if assigned
            .windows(2)
            .any(|pair| pair[0].ordinal >= pair[1].ordinal)
        {
            return Err("replay identity assignments are out of order".into());
        }
        if assigned.len() != value.assigned_count {
            return Err("replay identity page assignment count mismatch".into());
        }
        let result = Self {
            schema_version: 1,
            agent: value.agent,
            completed_exchanges: value.completed_exchanges,
            overflow: value.overflow,
            assigned,
            unassigned_count: value.unassigned_count,
        };
        result
            .valid()
            .then_some(result)
            .ok_or_else(|| "invalid replay identity pages".into())
    }
}

impl NativeReplayIdentity {
    pub(crate) fn valid(&self) -> bool {
        self.schema_version == 1
            && matches!(self.agent.as_str(), "pi" | "opencode")
            && self.completed_exchanges <= 65_536
            && self.assigned.len() <= crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS
            && (!self.overflow || self.assigned.is_empty())
            && self.unassigned_count
                == self
                    .completed_exchanges
                    .saturating_sub(self.assigned.len() as u64)
            && self.assigned.iter().all(|item| {
                item.ordinal < self.completed_exchanges
                    && item.turn > 0
                    && item
                        .broker_observed_snapshot_sequence
                        .is_none_or(|sequence| (2..=9_007_199_254_740_991).contains(&sequence))
                    && !item.semantic_operation.is_empty()
                    && item.semantic_operation.len() <= 128
                    && item
                        .semantic_operation
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            && self
                .assigned
                .iter()
                .map(|item| item.ordinal)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.assigned.len()
            && self
                .assigned
                .iter()
                .map(|item| &item.semantic_operation)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.assigned.len()
    }
}

fn legacy_identity_assignments_have_sequences(value: &serde_json::Value) -> bool {
    value
        .get("assigned")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|assigned| {
            assigned
                .iter()
                .any(|item| item.get("broker_observed_snapshot_sequence").is_some())
        })
}

pub(crate) fn validate_native_replay_identity_document(
    document: &serde_json::Value,
) -> Result<(), String> {
    let Some(value) = document.get("native_replay_observation") else {
        return Ok(());
    };
    if legacy_identity_assignments_have_sequences(value) {
        return Err("legacy inline replay identity contains snapshot sequences".into());
    }
    let identity: NativeReplayIdentity =
        serde_json::from_value(value.clone()).map_err(|_| "malformed replay identity")?;
    if !identity.valid() {
        return Err("invalid replay identity bounds or duplicates".into());
    }
    let operations = document
        .get("semantic_operations")
        .and_then(serde_json::Value::as_array)
        .ok_or("replay identity lacks semantic operations")?;
    if operations.len() > MAX_OPERATION_DOCUMENT_RECORDS {
        return Err("semantic operations exceed their bound".into());
    }
    let expected_source = match identity.agent.as_str() {
        "pi" => PI_OPERATION_SOURCE,
        "opencode" => OPENCODE_OPERATION_SOURCE,
        _ => return Err("unknown replay identity agent".into()),
    };
    let mut counts = std::collections::BTreeMap::<(&str, u64), usize>::new();
    let turns_by_id = identity
        .assigned
        .iter()
        .map(|item| (item.semantic_operation.as_str(), item.turn))
        .collect::<std::collections::BTreeMap<_, _>>();
    for operation in operations {
        if operation["source"] != expected_source
            || matches!(
                operation["kind"].as_str(),
                Some("agent.turn" | "model.response")
            )
        {
            continue;
        }
        let Some(id) = operation["id"].as_str() else {
            continue;
        };
        if let Some(turn) = turns_by_id.get(id)
            && operation["turn"] == *turn
        {
            *counts.entry((id, *turn)).or_default() += 1;
        }
    }
    for item in &identity.assigned {
        if counts.get(&(item.semantic_operation.as_str(), item.turn)) != Some(&1) {
            return Err("replay identity does not uniquely reference semantic operation".into());
        }
    }
    Ok(())
}

pub(crate) fn validate_native_replay_identity_pages(
    directory: &std::path::Path,
    document: &serde_json::Value,
) -> Result<Option<serde_json::Value>, String> {
    use sha2::{Digest, Sha256};
    let Some(value) = document.get("native_replay_observation_pages") else {
        if document
            .get("native_replay_snapshot_sequences_v1")
            .is_some()
        {
            return Err("replay snapshot sequences lack paged identity evidence".into());
        }
        return Ok(None);
    };
    if document.get("native_replay_observation").is_some() {
        return Err("both inline and paged replay identities are present".into());
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        schema_version: u8,
        directory: String,
        agent: String,
        completed_exchanges: u64,
        overflow: bool,
        unassigned_count: u64,
        assigned_count: usize,
        detail_bytes: usize,
        pages: Vec<Page>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Page {
        file: String,
        count: usize,
        sha256: String,
    }
    let manifest: Manifest =
        serde_json::from_value(value.clone()).map_err(|_| "malformed replay identity manifest")?;
    if manifest.schema_version != 1
        || !manifest
            .directory
            .strip_prefix(&format!("{REPLAY_IDENTITY_DIRECTORY}-"))
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.len() <= 80
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
            })
        || manifest.pages.is_empty()
        || manifest.pages.len()
            > crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS
                .div_ceil(REPLAY_IDENTITY_PAGE_ENTRIES)
    {
        return Err("invalid replay identity manifest".into());
    }
    let mut pages = Vec::new();
    let mut detail_bytes = 0usize;
    for (index, item) in manifest.pages.iter().enumerate() {
        if item.file != format!("page-{:05}.json", index + 1)
            || item.count == 0
            || item.count > REPLAY_IDENTITY_PAGE_ENTRIES
        {
            return Err("invalid replay identity page manifest".into());
        }
        let text = crate::compare::read_detail_page_bounded(
            &directory.join(&manifest.directory),
            &item.file,
            REPLAY_IDENTITY_PAGE_LIMIT as u64,
        )
        .map_err(|_| "cannot read replay identity page")?;
        detail_bytes = detail_bytes
            .checked_add(text.len())
            .ok_or("replay identity page size overflow")?;
        if text.len() > REPLAY_IDENTITY_PAGE_LIMIT
            || item.sha256 != format!("{:x}", Sha256::digest(text.as_bytes()))
        {
            return Err("replay identity page checksum or size mismatch".into());
        }
        let value: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| "malformed replay identity page")?;
        if legacy_identity_assignments_have_sequences(&value) {
            return Err("legacy replay identity page contains snapshot sequences".into());
        }
        let page: ReplayIdentityPage =
            serde_json::from_str(&text).map_err(|_| "malformed replay identity page")?;
        if page.assigned.len() != item.count {
            return Err("replay identity page count mismatch".into());
        }
        pages.push(page);
    }
    if detail_bytes != manifest.detail_bytes || detail_bytes > REPLAY_IDENTITY_BYTES_LIMIT {
        return Err("replay identity page total size mismatch".into());
    }
    let bytes = serde_json::to_vec(&ReplayIdentityPages {
        schema_version: 1,
        agent: manifest.agent,
        completed_exchanges: manifest.completed_exchanges,
        overflow: manifest.overflow,
        unassigned_count: manifest.unassigned_count,
        assigned_count: manifest.assigned_count,
        pages,
    })
    .map_err(|_| "cannot encode replay identity pages")?;
    let identity = NativeReplayIdentity::decode_pages(&bytes)?;
    if identity.assigned.len() != manifest.assigned_count {
        return Err("replay identity manifest assignment count mismatch".into());
    }
    let mut inline = document.clone();
    inline
        .as_object_mut()
        .ok_or("invalid operation document")?
        .remove("native_replay_observation_pages");
    inline["native_replay_observation"] =
        serde_json::to_value(identity).map_err(|_| "cannot encode replay identity")?;
    validate_native_replay_identity_document(&inline)?;
    let mut identity: NativeReplayIdentity =
        serde_json::from_value(inline["native_replay_observation"].clone())
            .map_err(|_| "cannot decode replay identity")?;
    if let Some(value) = document.get("native_replay_snapshot_sequences_v1") {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Sequences {
            schema_version: u8,
            observations: Vec<Sequence>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Sequence {
            ordinal: u64,
            sequence: u64,
        }
        let sequences: Sequences = serde_json::from_value(value.clone())
            .map_err(|_| "malformed replay snapshot sequences")?;
        if sequences.schema_version != 1 || sequences.observations.len() > identity.assigned.len() {
            return Err("invalid replay snapshot sequence count or version".into());
        }
        let mut previous = None;
        let mut seen_sequences = std::collections::BTreeSet::new();
        for observation in sequences.observations {
            if previous.is_some_and(|ordinal| ordinal >= observation.ordinal)
                || !(2..=9_007_199_254_740_991).contains(&observation.sequence)
                || !seen_sequences.insert(observation.sequence)
            {
                return Err("invalid replay snapshot sequence or order".into());
            }
            let assignment = identity
                .assigned
                .binary_search_by_key(&observation.ordinal, |item| item.ordinal)
                .ok()
                .and_then(|index| identity.assigned.get_mut(index))
                .ok_or("replay snapshot sequence has no identity assignment")?;
            if assignment
                .broker_observed_snapshot_sequence
                .replace(observation.sequence)
                .is_some()
            {
                return Err("duplicate replay snapshot sequence".into());
            }
            previous = Some(observation.ordinal);
        }
    }
    serde_json::to_value(identity)
        .map(Some)
        .map_err(|_| "cannot encode replay identity".into())
}

/// Bounded adapter callback order. This does not synchronize kernel events.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SemanticMarkers {
    schema_version: u8,
    source: String,
    pub(super) completed: bool,
    observed_sequences: u64,
    pub(super) overflow: bool,
    anomaly_count: u64,
    active_tools: u64,
    pub(super) markers: Vec<SemanticMarker>,
}

/// Optional callback-observation times paired by sequence with semantic markers.
/// These timestamps do not authenticate the agent or prove collector causality.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SemanticMarkerTiming {
    schema_version: u8,
    source: String,
    clock: String,
    clock_domain: String,
    kernel_monotonic_offset_seconds: i64,
    kernel_monotonic_offset_nanos: u32,
    kernel_monotonic_boot_domain: String,
    session_scope: String,
    timestamp_origin: String,
    causal_ownership: String,
    pub(super) quality: String,
    pub(super) timestamps: Vec<Option<u64>>,
    pub(super) bindings: Vec<SemanticMarkerBinding>,
    pub(super) binding_quality: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SemanticMarkerBinding {
    pub(super) marker_operation: String,
    pub(super) semantic_operation: String,
    pub(super) turn: u64,
}

impl SemanticMarkerTiming {
    pub(crate) fn valid(
        &self,
        markers: &SemanticMarkers,
        boundaries: &Boundaries,
        operations: &[SemanticOperation],
    ) -> bool {
        if self.schema_version != 1
            || self.source != markers.source
            || self.clock != "CLOCK_MONOTONIC"
            || self.clock != boundaries.clock
            || self.clock_domain != boundaries.clock_domain
            || Some(self.kernel_monotonic_offset_seconds)
                != boundaries.kernel_monotonic_offset_seconds
            || Some(self.kernel_monotonic_offset_nanos) != boundaries.kernel_monotonic_offset_nanos
            || Some(&self.kernel_monotonic_boot_domain)
                != boundaries.kernel_monotonic_boot_domain.as_ref()
            || self.kernel_monotonic_offset_nanos >= 1_000_000_000
            || self.session_scope != "primary-session-only"
            || self.timestamp_origin != "adapter-callback-observed"
            || self.causal_ownership != "unproven"
            || !matches!(
                self.quality.as_str(),
                "complete-callback-stream" | "incomplete"
            )
            || self.timestamps.len() != markers.markers.len()
            || self.timestamps.len() > 4096
            || self.bindings.len() > 2048
            || !matches!(self.binding_quality.as_str(), "partial" | "ambiguous")
        {
            return false;
        }
        if self.binding_quality == "ambiguous" && !self.bindings.is_empty() {
            return false;
        }
        let mut marker_ids = std::collections::BTreeSet::new();
        let mut semantic_ids = std::collections::BTreeSet::new();
        for binding in &self.bindings {
            if !marker_ids.insert(&binding.marker_operation)
                || !semantic_ids.insert(&binding.semantic_operation)
                || !markers.markers.iter().any(|marker| {
                    marker.kind == "tool-start"
                        && marker.turn == Some(binding.turn)
                        && marker.operation.as_ref() == Some(&binding.marker_operation)
                })
                || !markers.markers.iter().any(|marker| {
                    marker.kind == "tool-end"
                        && marker.turn == Some(binding.turn)
                        && marker.operation.as_ref() == Some(&binding.marker_operation)
                })
                || !operations.iter().any(|operation| {
                    operation.id == binding.semantic_operation
                        && operation.turn == binding.turn
                        && operation.kind != "agent.turn"
                        && operation.kind != "model.response"
                })
            {
                return false;
            }
        }
        let mut previous = 0;
        let mut all_valid = true;
        for timestamp in &self.timestamps {
            match timestamp {
                Some(value) if *value > 0 && *value <= 9_007_199_254_740_991 => {
                    all_valid &= *value >= previous;
                    previous = *value;
                }
                None => all_valid = false,
                _ => return false,
            }
        }
        self.quality != "complete-callback-stream" || (markers.completed && all_valid)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SemanticMarker {
    sequence: u64,
    pub(super) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) turn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl SemanticMarkers {
    pub(super) fn source_name(&self) -> &str {
        &self.source
    }

    /// Validate the adapter callback sequence independently of clock evidence.
    /// A count alone is not a kernel synchronization or causal witness.
    pub(crate) fn completed_turn_count(&self) -> Option<usize> {
        if !self.valid() || !self.completed {
            return None;
        }
        // The OpenCode observer has no synchronized kernel marker producer.
        // Its callback count cannot qualify Pi's provisional epoch stream.
        if self.source != "pi-extension-lifecycle-v1" {
            return None;
        }
        let count = self
            .markers
            .iter()
            .filter(|marker| marker.kind == "turn-end")
            .count();
        (count > 0).then_some(count)
    }

    pub(crate) fn valid(&self) -> bool {
        const REASONS: &[&str] = &[
            "overlapping-turn",
            "unexpected-turn-index",
            "turn-end-without-start",
            "turn-end-with-active-tools",
            "tool-start-outside-turn",
            "tool-start-missing-id",
            "duplicate-active-tool-id",
            "too-many-active-tools",
            "tool-end-missing-id",
            "tool-end-without-start",
            "tool-end-outside-origin-turn",
            "tool-end-without-running",
            "tool-state-regression",
            "tool-identity-changed",
            "invalid-session-lifecycle",
        ];
        if self.schema_version != 1
            || !matches!(
                self.source.as_str(),
                "pi-extension-lifecycle-v1" | "opencode-plugin-lifecycle-v1"
            )
            || self.markers.len() > 4096
            || self.active_tools > 64
            || self.observed_sequences < self.markers.len() as u64
            || self.overflow != (self.observed_sequences > self.markers.len() as u64)
            || (self.completed
                && !(self.anomaly_count == 0
                    && self.active_tools == 0
                    && !self.overflow
                    && self
                        .markers
                        .last()
                        .is_some_and(|marker| marker.kind == "turn-end")))
            || (self.source == "pi-extension-lifecycle-v1"
                && !self.completed
                && self.anomaly_count == 0
                && self.active_tools == 0
                && !self.overflow
                && self
                    .markers
                    .last()
                    .is_some_and(|marker| marker.kind == "turn-end"))
        {
            return false;
        }
        if !self.markers.iter().enumerate().all(|(index, marker)| {
            let valid_operation = marker.operation.as_ref().is_some_and(|operation| {
                operation
                    .strip_prefix("tool-")
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_some_and(|number| number > 0 && operation == &format!("tool-{number}"))
            });
            marker.sequence == index as u64 + 1
                && match marker.kind.as_str() {
                    "turn-start" | "turn-end" => {
                        marker.turn.is_some_and(|turn| turn > 0)
                            && marker.operation.is_none()
                            && marker.reason.is_none()
                    }
                    "tool-start" | "tool-end" => {
                        marker.turn.is_some_and(|turn| turn > 0)
                            && valid_operation
                            && marker.reason.is_none()
                    }
                    "anomaly" => {
                        marker.operation.is_none()
                            && marker
                                .reason
                                .as_deref()
                                .is_some_and(|reason| REASONS.contains(&reason))
                    }
                    _ => false,
                }
        }) {
            return false;
        }
        let recorded_anomalies = self
            .markers
            .iter()
            .filter(|marker| marker.kind == "anomaly")
            .count() as u64;
        if (!self.overflow && recorded_anomalies != self.anomaly_count)
            || (self.overflow && recorded_anomalies > self.anomaly_count)
        {
            return false;
        }
        // An incomplete stream is retained as diagnostic evidence only. A
        // complete stream must prove every lifecycle transition in order.
        if !self.completed {
            return true;
        }
        let mut current = None;
        let mut next_turn = 1;
        let mut next_operation = 1;
        let mut active = std::collections::BTreeMap::new();
        for marker in &self.markers {
            match marker.kind.as_str() {
                "turn-start" if current.is_none() && marker.turn == Some(next_turn) => {
                    current = marker.turn
                }
                "turn-end" if current == marker.turn && current.is_some() && active.is_empty() => {
                    current = None;
                    next_turn += 1;
                }
                "tool-start"
                    if current == marker.turn
                        && current.is_some()
                        && marker.operation.as_deref()
                            == Some(format!("tool-{next_operation}").as_str()) =>
                {
                    active.insert(marker.operation.as_ref().unwrap(), current.unwrap());
                    next_operation += 1;
                }
                "tool-end" if current == marker.turn && current.is_some() => {
                    if active.remove(marker.operation.as_ref().unwrap()) != current {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        current.is_none() && active.is_empty()
    }

    pub(super) fn reconciles(&self, boundaries: &Boundaries) -> bool {
        if !self.completed {
            return true;
        }
        let mut index = 0;
        let mut tools = 0;
        for marker in &self.markers {
            match marker.kind.as_str() {
                "turn-start" => {
                    if boundaries.turns.get(index).map(|turn| turn.index) != marker.turn {
                        return false;
                    }
                    tools = 0;
                }
                "tool-start" => tools += 1,
                "turn-end" => {
                    if boundaries
                        .turns
                        .get(index)
                        .and_then(|turn| turn.tool_calls)
                        .is_some_and(|count| count != tools)
                    {
                        return false;
                    }
                    index += 1;
                }
                _ => {}
            }
        }
        index == boundaries.turns.len()
    }
}

fn unattributed_interval_count(
    aggregated: bool,
    observed: usize,
    accepted: usize,
) -> Option<usize> {
    (!aggregated).then(|| observed.saturating_sub(accepted))
}

#[cfg(test)]
pub(crate) fn publish(
    session: &mut super::Session,
    reported: Option<u64>,
    tool_calls: &[crate::proxy::tool_calls::ToolCall],
) -> Result<(), String> {
    publish_with_artifacts(session, reported, tool_calls, &[])
}

pub(crate) fn publish_with_artifacts(
    session: &mut super::Session,
    reported: Option<u64>,
    tool_calls: &[crate::proxy::tool_calls::ToolCall],
    workload_artifacts: &[std::path::PathBuf],
) -> Result<(), String> {
    let state_cell = session.state::<State>();
    let state = state_cell.borrow();
    let raw_boundaries = state.boundaries.clone();
    let sessions = state.sessions.clone();
    let semantic_operations = state.operations.clone();
    let semantic_markers = state.semantic_markers.clone();
    let semantic_marker_timing = state.semantic_marker_timing.clone();
    let delegated_callbacks = state.delegated_callbacks.clone();
    let proxy_call_key = state.proxy_call_key;
    let replay_observation = state.replay_observation.clone();
    let replay_attempt = state.replay_attempt.clone();
    drop(state);
    session.agent_temporal_observations.clear();
    session.agent_temporal_timeline = None;
    #[cfg(target_os = "linux")]
    let supervisor_stream = session.supervisor_stream.take();
    #[cfg(target_os = "linux")]
    let supervisor_target = session.supervisor_stream_target.take();
    #[cfg(target_os = "linux")]
    if let Some(stream) = supervisor_stream {
        let valid_turns = super::supervisor_stream::has_valid_turn_evidence(
            raw_boundaries.as_ref(),
            reported,
            &semantic_operations,
        );
        let execution = session.execution_window_document();
        let target = supervisor_target;
        let result = valid_turns
            .then_some(())
            .ok_or_else(|| "turn evidence unavailable".to_owned())
            .and_then(|_| {
                target
                    .zip(raw_boundaries.as_ref().zip(sessions.as_ref()))
                    .ok_or_else(|| "session timeline unavailable".to_owned())
            })
            .and_then(|(target, (boundaries, sessions))| {
                let binding = super::supervisor_stream::JoinBinding::from_observation(
                    session.supervisor_observation.as_ref(),
                    target,
                    replay_attempt.as_deref(),
                    replay_observation.as_ref(),
                    &semantic_operations,
                );
                let summary_budget = stream.summary_budget();
                super::supervisor_stream::summarize_bounded(
                    stream,
                    target,
                    boundaries.clone(),
                    sessions.clone(),
                    execution,
                    binding,
                    std::time::Instant::now() + summary_budget,
                )
            });
        let mut results = result.unwrap_or_else(|_| {
            super::unavailable_supervisor_temporal_observations(
                "supervisor stream or common session clock unavailable",
            )
        });
        let receipt = read_apply_receipt(workload_artifacts);
        for result in &mut results {
            if result["replay_apply_observation"]["status"] == "partial" {
                result["replay_apply_observation"]["apply_receipt"] =
                    super::supervisor_observation::apply_receipt_consistency(
                        receipt.as_ref().unwrap_or(&serde_json::Value::Null),
                        &result["replay_apply_observation"],
                    );
            }
        }
        session.supervisor_temporal_observations = Some(results);
    }
    // Keep the last committed result readable until a replacement run record
    // commits. Readers reject summaries whose publication token does not match.
    let temporal_publication = session.session_temporal_publication.clone();
    let boundary_validation = raw_boundaries
        .as_ref()
        .map(|boundaries| boundaries.validate(reported));
    let accepted_markers = semantic_markers.filter(|markers| {
        markers.valid()
            && boundary_validation.as_ref().is_some_and(Result::is_ok)
            && raw_boundaries
                .as_ref()
                .is_some_and(|boundaries| markers.reconciles(boundaries))
    });
    let marker_publication = if let Some(markers) = &accepted_markers {
        super::write_json(&session.dir.join("agent-semantic-markers.json"), markers)
    } else {
        super::write_json(
            &session.dir.join("agent-semantic-markers.json"),
            &serde_json::json!({"schema_version":1,"status":"unavailable",
                "reason":"adapter markers are absent, invalid, or inconsistent with turn evidence"}),
        )
    };
    if marker_publication.is_err() {
        eprintln!(
            "ASB: optional semantic marker evidence could not be published; turn measurements continue without it"
        );
    }
    let timing = semantic_marker_timing.as_ref().filter(|timing| {
        accepted_markers
            .as_ref()
            .zip(raw_boundaries.as_ref())
            .is_some_and(|(markers, boundaries)| {
                validate_semantic_operations(&semantic_operations, boundaries).is_ok()
                    && timing.valid(markers, boundaries, &semantic_operations)
            })
    });
    let timing_path = session.dir.join("agent-semantic-marker-timing.json");
    let timing_result = if let Some(timing) = timing {
        super::write_json(&timing_path, timing)
    } else {
        super::write_json(
            &timing_path,
            &serde_json::json!({"schema_version":1,"status":"unavailable",
            "reason":"adapter callback timing is absent, invalid, or inconsistent with marker and clock evidence"}),
        )
    };
    if timing_result.is_err() {
        eprintln!("ASB: optional semantic marker timing could not be published");
    }
    let delegated = delegated_callbacks.as_ref().filter(|callbacks| {
        boundary_validation.as_ref().is_some_and(Result::is_ok)
            && raw_boundaries
                .as_ref()
                .zip(sessions.as_ref())
                .is_some_and(|(boundaries, sessions)| callbacks.valid(boundaries, sessions))
    });
    let delegated_path = session.dir.join("agent-delegated-callbacks.json");
    let delegated_result = if let Some(delegated) = delegated {
        super::write_json(&delegated_path, delegated)
    } else {
        super::write_json(
            &delegated_path,
            &serde_json::json!({"schema_version":1,"status":"unavailable",
            "reason":"delegated callback evidence is absent or inconsistent with the session timeline"}),
        )
    };
    if delegated_result.is_err() {
        eprintln!("ASB: optional delegated callback evidence could not be published");
    }
    let Some(raw_boundaries) = raw_boundaries else {
        super::write_json(
            &session.dir.join("agent-turns.json"),
            &serde_json::json!({
                "schema_version":1,"status":"unavailable",
                "reason":"agent adapter did not supply completed turn boundaries",
            }),
        )?;
        return write_operation_document(
            &session.dir.join("operation-events.json"),
            &serde_json::json!({"schema_version":1,"status":"unavailable","reason":"agent adapter did not supply completed turn boundaries"}),
        );
    };
    boundary_validation.expect("present boundaries were validated")?;
    let published_sessions = sessions
        .as_ref()
        .filter(|sessions| sessions.observed_temporal_windows(&raw_boundaries).is_ok());
    session.agent_temporal_timeline = published_sessions.cloned().map(|mut timeline| {
        timeline.publication = Some(temporal_publication.clone());
        timeline
    });
    validate_semantic_operations(&semantic_operations, &raw_boundaries)?;
    // Keep callback candidates tied to this attempt's successfully published evidence.
    let callback_projection = if marker_publication.is_ok()
        && timing_result.is_ok()
        && (delegated.is_none() || delegated_result.is_ok())
    {
        published_sessions.and_then(|sessions| {
            let evidence = super::callback_windows::Evidence::new(
                &temporal_publication,
                &semantic_operations,
                accepted_markers.as_ref(),
                timing,
                delegated,
            );
            let projection =
                evidence.validated_projection(&temporal_publication, &raw_boundaries, sessions)?;
            let bytes = crate::evidence::json_bytes(&evidence).ok()?;
            if bytes.len() > super::callback_windows::Evidence::MAX_BYTES {
                eprintln!("ASB: optional callback evidence exceeds its size limit");
                return None;
            }
            crate::evidence::write_prepared_json(
                &session.dir.join("callback-window-evidence.json"),
                &bytes,
            )
            .ok()?;
            Some(projection)
        })
    } else {
        None
    };
    let execution = session.execution_window_document();
    let controller_execution_envelope =
        controller_execution_envelope_from_document(&execution, &raw_boundaries);
    let attribution_envelope = recorded_attribution_envelope(
        &execution,
        &raw_boundaries,
        controller_execution_envelope.clone(),
    );
    let phase_boundaries =
        raw_boundaries.with_edge_attribution_envelope(attribution_envelope.clone());
    phase_boundaries.validate(reported)?;
    let logical_boundaries = raw_boundaries.with_edge_attribution_envelope(None);
    super::write_json(&session.dir.join("agent-turns.json"), &raw_boundaries)?;
    let mut collectors = std::collections::BTreeMap::new();
    let mut observed_operations = Vec::new();
    let mut collector_order = Vec::new();
    let mut observed_source_classification = std::collections::BTreeMap::new();
    let mut operation_pages = None;
    let mut operation_sequence = 0usize;
    for adapter in session.adapters.clone() {
        collector_order.push(adapter.id());
        #[cfg(target_os = "linux")]
        if matches!(adapter.id(), "apparmor" | "landlock") {
            let budget = super::supervisor_stream::agent_summary_budget(
                adapter.session_temporal_bytes(session),
            );
            let result = adapter
                .session_temporal_job(
                    session,
                    &raw_boundaries,
                    published_sessions,
                    &temporal_publication,
                    callback_projection.as_ref(),
                    controller_execution_envelope.as_ref(),
                )
                .and_then(|job| job.ok_or_else(|| "collector unavailable".to_owned()))
                .and_then(|job| {
                    let owner = session._directory_owner.clone();
                    super::supervisor_stream::summarize_agent_bounded(
                        Box::new(move || {
                            let _owner = owner;
                            job()
                        }),
                        std::time::Instant::now() + budget,
                    )
                });
            let document = result.unwrap_or_else(|_| serde_json::json!({"schema_version":1,
                "collector":adapter.id(),"status":"unavailable","reason":"optional analysis unavailable"}));
            session
                .agent_temporal_observations
                .insert(adapter.id().into(), document);
        }
        let boundaries = if adapter.supports_phase_enriched_turn_attribution() {
            &phase_boundaries
        } else {
            &logical_boundaries
        };
        let observations = adapter.turn_observations(session, boundaries);
        adapter
            .validate_turn_artifacts(session)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        if let Some(streamed) = adapter
            .publish_streamed_turn_events(session, boundaries, operation_sequence)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?
        {
            if operation_pages.is_some() {
                return Err("multiple streamed operation page sets are not supported".into());
            }
            operation_sequence = operation_sequence
                .checked_add(streamed.assigned)
                .ok_or("observed operation count overflow")?;
            operation_pages = Some(streamed.operation_pages);
            let source = adapter.turn_source(session);
            if let Some(classification) = &source.classification {
                observed_source_classification.insert(adapter.id(), classification.clone());
            }
            if source.events_observed != streamed.assigned.checked_add(streamed.retained) {
                return Err(format!(
                    "collector {}: streamed event partition differs from source",
                    adapter.id()
                ));
            }
            let accepted = observations
                .iter()
                .map(|value| (value.start_ns, value.end_ns))
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            let turns_seen = observations
                .iter()
                .map(|value| value.turn)
                .collect::<std::collections::BTreeSet<_>>()
                .len();
            if !observations.is_empty() {
                return Err(format!(
                    "collector {}: streamed event collectors cannot yet publish scalar observations",
                    adapter.id()
                ));
            }
            collectors.insert(adapter.id(), serde_json::json!({
                "status":if streamed.assigned + streamed.retained == 0 {"unavailable"} else {"partial"},
                "observations":observations,
                "source_evidence":source,
                "event_coverage":{"accepted_events":streamed.assigned,"turns_with_events":streamed.turns.len()},
                "retained_event_coverage":{"decoded_events":source.events_observed,"accepted_events":streamed.assigned,"non_exclusive_events":streamed.retained,"crosses_turn_boundary":streamed.crossing},
                "coverage":{"accepted_intervals":if adapter.turn_observations_are_aggregated() {None} else {Some(accepted)},"unattributed_intervals":unattributed_interval_count(adapter.turn_observations_are_aggregated(), source.intervals_observed, accepted),"turns_with_observations":turns_seen,"total_turns":boundaries.total_turns},
                "limitations":"Only complete same-clock intervals wholly inside the selected turn windows are temporal turn evidence, not proof of causal ownership. Events outside those windows or crossing boundaries are retained separately; absent observations are unavailable, never zero.",
                "event_pages":streamed.event_pages,"events":[],"unattributed_events":[]
            }));
            continue;
        }
        let events = adapter.turn_events(session, boundaries);
        let unattributed_events = adapter.turn_unattributed_events(session, boundaries);
        adapter
            .validate_turn_artifacts(session)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        let source = adapter.turn_source(session);
        if let Some(classification) = &source.classification {
            observed_source_classification.insert(adapter.id(), classification.clone());
        }
        let total_event_bytes = events
            .iter()
            .try_fold(0usize, |total, event| {
                let size = serde_json::to_vec(event)
                    .map_err(|error| error.to_string())?
                    .len();
                total
                    .checked_add(size)
                    .ok_or_else(|| "turn event size overflow".to_owned())
            })?
            .checked_add(
                unattributed_events
                    .iter()
                    .try_fold(0usize, |total, event| {
                        let size = serde_json::to_vec(event)
                            .map_err(|error| error.to_string())?
                            .len();
                        total
                            .checked_add(size)
                            .ok_or_else(|| "turn event size overflow".to_owned())
                    })?,
            )
            .ok_or("turn event size overflow")?;
        let paged = adapter.id() == "landlock"
            && (events.len() + unattributed_events.len() > 1024
                || total_event_bytes > 2 * 1024 * 1024);
        if paged {
            validate_events_with_limit(&events, boundaries, &source, 256 * 1024 * 1024)
                .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
            validate_unattributed_events_with_limit(
                &unattributed_events,
                boundaries,
                &source,
                256 * 1024 * 1024,
            )
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        } else {
            validate_events(&events, boundaries, &source)
                .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
            validate_unattributed_events(&unattributed_events, boundaries, &source)
                .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        }
        validate_event_partition(&events, &unattributed_events, &source)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        let first_operation = operation_sequence;
        operation_sequence = operation_sequence
            .checked_add(events.len())
            .ok_or("observed operation count overflow")?;
        let operations = events.iter().enumerate().map(|(index, event)| {
            observed_operation(first_operation + index + 1, adapter.id(), event)
        });
        if paged {
            operation_pages = Some(
                crate::collectors::adapters::landlock::implementation::publish_operation_pages(
                    &session.dir,
                    operations,
                )?,
            );
        } else {
            observed_operations.extend(operations);
        }
        let accepted = observations
            .iter()
            .map(|value| (value.start_ns, value.end_ns))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let turns_seen = observations
            .iter()
            .map(|value| value.turn)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let mut metadata = std::collections::BTreeMap::new();
        if observations.len() > 65_536
            || observations.iter().any(|o| {
                !o.value.is_finite()
                    || o.value < 0.0
                    || o.metric.is_empty()
                    || o.metric.len() > 256
                    || metadata
                        .insert(&o.metric, (o.unit, o.semantics))
                        .is_some_and(|previous| previous != (o.unit, o.semantics))
                    || boundaries.interval_turn(
                        source.clock_domain.as_deref().unwrap_or(""),
                        o.start_ns,
                        o.end_ns,
                    ) != Some(o.turn)
            })
        {
            return Err(format!(
                "collector {} supplied invalid, uncorrelated or excessive turn observations",
                adapter.id()
            ));
        }
        let mut collector = serde_json::json!({
            "status":if observations.is_empty() && events.is_empty() && unattributed_events.is_empty() {"unavailable"} else {"partial"},
            "observations":observations,
            "source_evidence":source,
            "event_coverage":{"accepted_events":events.len(),"turns_with_events":events.iter().map(|event|event.turn).collect::<std::collections::BTreeSet<_>>().len()},
            "retained_event_coverage":{"decoded_events":source.events_observed,"accepted_events":events.len(),"non_exclusive_events":unattributed_events.len(),"crosses_turn_boundary":unattributed_events.iter().filter(|event|matches!(event.reason,UnattributedReason::CrossesTurnBoundary)).count()},
            "coverage":{"accepted_intervals":if adapter.turn_observations_are_aggregated() {None} else {Some(accepted)},"unattributed_intervals":unattributed_interval_count(adapter.turn_observations_are_aggregated(), source.intervals_observed, accepted),"turns_with_observations":turns_seen,"total_turns":boundaries.total_turns},
            "limitations":"Only complete same-clock intervals wholly inside the selected turn windows are temporal turn evidence, not proof of causal ownership. Events outside those windows or crossing boundaries are retained separately; absent observations are unavailable, never zero.",
        });
        if paged {
            let entries = events
                .iter()
                .map(|event| serde_json::json!({"partition":"assigned","event":event}))
                .chain(
                    unattributed_events
                        .iter()
                        .map(|event| serde_json::json!({"partition":"retained","event":event})),
                );
            collector["event_pages"] =
                crate::collectors::adapters::landlock::implementation::publish_turn_pages(
                    &session.dir,
                    entries,
                )?;
            collector["events"] = serde_json::json!([]);
            collector["unattributed_events"] = serde_json::json!([]);
        } else {
            collector["events"] = serde_json::json!(events);
            collector["unattributed_events"] = serde_json::json!(unattributed_events);
        }
        collectors.insert(adapter.id(), collector);
    }
    super::write_json(
        &session.dir.join("turn-measurements.json"),
        &serde_json::json!({
            "schema_version":1,"status":"observed","turns":raw_boundaries.turns,
            "session_temporal_publication":temporal_publication,
            "landlock_turn_attribution":"raw-logical-v1",
            "phase_enriched_turns":phase_boundaries.attribution_turns(),
            "adapter_edge_attribution_envelope":raw_boundaries.edge_attribution_envelope,
            "controller_execution_envelope":controller_execution_envelope,
            "attribution_edge_envelope":attribution_envelope,
            "phase_enrichment_applies_to":session.adapters.iter().filter(|adapter| adapter.supports_phase_enriched_turn_attribution()).map(|adapter| adapter.id()).collect::<Vec<_>>(),
            "clock":raw_boundaries.clock,"clock_domain":raw_boundaries.clock_domain,
            "turn_end_events":raw_boundaries.turn_end_events,"total_turns":raw_boundaries.total_turns,
            "collectors":collectors,
        }),
    )?;
    let (assigned_proxy_observations, proxy_observations) =
        correlate_proxy_operations(&semantic_operations, tool_calls, proxy_call_key.as_ref());
    let proxy_join_diagnostics = semantic_operations
        .iter()
        .any(|operation| operation.source == PI_OPERATION_SOURCE)
        .then(|| {
            proxy_join_diagnostics(
                &semantic_operations,
                tool_calls,
                proxy_call_key.is_some(),
                assigned_proxy_observations.len(),
            )
        });
    let semantic_ids = semantic_operations
        .iter()
        .map(|operation| (operation.id.as_str(), operation))
        .collect::<std::collections::BTreeMap<_, _>>();
    let replay_identity = replay_observation.as_ref().filter(|observation| {
        observation.valid()
            && semantic_ids.len() == semantic_operations.len()
            && observation.assigned.iter().all(|item| {
                semantic_ids
                    .get(item.semantic_operation.as_str())
                    .is_some_and(|operation| {
                        operation.turn == item.turn
                            && matches!(
                                (observation.agent.as_str(), operation.source.as_str()),
                                ("pi", PI_OPERATION_SOURCE)
                                    | ("opencode", OPENCODE_OPERATION_SOURCE)
                            )
                    })
            })
    });
    let mut public_semantic_operations = semantic_operations.clone();
    for operation in &mut public_semantic_operations {
        operation.proxy_call_id_sha256 = None;
        operation.native_call_id_sha256 = None;
    }
    let proxy_records = proxy_observations
        .len()
        .saturating_add(assigned_proxy_observations.len());
    let existing_records = semantic_operations
        .len()
        .saturating_add(observed_operations.len())
        .saturating_add(proxy_records);
    let within_record_limit = validate_operation_document_record_count(
        semantic_operations.len(),
        observed_operations.len(),
        proxy_records,
    )
    .is_ok();
    let replay_identity = replay_identity
        .filter(|identity| replay_identity_fits_record_budget(existing_records, identity));
    let mut document = serde_json::json!({
        "schema_version":1,
        "status":"partial",
        "semantic_validation_version":1,
        "semantic_operations":public_semantic_operations,
        "observed_operations":observed_operations,
        "observed_operation_pages":operation_pages,
        "observed_source_version":1,
        "observed_collector_order":collector_order,
        "observed_source_classification":observed_source_classification,
        "assigned_proxy_observations":assigned_proxy_observations,
        "unassigned_proxy_observations":proxy_observations,
        "proxy_join_diagnostics":proxy_join_diagnostics,
        "limitations":"Semantic operations are emitted only by an adapter. A provider-cassette observation is linked to a current-turn tool result only by a unique matching keyed call-ID digest on both sides; ambiguous or absent identities remain unassigned. This establishes identity correspondence, not that replay-time provider delivery caused the tool result: native replay may supply it independently. Observed operation records identify their collector event within this capture; the link does not establish causal ownership, capture completeness, or correctness of every source field. Source classification applies to the overall source subset. This document does not establish intent, completeness, isolation, or task correctness.",
    });
    if replay_identity.is_some()
        && let Some(attempt) = replay_attempt
    {
        document["native_replay_controller_attempt_v1"] =
            serde_json::json!({"schema_version":1,"attempt_id":attempt});
    }
    publish_operation_document_with_replay_identity(
        &session.dir,
        within_record_limit,
        &mut document,
        replay_identity,
    )
}

#[cfg(target_os = "linux")]
fn read_apply_receipt(artifacts: &[std::path::PathBuf]) -> Option<serde_json::Value> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    if artifacts.len() != 1 {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(artifacts[0].join("snapshot-controller-apply-receipt.json"))
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > 2 * 1024 * 1024 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 2 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn publish_operation_document_with_replay_identity(
    directory: &std::path::Path,
    within_record_limit: bool,
    document: &mut serde_json::Value,
    identity: Option<&NativeReplayIdentity>,
) -> Result<(), String> {
    let pages_owned = if within_record_limit {
        attach_paged_replay_identity(directory, document, identity)
    } else {
        None
    };
    let document_path = directory.join("operation-events.json");
    let result = publish_operation_document(&document_path, within_record_limit, document);
    if let Some(pages_path) = pages_owned
        && matches!(
            result,
            Err(crate::evidence::PublicationError::BeforeCommit(_))
        )
        && let Err(error) = std::fs::remove_dir_all(pages_path)
    {
        eprintln!("ASB: unpublished replay identity pages could not be removed: {error}");
    }
    result.map_err(|error| format!("{}: {error}", document_path.display()))
}

fn attach_optional_replay_identity(
    document: &mut serde_json::Value,
    identity: Option<&NativeReplayIdentity>,
    existing_records: usize,
) {
    let Some(identity) = identity else {
        return;
    };
    if !replay_identity_fits_record_budget(existing_records, identity) {
        return;
    }
    let Ok(value) = serde_json::to_value(identity) else {
        return;
    };
    let Some(object) = document.as_object_mut() else {
        return;
    };
    object.insert("native_replay_observation".into(), value);
    if crate::evidence::json_bytes(document)
        .map_or(true, |bytes| bytes.len() > MAX_OPERATION_DOCUMENT_BYTES)
    {
        document
            .as_object_mut()
            .expect("operation document")
            .remove("native_replay_observation");
    }
}

fn replay_identity_fits_record_budget(
    existing_records: usize,
    identity: &NativeReplayIdentity,
) -> bool {
    existing_records.saturating_add(identity.assigned.len()) <= MAX_OPERATION_DOCUMENT_RECORDS
}

fn attach_paged_replay_identity(
    directory: &std::path::Path,
    document: &mut serde_json::Value,
    identity: Option<&NativeReplayIdentity>,
) -> Option<std::path::PathBuf> {
    attach_paged_replay_identity_with(
        directory,
        document,
        identity,
        crate::evidence::write_prepared_json,
    )
}

fn attach_paged_replay_identity_with(
    directory: &std::path::Path,
    document: &mut serde_json::Value,
    identity: Option<&NativeReplayIdentity>,
    write_page: impl Fn(&std::path::Path, &[u8]) -> Result<(), String>,
) -> Option<std::path::PathBuf> {
    use sha2::{Digest, Sha256};
    let identity = identity.filter(|identity| identity.valid())?;
    // Keep the published version-1 identity compatible with older strict readers.
    // Sequence observations are optional, independently versioned evidence.
    let sequences = identity
        .assigned
        .iter()
        .filter_map(|item| {
            item.broker_observed_snapshot_sequence
                .map(|sequence| serde_json::json!({"ordinal": item.ordinal, "sequence": sequence}))
        })
        .collect::<Vec<_>>();
    let mut seen_sequences = std::collections::BTreeSet::new();
    let sequences_unique = identity.assigned.iter().all(|item| {
        item.broker_observed_snapshot_sequence
            .is_none_or(|sequence| seen_sequences.insert(sequence))
    });
    let mut legacy_identity = identity.clone();
    for assignment in &mut legacy_identity.assigned {
        assignment.broker_observed_snapshot_sequence = None;
    }
    let identity = &legacy_identity;
    let pages = identity
        .assigned
        .chunks(REPLAY_IDENTITY_PAGE_ENTRIES)
        .enumerate()
        .map(|(index, assigned)| ReplayIdentityPage {
            schema_version: 1,
            index,
            assigned: assigned.to_vec(),
        })
        .collect::<Vec<_>>();
    if pages.is_empty() {
        attach_optional_replay_identity(document, Some(identity), 0);
        return None;
    }
    let name = format!(
        "{REPLAY_IDENTITY_DIRECTORY}-{}",
        crate::tools::runtime::unique_id()
    );
    let path = directory.join(&name);
    let staging = directory.join(format!(".{name}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging)
            .is_err()
        {
            eprintln!("ASB: optional replay identity page directory could not be created");
            return None;
        }
    }
    #[cfg(not(unix))]
    if std::fs::create_dir(&staging).is_err() {
        return None;
    }
    let publish = || -> Result<(), String> {
        let mut manifest = Vec::new();
        let mut detail_bytes = 0usize;
        for page in pages {
            let Ok(bytes) = crate::evidence::json_bytes(&page) else {
                eprintln!("ASB: optional replay identity pages could not be encoded");
                return Err("page encoding failed".into());
            };
            if bytes.len() > REPLAY_IDENTITY_PAGE_LIMIT {
                eprintln!("ASB: optional replay identity page exceeds its size bound");
                return Err("page exceeds size bound".into());
            }
            detail_bytes = detail_bytes.saturating_add(bytes.len());
            if detail_bytes > REPLAY_IDENTITY_BYTES_LIMIT {
                eprintln!("ASB: optional replay identity pages exceed their aggregate bound");
                return Err("pages exceed aggregate bound".into());
            }
            let file = format!("page-{:05}.json", page.index + 1);
            if write_page(&staging.join(&file), &bytes).is_err() {
                eprintln!("ASB: optional replay identity page could not be published");
                return Err("page publication failed".into());
            }
            manifest.push(serde_json::json!({"file":file,"count":page.assigned.len(),"sha256":format!("{:x}",Sha256::digest(&bytes))}));
        }
        if let Some(object) = document.as_object_mut() {
            object.insert(
            "native_replay_observation_pages".into(),
            serde_json::json!({
                "schema_version":1,"directory":name,"agent":identity.agent,
                "completed_exchanges":identity.completed_exchanges,"overflow":identity.overflow,
                "unassigned_count":identity.unassigned_count,"assigned_count":identity.assigned.len(),"detail_bytes":detail_bytes,"pages":manifest
            }),
        );
            if crate::evidence::json_bytes(document)
                .map_or(true, |bytes| bytes.len() > MAX_OPERATION_DOCUMENT_BYTES)
            {
                eprintln!(
                    "ASB: optional replay identity manifest exceeds the operation document bound"
                );
                document
                    .as_object_mut()
                    .unwrap()
                    .remove("native_replay_observation_pages");
                return Err("manifest exceeds document bound".into());
            }
        } else {
            return Err("operation document is not an object".into());
        }
        publish_replay_identity_directory(&staging, &path)?;
        if let Err(error) =
            std::fs::File::open(directory).and_then(|directory| directory.sync_all())
        {
            eprintln!(
                "ASB: replay identity directory durability is unconfirmed: {error}; preserving {name}"
            );
            return Err("published page directory durability is unconfirmed".into());
        }
        Ok(())
    };
    if let Err(error) = publish() {
        if let Some(object) = document.as_object_mut() {
            object.remove("native_replay_observation_pages");
        }
        eprintln!(
            "ASB: optional replay identity could not be published: {error}; preserve staging {} and destination {}",
            staging.display(),
            path.display()
        );
        return None;
    }
    if sequences_unique && !sequences.is_empty() {
        document.as_object_mut()?.insert(
            "native_replay_snapshot_sequences_v1".into(),
            serde_json::json!({"schema_version": 1, "observations": sequences}),
        );
        if crate::evidence::json_bytes(document)
            .map_or(true, |bytes| bytes.len() > MAX_OPERATION_DOCUMENT_BYTES)
        {
            document
                .as_object_mut()?
                .remove("native_replay_snapshot_sequences_v1");
        }
    }
    Some(path)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn publish_replay_identity_directory(
    staging: &std::path::Path,
    path: &std::path::Path,
) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let staging = std::ffi::CString::new(staging.as_os_str().as_bytes())
        .map_err(|error| error.to_string())?;
    let path =
        std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|error| error.to_string())?;
    // Both names refer to private, attempt-local paths; never replace existing evidence.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            staging.as_ptr(),
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(not(target_os = "linux"))]
fn publish_replay_identity_directory(
    _: &std::path::Path,
    _: &std::path::Path,
) -> Result<(), String> {
    Err("atomic no-replace directory publication is unavailable".into())
}

pub(crate) fn correlate_native_replay_operations(
    semantic: &[SemanticOperation],
    observation: &crate::agents::auxiliary::ReplayObservation,
    key_available: bool,
) -> NativeReplayIdentity {
    let source = match observation.agent.as_str() {
        "pi" => PI_OPERATION_SOURCE,
        "opencode" => OPENCODE_OPERATION_SOURCE,
        _ => "",
    };
    let mut semantic_by_digest = std::collections::BTreeMap::<&str, Vec<&SemanticOperation>>::new();
    let mut semantic_id_counts = std::collections::BTreeMap::<&str, usize>::new();
    let semantic_missing = semantic.iter().any(|operation| {
        operation.source == source
            && !matches!(operation.kind.as_str(), "agent.turn" | "model.response")
            && operation.native_call_id_sha256.is_none()
    });
    for operation in semantic
        .iter()
        .filter(|operation| operation.source == source)
    {
        *semantic_id_counts.entry(operation.id.as_str()).or_default() += 1;
        if let Some(digest) = operation.native_call_id_sha256.as_deref() {
            semantic_by_digest
                .entry(digest)
                .or_default()
                .push(operation);
        }
    }
    let mut receipt_counts = std::collections::BTreeMap::<&str, usize>::new();
    for entry in &observation.entries {
        if let Some(digest) = entry.digest.as_deref() {
            *receipt_counts.entry(digest).or_default() += 1;
        }
    }
    let receipt_missing = observation
        .entries
        .iter()
        .any(|entry| entry.digest.is_none());
    let assigned = observation
        .entries
        .iter()
        .filter_map(|entry| {
            let digest = entry.digest.as_deref()?;
            if !key_available
                || observation.overflow
                || semantic_missing
                || receipt_missing
                || receipt_counts.get(digest) != Some(&1)
            {
                return None;
            }
            let operations = semantic_by_digest.get(digest)?;
            (operations.len() == 1 && semantic_id_counts.get(operations[0].id.as_str()) == Some(&1))
                .then(|| NativeReplayAssignment {
                    ordinal: entry.ordinal,
                    semantic_operation: operations[0].id.clone(),
                    turn: operations[0].turn,
                    broker_observed_snapshot_sequence: entry.snapshot_sequence,
                })
        })
        .collect::<Vec<_>>();
    NativeReplayIdentity {
        schema_version: 1,
        agent: observation.agent.clone(),
        completed_exchanges: observation.completed_exchanges,
        overflow: observation.overflow,
        unassigned_count: observation
            .completed_exchanges
            .saturating_sub(assigned.len() as u64),
        assigned,
    }
}

#[derive(Serialize)]
struct ProxyJoinDiagnostics {
    schema_version: u32,
    key_available: bool,
    semantic_tool_operations: usize,
    semantic_with_join_digest: usize,
    semantic_duplicate_digest_operations: usize,
    provider_observations: usize,
    provider_ids_eligible: usize,
    provider_duplicate_id_observations: usize,
    assigned: usize,
}

fn proxy_join_diagnostics(
    semantic: &[SemanticOperation],
    calls: &[crate::proxy::tool_calls::ToolCall],
    key_available: bool,
    assigned: usize,
) -> ProxyJoinDiagnostics {
    let mut semantic_counts = std::collections::BTreeMap::<&str, usize>::new();
    let tools = semantic
        .iter()
        .filter(|operation| {
            operation.source == PI_OPERATION_SOURCE
                && !matches!(operation.kind.as_str(), "agent.turn" | "model.response")
        })
        .collect::<Vec<_>>();
    for digest in tools
        .iter()
        .filter_map(|operation| operation.proxy_call_id_sha256.as_deref())
    {
        *semantic_counts.entry(digest).or_default() += 1;
    }
    let mut provider_counts = std::collections::BTreeMap::<&str, usize>::new();
    for id in calls
        .iter()
        .filter_map(|call| call.id.as_deref())
        .filter(|id| !id.is_empty() && id.len() <= 256)
    {
        *provider_counts.entry(id).or_default() += 1;
    }
    ProxyJoinDiagnostics {
        schema_version: 1,
        key_available,
        semantic_tool_operations: tools.len(),
        semantic_with_join_digest: semantic_counts.values().sum(),
        semantic_duplicate_digest_operations: semantic_counts
            .values()
            .filter(|count| **count > 1)
            .sum(),
        provider_observations: calls.len(),
        provider_ids_eligible: provider_counts.values().sum(),
        provider_duplicate_id_observations: provider_counts
            .values()
            .filter(|count| **count > 1)
            .sum(),
        assigned,
    }
}

fn correlate_proxy_operations(
    semantic: &[SemanticOperation],
    calls: &[crate::proxy::tool_calls::ToolCall],
    key: Option<&[u8; 32]>,
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let mut operations = std::collections::BTreeMap::<&str, Vec<&SemanticOperation>>::new();
    for operation in semantic {
        if let Some(digest) = operation.proxy_call_id_sha256.as_deref() {
            operations.entry(digest).or_default().push(operation);
        }
    }
    let digests = calls
        .iter()
        .map(|call| {
            key.and_then(|key| {
                call.id
                    .as_deref()
                    .filter(|id| !id.is_empty() && id.len() <= 256)
                    .map(|id| proxy_call_hmac(key, id.as_bytes()))
            })
        })
        .collect::<Vec<_>>();
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for digest in digests.iter().flatten() {
        *counts.entry(digest).or_default() += 1;
    }
    let mut assigned = Vec::new();
    let mut unassigned = Vec::new();
    for (index, digest) in digests.iter().enumerate() {
        let matched = digest.as_deref().and_then(|digest| {
            let candidates = operations.get(digest)?;
            (counts.get(digest) == Some(&1) && candidates.len() == 1).then_some(candidates[0])
        });
        if let Some(operation) = matched {
            assigned.push(
                serde_json::json!({"id":format!("proxy-{}", index + 1),"kind":"tool.call",
                "source":"provider-proxy","evidence":"observed","turn":operation.turn,
                "semantic_operation":operation.id,"attribution":"unique-tool-result-call-id-hmac"}),
            );
        } else {
            unassigned.push(serde_json::json!({"id":format!("proxy-{}", index + 1),"kind":"tool.call",
                "source":"provider-proxy","evidence":"observed","attribution":"unassigned-no-unique-call-id"}));
        }
    }
    (assigned, unassigned)
}

pub(crate) fn proxy_call_hmac(key: &[u8; 32], value: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (index, byte) in key.iter().enumerate() {
        inner[index] ^= byte;
        outer[index] ^= byte;
    }
    let mut hash = Sha256::new();
    hash.update(inner);
    hash.update(value);
    let inner_hash = hash.finalize();
    let mut hash = Sha256::new();
    hash.update(outer);
    hash.update(inner_hash);
    format!("{:x}", hash.finalize())
}

fn write_operation_document(
    path: &std::path::Path,
    document: &serde_json::Value,
) -> Result<(), String> {
    let bytes = crate::evidence::json_bytes(document)?;
    if bytes.len() > MAX_OPERATION_DOCUMENT_BYTES {
        return Err("operation evidence exceeds the document byte limit".into());
    }
    crate::evidence::write_prepared_json(path, &bytes)
}

fn publish_operation_document(
    path: &std::path::Path,
    within_record_limit: bool,
    document: &serde_json::Value,
) -> Result<(), crate::evidence::PublicationError> {
    let reason = if within_record_limit {
        match crate::evidence::json_bytes(document) {
            Ok(bytes) if bytes.len() <= MAX_OPERATION_DOCUMENT_BYTES => {
                return crate::evidence::write_prepared_json_with_outcome(path, &bytes);
            }
            Ok(_) => "operation evidence exceeds the document byte limit",
            Err(error) if error.starts_with("encoded evidence JSON exceeds ") => {
                "operation evidence exceeds the document byte limit"
            }
            Err(error) => return Err(crate::evidence::PublicationError::BeforeCommit(error)),
        }
    } else {
        "operation evidence exceeds the document record limit"
    };
    let bytes = crate::evidence::json_bytes(&serde_json::json!({
            "schema_version":1, "status":"unavailable", "reason":reason,
            "limitations":"Operation provenance is unavailable; collector measurements remain available."
        })).map_err(crate::evidence::PublicationError::BeforeCommit)?;
    crate::evidence::write_prepared_json_with_outcome(path, &bytes)
}

fn validate_operation_document_record_count(
    semantic: usize,
    observed: usize,
    proxy: usize,
) -> Result<(), String> {
    if semantic.saturating_add(observed).saturating_add(proxy) > MAX_OPERATION_DOCUMENT_RECORDS {
        return Err("operation evidence exceeds the document record limit".into());
    }
    Ok(())
}

pub(crate) fn validate_semantic_operations(
    operations: &[SemanticOperation],
    boundaries: &Boundaries,
) -> Result<(), String> {
    if operations.is_empty() {
        return Ok(());
    }
    if operations.len() > MAX_OPERATION_DOCUMENT_RECORDS {
        return Err("semantic operation stream exceeds the document record limit".into());
    }
    let source = &operations[0].source;
    if operations
        .iter()
        .any(|operation| &operation.source != source)
    {
        return Err("semantic operation sources must match within an execution".into());
    }
    let mut ids = std::collections::BTreeMap::new();
    let mut operations_by_turn = std::collections::BTreeMap::<u64, Vec<&SemanticOperation>>::new();
    let turns = boundaries
        .turns
        .iter()
        .map(|turn| turn.index)
        .collect::<std::collections::BTreeSet<_>>();
    for operation in operations {
        operation.validate(&turns)?;
        if ids.insert(operation.id.as_str(), operation).is_some() {
            return Err("semantic operation ids must be unique".into());
        }
        operations_by_turn
            .entry(operation.turn)
            .or_default()
            .push(operation);
    }
    let mut checked = std::collections::BTreeSet::<&str>::new();
    for operation in operations {
        if let Some(parent) = &operation.parent {
            let Some(parent_operation) = ids.get(parent.as_str()) else {
                return Err("semantic operation parent is missing".into());
            };
            if parent_operation.turn != operation.turn {
                return Err("semantic operation parent crosses a turn boundary".into());
            }
            if checked.contains(operation.id.as_str()) {
                continue;
            }
            let mut cursor = Some(operation.id.as_str());
            let mut seen = std::collections::BTreeSet::new();
            while let Some(id) = cursor {
                if checked.contains(id) {
                    break;
                }
                if !seen.insert(id) {
                    return Err("semantic operation parent graph contains a cycle".into());
                }
                cursor = ids
                    .get(id)
                    .and_then(|candidate| candidate.parent.as_deref());
            }
            checked.extend(seen);
        } else {
            checked.insert(operation.id.as_str());
        }
    }
    for turn in &boundaries.turns {
        let root_id = format!("turn-{}", turn.index);
        let model_id = format!("{root_id}-model");
        let turn_operations = operations_by_turn.remove(&turn.index).unwrap_or_default();
        if turn_operations
            .iter()
            .filter(|operation| operation.kind == "agent.turn")
            .count()
            != 1
            || !turn_operations.iter().any(|operation| {
                operation.id == root_id
                    && operation.parent.is_none()
                    && operation.kind == "agent.turn"
            })
            || !turn_operations.iter().any(|operation| {
                operation.id == model_id
                    && operation.parent.as_deref() == Some(root_id.as_str())
                    && operation.kind == "model.response"
            })
        {
            return Err(
                "Semantic operations require one root and one model response per raw turn".into(),
            );
        }
        let mut tools = 0u64;
        let mut tool_ordinals = std::collections::BTreeSet::new();
        for operation in turn_operations {
            match operation.kind.as_str() {
                "agent.turn" => {
                    if operation.id != root_id || operation.parent.is_some() {
                        return Err("Agent-turn operation has an invalid identity or parent".into());
                    }
                }
                "model.response" => {
                    if operation.id != model_id
                        || operation.parent.as_deref() != Some(root_id.as_str())
                    {
                        return Err(
                            "Model-response operation has an invalid identity or parent".into()
                        );
                    }
                }
                _ => {
                    tools = tools.saturating_add(1);
                    let Some(suffix) = operation.id.strip_prefix(&format!("{root_id}-tool-"))
                    else {
                        return Err("Tool operation has an invalid stable identity".into());
                    };
                    let Some(ordinal) = suffix.parse::<u64>().ok() else {
                        return Err("Tool operation has an invalid stable identity".into());
                    };
                    if suffix != ordinal.to_string()
                        || !(1..=MAX_TOOLS_PER_TURN).contains(&ordinal)
                        || !tool_ordinals.insert(ordinal)
                        || operation.parent.as_deref() != Some(root_id.as_str())
                    {
                        return Err("Tool operation has an invalid ordinal or parent".into());
                    }
                }
            }
        }
        let expected_tools = turn.tool_calls.unwrap_or(0);
        let expected_ordinals = (1..=expected_tools).collect::<std::collections::BTreeSet<_>>();
        if expected_tools != tools || tool_ordinals != expected_ordinals {
            return Err("Semantic tool operation count disagrees with the raw turn".into());
        }
    }
    Ok(())
}

fn validate_event_partition(
    events: &[Event],
    unattributed_events: &[UnattributedEvent],
    source: &Source,
) -> Result<(), String> {
    let exclusive = events
        .iter()
        .map(|event| event.id)
        .collect::<std::collections::BTreeSet<_>>();
    let retained = unattributed_events
        .iter()
        .map(|event| event.id)
        .collect::<std::collections::BTreeSet<_>>();
    if !exclusive.is_disjoint(&retained) {
        return Err("an event was published as both exclusive and retained evidence".into());
    }
    if let Some(observed) = source.events_observed
        && exclusive.len().saturating_add(retained.len()) != observed
    {
        return Err(format!(
            "decoded-event partition is incomplete: {observed} decoded, {} exclusive and {} retained",
            exclusive.len(),
            retained.len()
        ));
    }
    Ok(())
}

/// Preserve historical adapter fallback while excluding narrower Pi activity
/// from new isolated receipts that do not establish full execution edges.
pub(crate) fn recorded_attribution_envelope(
    execution: &serde_json::Value,
    boundaries: &Boundaries,
    controller: Option<EdgeAttributionEnvelope>,
) -> Option<EdgeAttributionEnvelope> {
    if execution["scope"] == "controller-post-resume-observation-v1" {
        controller
    } else {
        controller.or_else(|| boundaries.edge_attribution_envelope.clone())
    }
}

pub(crate) fn controller_execution_envelope_from_document(
    document: &serde_json::Value,
    boundaries: &Boundaries,
) -> Option<EdgeAttributionEnvelope> {
    let (start, end, controller) = controller_execution_bounds(document)?;
    let adapter = MonotonicClockEvidence {
        boot_domain: boundaries.kernel_monotonic_boot_domain.clone()?,
        offset_seconds: boundaries.kernel_monotonic_offset_seconds?,
        offset_nanos: boundaries.kernel_monotonic_offset_nanos?,
    };
    if controller.boot_domain != adapter.boot_domain {
        return None;
    }
    let controller_offset = offset_ns(&controller)?;
    let adapter_offset = offset_ns(&adapter)?;
    let delta = adapter_offset.checked_sub(controller_offset)?;
    let start_ns = u64::try_from((start as i128).checked_add(delta)?).ok()?;
    let end_ns = u64::try_from((end as i128).checked_add(delta)?).ok()?;
    let first = boundaries.turns.first()?;
    let last = boundaries.turns.last()?;
    if start_ns > first.start_ns || end_ns < last.end_ns {
        return None;
    }
    if let Some(adapter_envelope) = &boundaries.edge_attribution_envelope
        && (start_ns > adapter_envelope.start_ns || end_ns < adapter_envelope.end_ns)
    {
        return None;
    }
    Some(EdgeAttributionEnvelope {
        source: "asb-controller-execution-phase-v1".into(),
        start_ns,
        end_ns,
    })
}

/// Qualify host-kernel timestamps against the final adapter clock and stable
/// controller execution clock evidence. This establishes time conversion only.
#[cfg(target_os = "linux")]
pub(crate) fn supervisor_kernel_clock(
    boundaries: &Boundaries,
    execution: &serde_json::Value,
) -> Option<KernelMonotonicClock> {
    let controller = if execution["schema_version"] == 1
        && execution["status"] == "observed"
        && execution["scope"] == "controller-post-resume-observation-v1"
        && execution["clock"] == "CLOCK_MONOTONIC"
        && execution["root"].is_null()
        && execution["live_observations"] == 0
        && execution["start_bound_ns"]
            .as_u64()
            .zip(execution["end_bound_ns"].as_u64())
            .is_some_and(|(start, end)| start < end)
    {
        let begin: MonotonicClockEvidence =
            serde_json::from_value(execution["phase_clock_begin"].clone()).ok()?;
        let finish: MonotonicClockEvidence =
            serde_json::from_value(execution["phase_clock_end"].clone()).ok()?;
        (begin == finish).then_some(begin)?
    } else {
        controller_execution_bounds(execution)?.2
    };
    if boundaries.kernel_monotonic_boot_domain.as_deref()? != controller.boot_domain {
        return None;
    }
    boundaries.kernel_monotonic_clock()
}

fn controller_execution_bounds(
    document: &serde_json::Value,
) -> Option<(u64, u64, MonotonicClockEvidence)> {
    if document.get("schema_version")?.as_u64() != Some(1)
        || document.get("clock")?.as_str() != Some("CLOCK_MONOTONIC")
    {
        return None;
    }
    let (start, end) = if let Some(phase) = document.get("controller_phase") {
        if document.get("status")?.as_str() != Some("observed")
            || document.get("scope")?.as_str() != Some("verified-native-agent-principal-lifetime")
            || document.get("root")?.get("pid")?.as_u64()? == 0
            || document.get("root")?.get("start_time_ticks")?.as_u64()? == 0
            || document.get("live_observations")?.as_u64()? < 2
            || phase.get("schema_version")?.as_u64() != Some(1)
            || phase.get("scope")?.as_str() != Some("controller-observed-execution-phase")
            || phase.get("clock")?.as_str() != Some("CLOCK_MONOTONIC")
        {
            return None;
        }
        let start = phase.get("start_ns")?.as_u64()?;
        let end = phase.get("end_ns")?.as_u64()?;
        let release = document.get("release_bound_ns")?.as_u64()?;
        let first = document.get("start_bound_ns")?.as_u64()?;
        let last = document.get("end_bound_ns")?.as_u64()?;
        let exit = document.get("exit_bound_ns")?.as_u64()?;
        if !(start <= release && release <= first && first < last && last <= exit && exit <= end) {
            return None;
        }
        (start, end)
    } else {
        // Historical container receipts carried the controller phase as their
        // primary window. Native principal bounds are not equivalent.
        if document.get("status")?.as_str() != Some("observed")
            || document.get("scope")?.as_str() != Some("controller-observed-execution-phase")
            || !document.get("root")?.is_null()
            || document.get("live_observations")?.as_u64()? != 0
        {
            return None;
        }
        (
            document.get("release_bound_ns")?.as_u64()?,
            document.get("exit_bound_ns")?.as_u64()?,
        )
    };
    let begin = serde_json::from_value(document.get("phase_clock_begin")?.clone()).ok()?;
    let finish = serde_json::from_value(document.get("phase_clock_end")?.clone()).ok()?;
    (end > start && begin == finish).then_some((start, end, begin))
}

fn offset_ns(evidence: &MonotonicClockEvidence) -> Option<i128> {
    (evidence.offset_nanos < 1_000_000_000)
        .then(|| evidence.offset_seconds as i128 * 1_000_000_000 + evidence.offset_nanos as i128)
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn apply_receipt_loading_rejects_missing_ambiguous_malformed_and_unsafe_files() {
        use std::os::unix::fs::symlink;
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-apply-receipt-")
            .unwrap();
        let artifact = root.join("artifacts");
        std::fs::create_dir(&artifact).unwrap();
        let path = artifact.join("snapshot-controller-apply-receipt.json");
        assert!(super::read_apply_receipt(std::slice::from_ref(&artifact)).is_none());
        std::fs::write(&path, b"{").unwrap();
        assert!(super::read_apply_receipt(std::slice::from_ref(&artifact)).is_none());
        std::fs::write(&path, br#"{"status":"observed-unverified"}"#).unwrap();
        assert_eq!(
            super::read_apply_receipt(std::slice::from_ref(&artifact)).unwrap()["status"],
            "observed-unverified"
        );
        assert!(super::read_apply_receipt(&[artifact.clone(), artifact.clone()]).is_none());
        std::fs::remove_file(&path).unwrap();
        symlink(root.join("missing"), &path).unwrap();
        assert!(super::read_apply_receipt(std::slice::from_ref(&artifact)).is_none());
        std::fs::remove_file(&path).unwrap();
        let oversized = std::fs::File::create(&path).unwrap();
        oversized.set_len(2 * 1024 * 1024 + 1).unwrap();
        assert!(super::read_apply_receipt(std::slice::from_ref(&artifact)).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_identity_scales_to_sidecar_limit_without_weakening_validation() {
        use super::*;
        use crate::agents::auxiliary::{
            MAX_REPLAY_OBSERVATIONS, ReplayExchange, ReplayObservation,
        };
        for (agent, source) in [
            ("pi", PI_OPERATION_SOURCE),
            ("opencode", OPENCODE_OPERATION_SOURCE),
        ] {
            let semantic = (0..MAX_REPLAY_OBSERVATIONS)
                .map(|ordinal| SemanticOperation {
                    id: format!("turn-{}-tool-1", ordinal + 1),
                    turn: ordinal as u64 + 1,
                    parent: Some(format!("turn-{}", ordinal + 1)),
                    kind: "tool.call".into(),
                    source: source.into(),
                    proxy_call_id_sha256: Some(format!("{ordinal:064x}")),
                    native_call_id_sha256: Some(format!("{ordinal:064x}")),
                })
                .collect::<Vec<_>>();
            let entries = (0..MAX_REPLAY_OBSERVATIONS)
                .map(|ordinal| ReplayExchange {
                    ordinal: ordinal as u64,
                    digest: Some(format!("{ordinal:064x}")),
                    snapshot_sequence: Some(ordinal as u64 + 2),
                })
                .collect();
            let mut receipt = ReplayObservation {
                schema_version: 2,
                agent: agent.into(),
                completed_exchanges: MAX_REPLAY_OBSERVATIONS as u64,
                overflow: false,
                entries,
            };
            let identity = correlate_native_replay_operations(&semantic, &receipt, true);
            assert!(identity.valid());
            assert_eq!(identity.assigned.len(), MAX_REPLAY_OBSERVATIONS);
            let mut public_semantic = semantic.clone();
            for operation in &mut public_semantic {
                operation.proxy_call_id_sha256 = None;
                operation.native_call_id_sha256 = None;
            }
            let mut document = serde_json::json!({"semantic_operations":public_semantic});
            let mut legacy_identity = identity.clone();
            for assignment in &mut legacy_identity.assigned {
                assignment.broker_observed_snapshot_sequence = None;
            }
            attach_optional_replay_identity(
                &mut document,
                Some(&legacy_identity),
                MAX_REPLAY_OBSERVATIONS,
            );
            assert!(validate_native_replay_identity_document(&document).is_ok());
            assert!(document.get("native_replay_observation").is_some());
            assert!(
                !serde_json::to_string(&document)
                    .unwrap()
                    .contains("proxy_call_id_sha256")
            );
            assert!(
                !serde_json::to_string(&document)
                    .unwrap()
                    .contains("native_call_id_sha256")
            );
            let first = document["semantic_operations"][0].clone();
            document["semantic_operations"]
                .as_array_mut()
                .unwrap()
                .push(first);
            assert!(validate_native_replay_identity_document(&document).is_err());
            receipt.entries[1].digest = receipt.entries[0].digest.clone();
            let duplicate = correlate_native_replay_operations(&semantic, &receipt, true);
            assert_eq!(duplicate.assigned.len(), MAX_REPLAY_OBSERVATIONS - 2);
            let mut duplicate_id = semantic.clone();
            duplicate_id[1].id = duplicate_id[0].id.clone();
            receipt.entries[1].digest = Some(format!("{:064x}", 1));
            assert_eq!(
                correlate_native_replay_operations(&duplicate_id, &receipt, true)
                    .assigned
                    .len(),
                MAX_REPLAY_OBSERVATIONS - 2
            );
            receipt.entries[1].digest = None;
            assert!(
                correlate_native_replay_operations(&semantic, &receipt, true)
                    .assigned
                    .is_empty()
            );
            receipt.overflow = true;
            assert!(
                correlate_native_replay_operations(&semantic, &receipt, true)
                    .assigned
                    .is_empty()
            );
            let mut oversized = identity.clone();
            oversized.assigned.push(NativeReplayAssignment {
                ordinal: MAX_REPLAY_OBSERVATIONS as u64,
                semantic_operation: "turn-extra-tool-1".into(),
                turn: MAX_REPLAY_OBSERVATIONS as u64 + 1,
                broker_observed_snapshot_sequence: None,
            });
            oversized.completed_exchanges += 1;
            assert!(!oversized.valid());
        }
    }

    #[test]
    fn replay_identity_pages_require_complete_ordered_private_and_report_data() {
        use super::*;
        for count in [
            0usize,
            64,
            65,
            2048,
            crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS,
        ] {
            let identity = NativeReplayIdentity {
                schema_version: 1,
                agent: "pi".into(),
                completed_exchanges: count as u64,
                overflow: false,
                unassigned_count: 0,
                assigned: (0..count)
                    .map(|ordinal| NativeReplayAssignment {
                        ordinal: ordinal as u64,
                        semantic_operation: format!("turn-{}-tool-1", ordinal + 1),
                        turn: ordinal as u64 + 1,
                        broker_observed_snapshot_sequence: Some(
                            9_007_199_254_740_991 - ordinal as u64,
                        ),
                    })
                    .collect(),
            };
            let bytes = identity.encode_pages().unwrap();
            assert_eq!(
                NativeReplayIdentity::decode_pages(&bytes)
                    .unwrap()
                    .assigned
                    .len(),
                count
            );
            assert!(NativeReplayIdentity::decode_pages(&bytes[..bytes.len() - 1]).is_err());
            let mut private: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if count > 64 {
                private["pages"].as_array_mut().unwrap().swap(0, 1);
                assert!(
                    NativeReplayIdentity::decode_pages(&serde_json::to_vec(&private).unwrap())
                        .is_err()
                );
                let mut missing: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                missing["pages"].as_array_mut().unwrap().pop();
                assert!(
                    NativeReplayIdentity::decode_pages(&serde_json::to_vec(&missing).unwrap())
                        .is_err()
                );
                let mut duplicate: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let first = duplicate["pages"][0].clone();
                duplicate["pages"].as_array_mut().unwrap().push(first);
                assert!(
                    NativeReplayIdentity::decode_pages(&serde_json::to_vec(&duplicate).unwrap())
                        .is_err()
                );
            }
            let root =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-replay-pages-")
                    .unwrap();
            let operations=(0..count).map(|ordinal| serde_json::json!({"id":format!("turn-{}-tool-1",ordinal+1),"turn":ordinal+1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"})).collect::<Vec<_>>();
            let mut document = serde_json::json!({"semantic_operations":operations});
            attach_paged_replay_identity(&root, &mut document, Some(&identity));
            assert!(validate_native_replay_identity_document(&document).is_ok());
            assert!(validate_native_replay_identity_pages(&root, &document).is_ok());
            if count > 0 {
                let page = root
                    .join(
                        document["native_replay_observation_pages"]["directory"]
                            .as_str()
                            .unwrap(),
                    )
                    .join("page-00001.json");
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                #[allow(dead_code)]
                struct LegacyAssignment {
                    ordinal: u64,
                    semantic_operation: String,
                    turn: u64,
                }
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                #[allow(dead_code)]
                struct LegacyPage {
                    schema_version: u8,
                    index: usize,
                    assigned: Vec<LegacyAssignment>,
                }
                let _: LegacyPage = serde_json::from_slice(&std::fs::read(&page).unwrap()).unwrap();
                let resolved = validate_native_replay_identity_pages(&root, &document)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    resolved["assigned"][0]["broker_observed_snapshot_sequence"],
                    9_007_199_254_740_991u64
                );
                let mut legacy_document = document.clone();
                legacy_document
                    .as_object_mut()
                    .unwrap()
                    .remove("native_replay_snapshot_sequences_v1");
                let legacy = validate_native_replay_identity_pages(&root, &legacy_document)
                    .unwrap()
                    .unwrap();
                assert!(
                    legacy["assigned"][0]
                        .get("broker_observed_snapshot_sequence")
                        .is_none()
                );
                let mut bad_sequences = document.clone();
                bad_sequences["native_replay_snapshot_sequences_v1"]["observations"][0]["ordinal"] =
                    serde_json::json!(count);
                assert!(validate_native_replay_identity_pages(&root, &bad_sequences).is_err());
                let mut bad_sequences = document.clone();
                bad_sequences["native_replay_snapshot_sequences_v1"]["observations"][0]["sequence"] =
                    serde_json::json!(1);
                assert!(validate_native_replay_identity_pages(&root, &bad_sequences).is_err());
                let mut duplicate_sequences = document.clone();
                let duplicate =
                    duplicate_sequences["native_replay_snapshot_sequences_v1"]["observations"][0]
                        .clone();
                duplicate_sequences["native_replay_snapshot_sequences_v1"]["observations"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
                assert!(
                    validate_native_replay_identity_pages(&root, &duplicate_sequences).is_err()
                );
                let mut unsupported = document.clone();
                unsupported["native_replay_snapshot_sequences_v1"]["schema_version"] =
                    serde_json::json!(2);
                assert!(validate_native_replay_identity_pages(&root, &unsupported).is_err());
                let mut orphan = document.clone();
                orphan
                    .as_object_mut()
                    .unwrap()
                    .remove("native_replay_observation_pages");
                assert!(validate_native_replay_identity_pages(&root, &orphan).is_err());
                if count > 1 {
                    let mut duplicate_value = document.clone();
                    let first = duplicate_value["native_replay_snapshot_sequences_v1"]["observations"][0]["sequence"].clone();
                    duplicate_value["native_replay_snapshot_sequences_v1"]["observations"][1]["sequence"] =
                        first;
                    assert!(
                        validate_native_replay_identity_pages(&root, &duplicate_value).is_err()
                    );
                    let mut reordered = document.clone();
                    reordered["native_replay_snapshot_sequences_v1"]["observations"]
                        .as_array_mut()
                        .unwrap()
                        .swap(0, 1);
                    assert!(validate_native_replay_identity_pages(&root, &reordered).is_err());
                }
                let mut missing = document.clone();
                missing["native_replay_observation_pages"]["pages"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
                assert!(validate_native_replay_identity_pages(&root, &missing).is_err());
                let mut duplicate = document.clone();
                let first = duplicate["native_replay_observation_pages"]["pages"][0].clone();
                duplicate["native_replay_observation_pages"]["pages"]
                    .as_array_mut()
                    .unwrap()
                    .push(first);
                assert!(validate_native_replay_identity_pages(&root, &duplicate).is_err());
                let mut mixed = document.clone();
                mixed["native_replay_observation"] = serde_json::to_value(&identity).unwrap();
                assert!(validate_native_replay_identity_pages(&root, &mixed).is_err());
                if count > 64 {
                    let mut reordered = document.clone();
                    reordered["native_replay_observation_pages"]["pages"]
                        .as_array_mut()
                        .unwrap()
                        .swap(0, 1);
                    assert!(validate_native_replay_identity_pages(&root, &reordered).is_err());
                }
                let mut mismatch = document.clone();
                mismatch["native_replay_observation_pages"]["assigned_count"] =
                    serde_json::json!(count + 1);
                assert!(validate_native_replay_identity_pages(&root, &mismatch).is_err());
                if count > 1 {
                    use sha2::{Digest, Sha256};
                    let original_bytes = std::fs::read(&page).unwrap();
                    for sequence in [serde_json::json!(2), serde_json::Value::Null] {
                        let mut modified_page: serde_json::Value =
                            serde_json::from_slice(&original_bytes).unwrap();
                        for item in modified_page["assigned"]
                            .as_array_mut()
                            .unwrap()
                            .iter_mut()
                            .take(2)
                        {
                            item["broker_observed_snapshot_sequence"] = sequence.clone();
                        }
                        let modified_bytes = serde_json::to_vec(&modified_page).unwrap();
                        let mut modified_document = document.clone();
                        modified_document
                            .as_object_mut()
                            .unwrap()
                            .remove("native_replay_snapshot_sequences_v1");
                        modified_document["native_replay_observation_pages"]["pages"][0]["sha256"] =
                            serde_json::json!(format!("{:x}", Sha256::digest(&modified_bytes)));
                        let detail_bytes =
                            document["native_replay_observation_pages"]["detail_bytes"]
                                .as_u64()
                                .unwrap() as usize;
                        modified_document["native_replay_observation_pages"]["detail_bytes"] = serde_json::json!(
                            detail_bytes - original_bytes.len() + modified_bytes.len()
                        );
                        std::fs::write(&page, &modified_bytes).unwrap();
                        let error =
                            validate_native_replay_identity_pages(&root, &modified_document)
                                .unwrap_err();
                        assert!(
                            error.contains(
                                "legacy replay identity page contains snapshot sequences"
                            )
                        );
                    }
                    let original_text = std::str::from_utf8(&original_bytes).unwrap();
                    let duplicate_bytes = original_text
                        .replacen(
                            "\"schema_version\": 1",
                            "\"schema_version\": 1,\"schema_version\": 1",
                            1,
                        )
                        .into_bytes();
                    assert_ne!(duplicate_bytes, original_bytes);
                    let mut duplicate_document = document.clone();
                    duplicate_document
                        .as_object_mut()
                        .unwrap()
                        .remove("native_replay_snapshot_sequences_v1");
                    duplicate_document["native_replay_observation_pages"]["pages"][0]["sha256"] =
                        serde_json::json!(format!("{:x}", Sha256::digest(&duplicate_bytes)));
                    let detail_bytes = document["native_replay_observation_pages"]["detail_bytes"]
                        .as_u64()
                        .unwrap() as usize;
                    duplicate_document["native_replay_observation_pages"]["detail_bytes"] = serde_json::json!(
                        detail_bytes - original_bytes.len() + duplicate_bytes.len()
                    );
                    std::fs::write(&page, &duplicate_bytes).unwrap();
                    assert!(
                        validate_native_replay_identity_pages(&root, &duplicate_document)
                            .unwrap_err()
                            .contains("malformed replay identity page")
                    );
                    std::fs::write(&page, original_bytes).unwrap();
                    assert!(validate_native_replay_identity_pages(&root, &document).is_ok());
                }
                std::fs::write(&page, b"{}").unwrap();
                assert!(validate_native_replay_identity_pages(&root, &document).is_err());
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn replay_identity_private_pages_round_trip_within_budget() {
        use super::*;
        for count in [
            0usize,
            64,
            65,
            2048,
            crate::agents::auxiliary::MAX_REPLAY_OBSERVATIONS,
        ] {
            let identity = NativeReplayIdentity {
                schema_version: 1,
                agent: "opencode".into(),
                completed_exchanges: count as u64,
                overflow: false,
                unassigned_count: 0,
                assigned: (0..count)
                    .map(|ordinal| NativeReplayAssignment {
                        ordinal: ordinal as u64,
                        semantic_operation: format!("turn-{}-tool-1", ordinal + 1),
                        turn: ordinal as u64 + 1,
                        broker_observed_snapshot_sequence: Some(9_007_199_254_740_991),
                    })
                    .collect(),
            };
            let encoded = identity.encode_pages().unwrap();
            assert!(encoded.len() <= REPLAY_IDENTITY_BYTES_LIMIT);
            let decoded = NativeReplayIdentity::decode_pages(&encoded).unwrap();
            assert_eq!(decoded.assigned.len(), count);
            let bad = NativeReplayIdentity {
                unassigned_count: 1,
                ..identity
            };
            assert!(bad.encode_pages().is_err());
        }
    }

    #[test]
    fn replay_identity_manifest_is_omitted_when_document_budget_is_exhausted() {
        use super::*;
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-replay-budget-")
            .unwrap();
        let identity = NativeReplayIdentity {
            schema_version: 1,
            agent: "pi".into(),
            completed_exchanges: 1,
            overflow: false,
            unassigned_count: 0,
            assigned: vec![NativeReplayAssignment {
                ordinal: 0,
                semantic_operation: "turn-1-tool-1".into(),
                turn: 1,
                broker_observed_snapshot_sequence: None,
            }],
        };
        let mut document = serde_json::json!({"payload":"x".repeat(MAX_OPERATION_DOCUMENT_BYTES)});
        attach_paged_replay_identity(&root, &mut document, Some(&identity));
        assert!(document.get("native_replay_observation_pages").is_none());
        assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')
        }));
        let mut retry = serde_json::json!({"semantic_operations":[{"id":"turn-1-tool-1",
            "turn":1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"}]});
        attach_paged_replay_identity(&root, &mut retry, Some(&identity));
        assert!(validate_native_replay_identity_pages(&root, &retry).is_ok());
        let page = root
            .join(
                retry["native_replay_observation_pages"]["directory"]
                    .as_str()
                    .unwrap(),
            )
            .join("page-00001.json");
        let before = std::fs::read(&page).unwrap();
        let mut second = serde_json::json!({"semantic_operations":[{"id":"turn-1-tool-1", "turn":1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"}]});
        attach_paged_replay_identity(&root, &mut second, Some(&identity));
        assert!(validate_native_replay_identity_pages(&root, &second).is_ok());
        assert_ne!(
            retry["native_replay_observation_pages"]["directory"],
            second["native_replay_observation_pages"]["directory"]
        );
        assert_eq!(std::fs::read(&page).unwrap(), before);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_identity_page_failures_preserve_uncertain_staging_and_allow_retry() {
        use super::*;
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-replay-page-uncertain-")
                .unwrap();
        let identity = NativeReplayIdentity {
            schema_version: 1,
            agent: "pi".into(),
            completed_exchanges: 1,
            overflow: false,
            unassigned_count: 0,
            assigned: vec![NativeReplayAssignment {
                ordinal: 0,
                semantic_operation: "turn-1-tool-1".into(),
                turn: 1,
                broker_observed_snapshot_sequence: None,
            }],
        };
        let document = || {
            serde_json::json!({"semantic_operations":[{"id":"turn-1-tool-1",
            "turn":1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"}]})
        };
        let mut failed = document();
        assert!(
            attach_paged_replay_identity_with(
                &root,
                &mut failed,
                Some(&identity),
                |path, bytes| {
                    std::fs::write(path, bytes).unwrap();
                    Err("injected unconfirmed publication".into())
                }
            )
            .is_none()
        );
        assert!(failed.get("native_replay_observation_pages").is_none());
        let preserved = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.file_name().unwrap().to_string_lossy().starts_with('.'))
            .unwrap();
        assert!(preserved.join("page-00001.json").exists());
        let mut retry = document();
        assert!(attach_paged_replay_identity(&root, &mut retry, Some(&identity)).is_some());
        assert!(validate_native_replay_identity_pages(&root, &retry).is_ok());
        assert!(preserved.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_identity_pages_follow_operation_publication_failure_and_retry() {
        use super::*;
        use crate::evidence::{FaultPoint, tests::Scope};
        let root = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-replay-publish-")
            .unwrap();
        let identity = NativeReplayIdentity {
            schema_version: 1,
            agent: "pi".into(),
            completed_exchanges: 1,
            overflow: false,
            unassigned_count: 0,
            assigned: vec![NativeReplayAssignment {
                ordinal: 0,
                semantic_operation: "turn-1-tool-1".into(),
                turn: 1,
                broker_observed_snapshot_sequence: None,
            }],
        };
        let document = || {
            serde_json::json!({"semantic_operations":[{"id":"turn-1-tool-1",
            "turn":1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"}]})
        };
        let path = root.join("operation-events.json");
        {
            let scope = Scope::new(path.clone(), Some(FaultPoint::FileSync), vec![]);
            let error = publish_operation_document_with_replay_identity(
                &root,
                true,
                &mut document(),
                Some(&identity),
            )
            .unwrap_err();
            assert!(error.contains(": evidence not published:"), "{error}");
            assert_eq!(scope.hits(), 1);
        }
        assert!(!std::fs::read_dir(&root).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(REPLAY_IDENTITY_DIRECTORY)
        }));
        let mut retry = document();
        publish_operation_document_with_replay_identity(&root, true, &mut retry, Some(&identity))
            .unwrap();
        assert!(validate_native_replay_identity_pages(&root, &retry).is_ok());
        let page = root
            .join(
                retry["native_replay_observation_pages"]["directory"]
                    .as_str()
                    .unwrap(),
            )
            .join("page-00001.json");
        let before = std::fs::read(&page).unwrap();
        {
            let scope = Scope::new(path.clone(), Some(FaultPoint::FileSync), vec![]);
            assert!(
                publish_operation_document_with_replay_identity(
                    &root,
                    true,
                    &mut document(),
                    Some(&identity)
                )
                .is_err()
            );
            assert_eq!(scope.hits(), 1);
        }
        assert_eq!(std::fs::read(&page).unwrap(), before);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replay_identity_pages_are_preserved_on_unconfirmed_commit_and_skipped_over_budget() {
        use super::*;
        use crate::evidence::{FaultPoint, tests::Scope};
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-replay-ambiguous-")
                .unwrap();
        let identity = NativeReplayIdentity {
            schema_version: 1,
            agent: "pi".into(),
            completed_exchanges: 1,
            overflow: false,
            unassigned_count: 0,
            assigned: vec![NativeReplayAssignment {
                ordinal: 0,
                semantic_operation: "turn-1-tool-1".into(),
                turn: 1,
                broker_observed_snapshot_sequence: None,
            }],
        };
        let document = || {
            serde_json::json!({"semantic_operations":[{"id":"turn-1-tool-1",
            "turn":1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"}]})
        };
        let path = root.join("operation-events.json");
        publish_operation_document_with_replay_identity(
            &root,
            false,
            &mut document(),
            Some(&identity),
        )
        .unwrap();
        assert!(!std::fs::read_dir(&root).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(REPLAY_IDENTITY_DIRECTORY)
        }));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap()["status"],
            "unavailable"
        );
        {
            let scope = Scope::new(path.clone(), Some(FaultPoint::RenameOutcome), vec![]);
            let error = publish_operation_document_with_replay_identity(
                &root,
                true,
                &mut document(),
                Some(&identity),
            )
            .unwrap_err();
            assert!(error.contains("may have completed"), "{error}");
            assert_eq!(scope.hits(), 1);
        }
        let published: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(
            root.join(
                published["native_replay_observation_pages"]["directory"]
                    .as_str()
                    .unwrap()
            )
            .exists()
        );
        assert!(validate_native_replay_identity_pages(&root, &published).is_ok());
        let abandoned = root.join(
            published["native_replay_observation_pages"]["directory"]
                .as_str()
                .unwrap(),
        );
        let mut retry = document();
        publish_operation_document_with_replay_identity(&root, true, &mut retry, Some(&identity))
            .unwrap();
        assert!(validate_native_replay_identity_pages(&root, &retry).is_ok());
        assert!(abandoned.exists());
        assert_ne!(
            published["native_replay_observation_pages"]["directory"],
            retry["native_replay_observation_pages"]["directory"]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn optional_replay_identity_never_displaces_operation_document_limits() {
        use super::*;
        let identity = NativeReplayIdentity {
            schema_version: 1,
            agent: "pi".into(),
            completed_exchanges: 1,
            overflow: false,
            assigned: vec![NativeReplayAssignment {
                ordinal: 0,
                semantic_operation: "turn-1-tool-1".into(),
                turn: 1,
                broker_observed_snapshot_sequence: None,
            }],
            unassigned_count: 0,
        };
        let mut record_limit = serde_json::json!({"status":"partial"});
        let expected = record_limit.clone();
        assert!(replay_identity_fits_record_budget(
            MAX_OPERATION_DOCUMENT_RECORDS - 1,
            &identity
        ));
        assert!(!replay_identity_fits_record_budget(
            MAX_OPERATION_DOCUMENT_RECORDS,
            &identity
        ));
        attach_optional_replay_identity(
            &mut record_limit,
            Some(&identity),
            MAX_OPERATION_DOCUMENT_RECORDS,
        );
        assert_eq!(record_limit, expected);
        let mut byte_limit = serde_json::json!({"status":"partial","payload":"x".repeat(MAX_OPERATION_DOCUMENT_BYTES - 64)});
        let expected = byte_limit.clone();
        assert!(
            crate::evidence::json_bytes(&byte_limit).unwrap().len() <= MAX_OPERATION_DOCUMENT_BYTES
        );
        attach_optional_replay_identity(&mut byte_limit, Some(&identity), 0);
        assert_eq!(byte_limit, expected);
        let mut room = serde_json::json!({"status":"partial"});
        attach_optional_replay_identity(&mut room, Some(&identity), 0);
        assert_eq!(room["native_replay_observation"]["assigned"][0]["turn"], 1);
    }

    #[test]
    fn replay_identity_rejects_tampered_persisted_relationships() {
        use super::*;
        let valid = serde_json::json!({"semantic_operations":[{"id":"turn-1-tool-1","turn":1,"source":PI_OPERATION_SOURCE,"kind":"tool.call"}],
            "native_replay_observation":{"schema_version":1,"agent":"pi","completed_exchanges":1,"overflow":false,"assigned":[{"ordinal":0,"semantic_operation":"turn-1-tool-1","turn":1}],"unassigned_count":0}});
        assert!(validate_native_replay_identity_document(&valid).is_ok());
        let mut legacy = valid.clone();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("native_replay_observation");
        assert!(validate_native_replay_identity_document(&legacy).is_ok());
        for (field, replacement) in [
            ("ordinal", serde_json::json!(1)),
            ("turn", serde_json::json!(2)),
            ("semantic_operation", serde_json::json!("other")),
        ] {
            let mut bad = valid.clone();
            bad["native_replay_observation"]["assigned"][0][field] = replacement;
            assert!(validate_native_replay_identity_document(&bad).is_err());
        }
        let mut wrong_agent = valid.clone();
        wrong_agent["native_replay_observation"]["agent"] = serde_json::json!("opencode");
        assert!(validate_native_replay_identity_document(&wrong_agent).is_err());
        let mut duplicate = valid.clone();
        duplicate["semantic_operations"]
            .as_array_mut()
            .unwrap()
            .push(valid["semantic_operations"][0].clone());
        assert!(validate_native_replay_identity_document(&duplicate).is_err());
        let mut numeric_turn = valid.clone();
        numeric_turn["semantic_operations"][0]["turn"] = serde_json::json!(1.0);
        assert_eq!(
            validate_native_replay_identity_document(&numeric_turn).is_ok(),
            numeric_turn["semantic_operations"][0]["turn"] == 1_u64
        );
        let mut raw = valid.clone();
        raw["native_replay_observation"]["digest"] = serde_json::json!("secret");
        assert!(validate_native_replay_identity_document(&raw).is_err());
        let mut bad_sequence = valid.clone();
        bad_sequence["native_replay_observation"]["assigned"][0]["broker_observed_snapshot_sequence"] =
            serde_json::json!(1);
        assert!(validate_native_replay_identity_document(&bad_sequence).is_err());
        for sequence in [serde_json::json!(2), serde_json::Value::Null] {
            let mut inline = valid.clone();
            inline["native_replay_observation"]["assigned"][0]["broker_observed_snapshot_sequence"] =
                sequence.clone();
            let mut second = inline["native_replay_observation"]["assigned"][0].clone();
            second["ordinal"] = serde_json::json!(1);
            second["semantic_operation"] = serde_json::json!("turn-1-tool-2");
            inline["native_replay_observation"]["completed_exchanges"] = serde_json::json!(2);
            inline["native_replay_observation"]["assigned"]
                .as_array_mut()
                .unwrap()
                .push(second);
            let mut operation = inline["semantic_operations"][0].clone();
            operation["id"] = serde_json::json!("turn-1-tool-2");
            inline["semantic_operations"]
                .as_array_mut()
                .unwrap()
                .push(operation);
            let error = validate_native_replay_identity_document(&inline).unwrap_err();
            assert!(error.contains("legacy inline replay identity contains snapshot sequences"));
        }
    }
    #[test]
    fn replay_identity_is_unique_attempt_local_and_private_for_both_adapters() {
        use super::{
            OPENCODE_OPERATION_SOURCE, PI_OPERATION_SOURCE, SemanticOperation,
            correlate_native_replay_operations,
        };
        use crate::agents::auxiliary::{ReplayExchange, ReplayObservation};
        for (agent, source) in [
            ("pi", PI_OPERATION_SOURCE),
            ("opencode", OPENCODE_OPERATION_SOURCE),
        ] {
            let digest = "ab".repeat(32);
            let operation = SemanticOperation {
                id: "turn-1-tool-1".into(),
                turn: 1,
                parent: Some("turn-1".into()),
                kind: "tool.call".into(),
                source: source.into(),
                proxy_call_id_sha256: Some(digest.clone()),
                native_call_id_sha256: Some(digest.clone()),
            };
            let mut receipt = ReplayObservation {
                schema_version: 2,
                agent: agent.into(),
                completed_exchanges: 1,
                overflow: false,
                entries: vec![ReplayExchange {
                    ordinal: 0,
                    digest: Some(digest.clone()),
                    snapshot_sequence: Some(2),
                }],
            };
            let joined = correlate_native_replay_operations(
                std::slice::from_ref(&operation),
                &receipt,
                true,
            );
            assert_eq!(joined.assigned.len(), 1);
            assert_eq!(joined.unassigned_count, 0);
            assert_eq!(
                joined.assigned[0].broker_observed_snapshot_sequence,
                Some(2)
            );
            assert!(!serde_json::to_string(&joined).unwrap().contains(&digest));
            let mut normalized_only = operation.clone();
            normalized_only.native_call_id_sha256 = None;
            assert!(
                correlate_native_replay_operations(&[normalized_only], &receipt, true)
                    .assigned
                    .is_empty()
            );
            let mut different_native = operation.clone();
            different_native.native_call_id_sha256 = Some("cd".repeat(32));
            assert!(
                correlate_native_replay_operations(&[different_native], &receipt, true)
                    .assigned
                    .is_empty()
            );
            assert!(
                correlate_native_replay_operations(
                    std::slice::from_ref(&operation),
                    &receipt,
                    false
                )
                .assigned
                .is_empty()
            );
            assert!(
                correlate_native_replay_operations(
                    &[operation.clone(), operation.clone()],
                    &receipt,
                    true
                )
                .assigned
                .is_empty()
            );
            receipt.completed_exchanges = 2;
            receipt.entries.push(ReplayExchange {
                ordinal: 1,
                digest: Some(digest.clone()),
                snapshot_sequence: None,
            });
            assert!(
                correlate_native_replay_operations(
                    std::slice::from_ref(&operation),
                    &receipt,
                    true
                )
                .assigned
                .is_empty()
            );
            receipt.entries[1].digest = None;
            assert!(
                correlate_native_replay_operations(
                    std::slice::from_ref(&operation),
                    &receipt,
                    true
                )
                .assigned
                .is_empty()
            );
            receipt.entries.pop();
            receipt.completed_exchanges = 1;
            let mut missing = operation.clone();
            missing.id = "turn-1-tool-2".into();
            missing.native_call_id_sha256 = None;
            assert!(
                correlate_native_replay_operations(&[operation.clone(), missing], &receipt, true)
                    .assigned
                    .is_empty()
            );
            receipt.overflow = true;
            assert!(
                correlate_native_replay_operations(
                    std::slice::from_ref(&operation),
                    &receipt,
                    true
                )
                .assigned
                .is_empty()
            );
            receipt.overflow = false;
            receipt.entries[0].digest = Some("cd".repeat(32));
            assert!(
                correlate_native_replay_operations(&[operation], &receipt, true)
                    .assigned
                    .is_empty()
            );
        }
    }
    #[test]
    fn optional_marker_publication_failure_does_not_fail_turn_reporting() {
        use super::*;
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-markers-blocked-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        std::fs::create_dir(dir.join("agent-semantic-markers.json")).unwrap();
        session.state::<State>().borrow_mut().boundaries = Some(boundaries());
        publish(&mut session, Some(2), &[]).unwrap();
        assert!(dir.join("agent-semantic-markers.json").is_dir());
        assert!(dir.join("agent-turns.json").is_file());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn optional_temporal_reset_failure_does_not_suppress_turns() {
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-temporal-reset-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        std::fs::create_dir(dir.join("apparmor-session-temporal.json")).unwrap();
        session.state::<State>().borrow_mut().boundaries = Some(boundaries());
        publish(&mut session, Some(2), &[]).unwrap();
        assert!(dir.join("agent-turns.json").is_file());
        assert!(dir.join("operation-events.json").is_file());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_supervisor_summary_ignores_blocked_legacy_file() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-supervisor-partial-")
                .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        std::fs::create_dir(dir.join("landlock-supervisor-session-temporal.json")).unwrap();
        let boundaries = boundaries();
        let timeline = SessionTimeline::pi_root(&boundaries);
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.boundaries = Some(boundaries);
            state.sessions = Some(timeline);
        }
        let stream = super::super::marker_descriptor::sealed_stream(1024, |output| {
            output
                .write_all(b"invalid")
                .map_err(|error| error.to_string())
        })
        .unwrap();
        session.supervisor_stream = Some(super::super::supervisor_stream::ReservedStream::new(
            stream,
            super::super::supervisor_stream::StreamPermit::acquire_for_test(),
        ));
        session.supervisor_stream_target = Some(super::super::ProcessIdentity {
            pid: 42,
            start_time_ticks: 100,
        });
        publish(&mut session, Some(2), &[]).unwrap();
        let observations = session.supervisor_temporal_observations.as_ref().unwrap();
        assert_eq!(observations[0]["status"], "unavailable");
        assert_eq!(observations[1]["status"], "unavailable");
        assert!(
            dir.join("landlock-supervisor-session-temporal.json")
                .is_dir()
        );
        assert!(dir.join("agent-turns.json").is_file());
        assert!(dir.join("operation-events.json").is_file());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_stream_without_valid_turns_is_explicitly_unavailable() {
        let dir = crate::fixture_namespace::allocate(
            &std::env::temp_dir(),
            "asb-supervisor-missing-turns-",
        )
        .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        let stream = super::super::marker_descriptor::sealed_snapshot(b"stream", 1024).unwrap();
        session.supervisor_stream = Some(super::super::supervisor_stream::ReservedStream::new(
            stream,
            super::super::supervisor_stream::StreamPermit::acquire_for_test(),
        ));
        publish(&mut session, None, &[]).unwrap();
        for observation in session.supervisor_temporal_observations.as_ref().unwrap() {
            assert_eq!(observation["status"], "unavailable");
        }
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn optional_semantic_markers_publish_only_after_turn_reconciliation() {
        use super::*;
        for consistent in [true, false] {
            let dir =
                crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-markers-publish-")
                    .unwrap();
            let mut session =
                super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
            let markers: SemanticMarkers = serde_json::from_value(serde_json::json!({
                "schema_version":1,"source":"pi-extension-lifecycle-v1","completed":true,
                "observed_sequences":4,"overflow":false,"anomaly_count":0,"active_tools":0,
                "markers":[{"sequence":1,"kind":"turn-start","turn":1},
                    {"sequence":2,"kind":"turn-end","turn":1},
                    {"sequence":3,"kind":"turn-start","turn":2},
                    {"sequence":4,"kind":"turn-end","turn":2}]
            }))
            .unwrap();
            let mut turns = boundaries();
            if !consistent {
                turns.turns[0].tool_calls = Some(1);
            }
            let state = session.state::<State>();
            {
                let mut state = state.borrow_mut();
                state.boundaries = Some(turns);
                state.semantic_markers = Some(markers);
            }
            publish(&mut session, Some(2), &[]).unwrap();
            let published: serde_json::Value = serde_json::from_slice(
                &std::fs::read(dir.join("agent-semantic-markers.json")).unwrap(),
            )
            .unwrap();
            if consistent {
                assert_eq!(published["completed"], true);
            } else {
                assert_eq!(published["status"], "unavailable");
            }
            assert!(dir.join("agent-turns.json").exists());
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn semantic_marker_timing_publishes_only_with_matching_clock_and_markers() {
        use super::*;
        let markers: SemanticMarkers = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"pi-extension-lifecycle-v1","completed":true,
            "observed_sequences":4,"overflow":false,"anomaly_count":0,"active_tools":0,
            "markers":[{"sequence":1,"kind":"turn-start","turn":1},
                {"sequence":2,"kind":"turn-end","turn":1},
                {"sequence":3,"kind":"turn-start","turn":2},
                {"sequence":4,"kind":"turn-end","turn":2}]
        }))
        .unwrap();
        let mut turns = boundaries();
        turns.kernel_monotonic_offset_seconds = Some(0);
        turns.kernel_monotonic_offset_nanos = Some(0);
        turns.kernel_monotonic_boot_domain = Some("b".repeat(64));
        let document = serde_json::json!({"schema_version":1,"source":"pi-extension-lifecycle-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),"session_scope":"primary-session-only",
            "timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven",
            "quality":"complete-callback-stream","timestamps":[9,19,21,29],"bindings":[],"binding_quality":"partial"});
        let timing: SemanticMarkerTiming = serde_json::from_value(document.clone()).unwrap();
        assert!(timing.valid(&markers, &turns, &[]));
        for change in ["schema", "clock", "scope", "length", "order", "unknown"] {
            let mut bad = document.clone();
            match change {
                "schema" => bad["schema_version"] = 2.into(),
                "clock" => bad["clock_domain"] = "c".repeat(64).into(),
                "scope" => bad["session_scope"] = "all-sessions".into(),
                "length" => bad["timestamps"] = serde_json::json!([9, 19]),
                "order" => bad["timestamps"] = serde_json::json!([9, 19, 18, 29]),
                _ => bad["unexpected"] = true.into(),
            }
            assert!(
                serde_json::from_value::<SemanticMarkerTiming>(bad)
                    .map_or(true, |timing| !timing.valid(&markers, &turns, &[])),
                "{change}"
            );
        }
        let mut partial = document;
        partial["quality"] = "incomplete".into();
        partial["timestamps"][1] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<SemanticMarkerTiming>(partial)
                .unwrap()
                .valid(&markers, &turns, &[])
        );
        let mut reordered = serde_json::json!({"schema_version":1,"source":"pi-extension-lifecycle-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,
            "kernel_monotonic_boot_domain":"b".repeat(64),"session_scope":"primary-session-only",
            "timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven",
            "quality":"incomplete","timestamps":[9,21,19,29],"bindings":[],"binding_quality":"partial"});
        assert!(
            serde_json::from_value::<SemanticMarkerTiming>(reordered.clone())
                .unwrap()
                .valid(&markers, &turns, &[])
        );
        reordered["quality"] = "complete-callback-stream".into();
        assert!(
            !serde_json::from_value::<SemanticMarkerTiming>(reordered)
                .unwrap()
                .valid(&markers, &turns, &[])
        );

        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-marker-timing-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        {
            let cell = session.state::<State>();
            let mut state = cell.borrow_mut();
            state.boundaries = Some(turns);
            state.semantic_markers = Some(markers);
            state.semantic_marker_timing = Some(timing);
        }
        publish(&mut session, Some(2), &[]).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("agent-semantic-marker-timing.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(actual["timestamps"], serde_json::json!([9, 19, 21, 29]));
        assert_eq!(actual["causal_ownership"], "unproven");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn delegated_callbacks_require_matching_session_clock_and_valid_bindings() {
        use super::*;
        let mut root = boundaries();
        root.kernel_monotonic_offset_seconds = Some(0);
        root.kernel_monotonic_offset_nanos = Some(0);
        root.kernel_monotonic_boot_domain = Some("b".repeat(64));
        let sessions: SessionTimeline = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"opencode-step-finish-v1","clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "sessions":[{"id":1,"parent":null,"completed":true,"turns":root.turns},
                {"id":2,"parent":1,"completed":true,"turns":[{"index":1,"start_ns":12,"end_ns":18}]}]
        })).unwrap();
        let value = serde_json::json!({"schema_version":1,"source":"opencode-plugin-child-callback-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"kernel_monotonic_offset_seconds":0,
            "kernel_monotonic_offset_nanos":0,"kernel_monotonic_boot_domain":"b".repeat(64),
            "timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven","quality":"observed",
            "observed_sequences":4,"overflow":false,"events":[
                {"sequence":1,"session":2,"turn":1,"kind":"turn-start","timestamp_ns":12},
                {"sequence":2,"session":2,"turn":1,"kind":"tool-start","operation":"child-tool-1","timestamp_ns":13},
                {"sequence":3,"session":2,"turn":1,"kind":"tool-end","operation":"child-tool-1","timestamp_ns":16},
                {"sequence":4,"session":2,"turn":1,"kind":"turn-end","timestamp_ns":18}],
            "bindings":[{"session":2,"turn":1,"operation":"child-tool-1","semantic_operation":"session-2-turn-1-tool-1"}]});
        let callbacks: DelegatedCallbacks = serde_json::from_value(value.clone()).unwrap();
        assert!(callbacks.valid(&root, &sessions));
        let mut timestamp_missing = value.clone();
        timestamp_missing["events"][1]["timestamp_ns"] = serde_json::Value::Null;
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(timestamp_missing.clone())
                .unwrap()
                .valid(&root, &sessions)
        );
        timestamp_missing["quality"] = "incomplete".into();
        assert!(
            serde_json::from_value::<DelegatedCallbacks>(timestamp_missing)
                .unwrap()
                .valid(&root, &sessions)
        );
        let mut overflow = value.clone();
        overflow["quality"] = "incomplete".into();
        overflow["overflow"] = true.into();
        assert!(
            serde_json::from_value::<DelegatedCallbacks>(overflow)
                .unwrap()
                .valid(&root, &sessions)
        );
        for duplicate_kind in ["reversed", "duplicate-start", "duplicate-end"] {
            let mut invalid = value.clone();
            invalid["quality"] = "incomplete".into();
            match duplicate_kind {
                "reversed" => {
                    invalid["events"][1]["kind"] = "tool-end".into();
                    invalid["events"][2]["kind"] = "tool-start".into();
                }
                "duplicate-start" => invalid["events"][2]["kind"] = "tool-start".into(),
                _ => invalid["events"][1]["kind"] = "tool-end".into(),
            }
            assert!(
                !serde_json::from_value::<DelegatedCallbacks>(invalid)
                    .unwrap()
                    .valid(&root, &sessions),
                "{duplicate_kind}"
            );
        }
        for case in [
            "unbound-reversed",
            "unbound-duplicate",
            "end-before-start",
            "reused-id",
        ] {
            let mut invalid = value.clone();
            invalid["quality"] = "incomplete".into();
            invalid["bindings"] = serde_json::json!([]);
            match case {
                "unbound-reversed" => {
                    invalid["events"][1]["kind"] = "tool-end".into();
                    invalid["events"][2]["kind"] = "tool-start".into();
                }
                "unbound-duplicate" => invalid["events"][2]["kind"] = "tool-start".into(),
                "end-before-start" => {
                    invalid["events"][0]["kind"] = "turn-end".into();
                    invalid["events"][3]["kind"] = "turn-start".into();
                }
                _ => {
                    let mut events = invalid["events"].as_array().unwrap().clone();
                    events.insert(
                        3,
                        serde_json::json!({"sequence":4,"session":2,"turn":1,
                        "kind":"tool-start","operation":"child-tool-1","timestamp_ns":17}),
                    );
                    events[4]["sequence"] = 5.into();
                    invalid["events"] = events.into();
                    invalid["observed_sequences"] = 5.into();
                }
            }
            assert!(
                !serde_json::from_value::<DelegatedCallbacks>(invalid)
                    .unwrap()
                    .valid(&root, &sessions),
                "{case}"
            );
        }
        let mut oversized_turn = value.clone();
        oversized_turn["quality"] = "incomplete".into();
        oversized_turn["events"][0]["turn"] = (u64::from(u32::MAX) + 2).into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(oversized_turn)
                .unwrap()
                .valid(&root, &sessions)
        );
        let mut missing = value.clone();
        missing["events"] = serde_json::json!([]);
        missing["bindings"] = serde_json::json!([]);
        missing["observed_sequences"] = 0.into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(missing)
                .unwrap()
                .valid(&root, &sessions)
        );
        let mut duplicate = value.clone();
        let mut duplicated = duplicate["events"].as_array().unwrap().clone();
        for mut event in duplicated.clone() {
            event["sequence"] = (duplicated.len() as u64 + 1).into();
            event["timestamp_ns"] = 18.into();
            duplicated.push(event);
        }
        duplicate["events"] = duplicated.into();
        duplicate["observed_sequences"] = 8.into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(duplicate)
                .unwrap()
                .valid(&root, &sessions)
        );
        let mut outside = value.clone();
        outside["events"][1]["timestamp_ns"] = 19.into();
        outside["events"][2]["timestamp_ns"] = 20.into();
        outside["events"][3]["timestamp_ns"] = 21.into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(outside)
                .unwrap()
                .valid(&root, &sessions)
        );
        for field in ["session", "clock", "binding", "unknown"] {
            let mut bad = value.clone();
            match field {
                "session" => bad["events"][1]["session"] = 3.into(),
                "clock" => bad["clock_domain"] = "c".repeat(64).into(),
                "binding" => {
                    bad["bindings"][0]["semantic_operation"] = "session-1-turn-1-tool-1".into()
                }
                _ => bad["unexpected"] = true.into(),
            }
            assert!(
                serde_json::from_value::<DelegatedCallbacks>(bad)
                    .map_or(true, |v| !v.valid(&root, &sessions)),
                "{field}"
            );
        }
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-child-callbacks-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        {
            let cell = session.state::<State>();
            let mut state = cell.borrow_mut();
            state.boundaries = Some(root);
            state.sessions = Some(sessions);
            state.delegated_callbacks = Some(callbacks);
        }
        publish(&mut session, Some(2), &[]).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("agent-delegated-callbacks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(actual["bindings"][0]["operation"], "child-tool-1");
        assert_eq!(actual["causal_ownership"], "unproven");
        assert!(publish(&mut session, Some(1), &[]).is_err());
        let unavailable: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("agent-delegated-callbacks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(unavailable["status"], "unavailable");
        {
            let cell = session.state::<State>();
            let mut state = cell.borrow_mut();
            state.boundaries.as_mut().unwrap().completed = false;
            state.sessions.as_mut().unwrap().sessions[0].completed = false;
        }
        std::fs::write(
            dir.join("agent-delegated-callbacks.json"),
            br#"{"quality":"observed"}"#,
        )
        .unwrap();
        assert!(publish(&mut session, Some(2), &[]).is_err());
        let unavailable: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("agent-delegated-callbacks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(unavailable["status"], "unavailable");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incomplete_delegated_active_turn_is_published_without_a_completed_turn() {
        use super::*;
        let mut root = boundaries();
        root.kernel_monotonic_offset_seconds = Some(0);
        root.kernel_monotonic_offset_nanos = Some(0);
        root.kernel_monotonic_boot_domain = Some("b".repeat(64));
        let sessions: SessionTimeline = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"opencode-step-finish-v1","clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "sessions":[{"id":1,"parent":null,"completed":true,"turns":root.turns},
                {"id":2,"parent":1,"completed":false,"turns":[]}]
        })).unwrap();
        let value = serde_json::json!({"schema_version":1,"source":"opencode-plugin-child-callback-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"kernel_monotonic_offset_seconds":0,
            "kernel_monotonic_offset_nanos":0,"kernel_monotonic_boot_domain":"b".repeat(64),
            "timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven","quality":"incomplete",
            "observed_sequences":2,"overflow":false,"events":[
                {"sequence":1,"session":2,"turn":1,"kind":"turn-start","timestamp_ns":12},
                {"sequence":2,"session":2,"turn":1,"kind":"tool-start","operation":"child-tool-1","timestamp_ns":13}],
            "bindings":[]});
        let callbacks: DelegatedCallbacks = serde_json::from_value(value.clone()).unwrap();
        assert!(callbacks.valid(&root, &sessions));
        let mut invalid_tool_end = value.clone();
        invalid_tool_end["events"][1]["kind"] = "tool-end".into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(invalid_tool_end)
                .unwrap()
                .valid(&root, &sessions)
        );
        let mut duplicate_tool_start = value.clone();
        let mut duplicate_event = duplicate_tool_start["events"][1].clone();
        duplicate_event["sequence"] = 3.into();
        duplicate_tool_start["events"]
            .as_array_mut()
            .unwrap()
            .push(duplicate_event);
        duplicate_tool_start["observed_sequences"] = 3.into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(duplicate_tool_start)
                .unwrap()
                .valid(&root, &sessions)
        );
        let mut invalid = value;
        invalid["events"][1]["turn"] = 2.into();
        assert!(
            !serde_json::from_value::<DelegatedCallbacks>(invalid)
                .unwrap()
                .valid(&root, &sessions)
        );
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-child-active-").unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        {
            let cell = session.state::<State>();
            let mut state = cell.borrow_mut();
            state.boundaries = Some(root);
            state.sessions = Some(sessions);
            state.delegated_callbacks = Some(callbacks);
        }
        publish(&mut session, Some(2), &[]).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("agent-delegated-callbacks.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(actual["quality"], "incomplete");
        assert_eq!(actual["events"].as_array().unwrap().len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incomplete_delegated_turns_follow_each_session_sequence_without_timestamps() {
        use super::*;
        let mut root = boundaries();
        root.kernel_monotonic_offset_seconds = Some(0);
        root.kernel_monotonic_offset_nanos = Some(0);
        root.kernel_monotonic_boot_domain = Some("b".repeat(64));
        let sessions: SessionTimeline = serde_json::from_value(serde_json::json!({
            "schema_version":1,"source":"opencode-step-finish-v1","clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "sessions":[{"id":1,"parent":null,"completed":true,"turns":root.turns},
                {"id":2,"parent":1,"completed":false,"turns":[{"index":1,"start_ns":12,"end_ns":15},{"index":2,"start_ns":16,"end_ns":19}]},
                {"id":3,"parent":1,"completed":false,"turns":[{"index":1,"start_ns":13,"end_ns":17}]}]
        })).unwrap();
        let mut value = serde_json::json!({"schema_version":1,"source":"opencode-plugin-child-callback-v1",
            "clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),"kernel_monotonic_offset_seconds":0,
            "kernel_monotonic_offset_nanos":0,"kernel_monotonic_boot_domain":"b".repeat(64),
            "timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven","quality":"incomplete",
            "observed_sequences":6,"overflow":false,"events":[
                {"sequence":1,"session":2,"turn":1,"kind":"turn-start","timestamp_ns":null},
                {"sequence":2,"session":3,"turn":1,"kind":"turn-start","timestamp_ns":null},
                {"sequence":3,"session":2,"turn":1,"kind":"turn-end","timestamp_ns":null},
                {"sequence":4,"session":2,"turn":2,"kind":"turn-start","timestamp_ns":null},
                {"sequence":5,"session":3,"turn":1,"kind":"turn-end","timestamp_ns":null},
                {"sequence":6,"session":2,"turn":2,"kind":"turn-end","timestamp_ns":null}],"bindings":[]});
        let valid = |value: &serde_json::Value| {
            serde_json::from_value::<DelegatedCallbacks>(value.clone())
                .unwrap()
                .valid(&root, &sessions)
        };
        assert!(valid(&value));
        value["events"][0]["turn"] = 2.into();
        value["events"][2]["turn"] = 2.into();
        value["events"][3]["turn"] = 1.into();
        value["events"][5]["turn"] = 1.into();
        assert!(!valid(&value));
        value["events"] = serde_json::json!([
            {"sequence":1,"session":2,"turn":2,"kind":"turn-start","timestamp_ns":null},
            {"sequence":2,"session":2,"turn":2,"kind":"turn-end","timestamp_ns":null}]);
        value["observed_sequences"] = 2.into();
        assert!(!valid(&value));
    }

    #[test]
    fn invalid_pi_operation_id_never_reaches_timing_publication() {
        use super::*;
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-private-marker-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        let mut turns = boundaries();
        turns.kernel_monotonic_offset_seconds = Some(0);
        turns.kernel_monotonic_offset_nanos = Some(0);
        turns.kernel_monotonic_boot_domain = Some("b".repeat(64));
        turns.turns[0].tool_calls = Some(1);
        let markers: SemanticMarkers = serde_json::from_value(serde_json::json!({"schema_version":1,
            "source":"pi-extension-lifecycle-v1","completed":true,"observed_sequences":6,"overflow":false,"anomaly_count":0,"active_tools":0,
            "markers":[{"sequence":1,"kind":"turn-start","turn":1},{"sequence":2,"kind":"tool-start","turn":1,"operation":"tool-1"},
              {"sequence":3,"kind":"tool-end","turn":1,"operation":"tool-1"},{"sequence":4,"kind":"turn-end","turn":1},
              {"sequence":5,"kind":"turn-start","turn":2},{"sequence":6,"kind":"turn-end","turn":2}]})).unwrap();
        let timing: SemanticMarkerTiming = serde_json::from_value(serde_json::json!({"schema_version":1,
            "source":"pi-extension-lifecycle-v1","clock":"CLOCK_MONOTONIC","clock_domain":"a".repeat(64),
            "kernel_monotonic_offset_seconds":0,"kernel_monotonic_offset_nanos":0,"kernel_monotonic_boot_domain":"b".repeat(64),
            "session_scope":"primary-session-only","timestamp_origin":"adapter-callback-observed","causal_ownership":"unproven",
            "quality":"complete-callback-stream","timestamps":[9,11,15,19,21,29],"binding_quality":"partial",
            "bindings":[{"marker_operation":"tool-1","semantic_operation":"private-secret-value","turn":1}]})).unwrap();
        let operation: SemanticOperation =
            serde_json::from_value(serde_json::json!({"id":"private-secret-value","turn":1,
            "parent":"turn-1","kind":"tool.call","source":"pi-extension-turn-end-v1"}))
            .unwrap();
        assert!(timing.valid(&markers, &turns, std::slice::from_ref(&operation)));
        {
            let state = session.state::<State>();
            let mut state = state.borrow_mut();
            state.boundaries = Some(turns);
            state.semantic_markers = Some(markers);
            state.semantic_marker_timing = Some(timing);
            state.operations = vec![operation];
        }
        assert!(publish(&mut session, Some(2), &[]).is_err());
        let output =
            std::fs::read_to_string(dir.join("agent-semantic-marker-timing.json")).unwrap();
        assert!(!output.contains("private-secret-value"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&output).unwrap()["status"],
            "unavailable"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_turn_boundaries_never_publish_completed_markers() {
        use super::*;
        for invalid_count in [true, false] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-markers-invalid-turns-",
            )
            .unwrap();
            let mut session =
                super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
            let markers: SemanticMarkers = serde_json::from_value(serde_json::json!({
                "schema_version":1,"source":"pi-extension-lifecycle-v1","completed":true,
                "observed_sequences":4,"overflow":false,"anomaly_count":0,"active_tools":0,
                "markers":[{"sequence":1,"kind":"turn-start","turn":1},
                    {"sequence":2,"kind":"turn-end","turn":1},
                    {"sequence":3,"kind":"turn-start","turn":2},
                    {"sequence":4,"kind":"turn-end","turn":2}]
            }))
            .unwrap();
            let mut turns = boundaries();
            if !invalid_count {
                turns.turns[1].start_ns = turns.turns[0].start_ns;
            }
            let state = session.state::<State>();
            {
                let mut state = state.borrow_mut();
                state.boundaries = Some(turns);
                state.semantic_markers = Some(markers);
            }
            assert!(publish(&mut session, Some(if invalid_count { 3 } else { 2 }), &[]).is_err());
            let published: serde_json::Value = serde_json::from_slice(
                &std::fs::read(dir.join("agent-semantic-markers.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(published["status"], "unavailable");
            assert!(published.get("completed").is_none());
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn missing_semantic_markers_are_explicitly_unavailable() {
        use super::*;
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-markers-missing-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        publish(&mut session, None, &[]).unwrap();
        let value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("agent-semantic-markers.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(value["status"], "unavailable");
        assert!(value.get("completed").is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn semantic_marker_validation_rejects_forged_complete_lifecycles() {
        use super::*;
        let value = serde_json::json!({"schema_version":1,"source":"pi-extension-lifecycle-v1",
        "completed":true,"observed_sequences":6,"overflow":false,"anomaly_count":0,"active_tools":0,
        "markers":[
            {"sequence":1,"kind":"turn-start","turn":1},
            {"sequence":2,"kind":"tool-start","turn":1,"operation":"tool-1"},
            {"sequence":3,"kind":"tool-end","turn":1,"operation":"tool-1"},
            {"sequence":4,"kind":"turn-end","turn":1},
            {"sequence":5,"kind":"turn-start","turn":2},
            {"sequence":6,"kind":"turn-end","turn":2}
        ]});
        let parse = |value: &serde_json::Value| {
            serde_json::from_value::<SemanticMarkers>(value.clone()).unwrap()
        };
        let valid = parse(&value);
        assert!(valid.valid());
        assert_eq!(valid.completed_turn_count(), Some(2));
        let mut opencode = value.clone();
        opencode["source"] = "opencode-plugin-lifecycle-v1".into();
        assert!(parse(&opencode).valid());
        assert_eq!(parse(&opencode).completed_turn_count(), None);
        opencode["completed"] = false.into();
        assert!(parse(&opencode).valid()); // terminal session observation may be missing
        opencode["source"] = "unknown-source".into();
        assert!(!parse(&opencode).valid());
        let mut turns = boundaries();
        turns.turns[0].tool_calls = Some(1);
        turns.turns[1].tool_calls = Some(0);
        assert!(valid.reconciles(&turns));
        turns.turns[0].tool_calls = Some(2);
        assert!(!valid.reconciles(&turns));
        turns.turns.pop();
        assert!(!valid.reconciles(&turns));
        for mutation in 0..6 {
            let mut bad = value.clone();
            match mutation {
                0 => bad["markers"][1]["kind"] = "tool-end".into(),
                1 => bad["markers"][2]["operation"] = "tool-2".into(),
                2 => bad["markers"][2]["sequence"] = 2.into(),
                3 => bad["markers"][4]["turn"] = 1.into(),
                4 => bad["anomaly_count"] = 1.into(),
                5 => bad["markers"][1]["operation"] = "private-call".into(),
                _ => unreachable!(),
            }
            let bad = parse(&bad);
            assert!(!bad.valid(), "mutation {mutation}");
            assert_eq!(bad.completed_turn_count(), None);
        }
        let incomplete = serde_json::json!({"schema_version":1,"source":"pi-extension-lifecycle-v1",
            "completed":false,"observed_sequences":1,"overflow":false,"anomaly_count":0,
            "active_tools":0,"markers":[{"sequence":1,"kind":"turn-start","turn":1}]});
        let incomplete = parse(&incomplete);
        assert!(incomplete.valid());
        assert_eq!(incomplete.completed_turn_count(), None);
        let mut bad = value.clone();
        bad["unexpected"] = true.into();
        assert!(serde_json::from_value::<SemanticMarkers>(bad).is_err());
    }

    #[test]
    fn empty_turn_observations_keep_unattributed_interval_counts() {
        assert_eq!(super::unattributed_interval_count(false, 3, 0), Some(3));
        assert_eq!(super::unattributed_interval_count(false, 3, 2), Some(1));
        assert_eq!(super::unattributed_interval_count(true, 3, 0), None);
    }
    use super::*;

    #[derive(Default)]
    struct AttributionFailure(bool);
    struct FailingEventAdapter;
    impl crate::collectors::CollectorAdapter for FailingEventAdapter {
        fn id(&self) -> &'static str {
            "failing-event-fixture"
        }
        fn turn_events(&self, session: &mut super::super::Session, _: &Boundaries) -> Vec<Event> {
            session.state::<AttributionFailure>().borrow_mut().0 = true;
            Vec::new()
        }
        fn validate_turn_artifacts(
            &self,
            session: &mut super::super::Session,
        ) -> Result<(), String> {
            if session.state::<AttributionFailure>().borrow().0 {
                Err("specific event conversion failure".into())
            } else {
                Ok(())
            }
        }
    }
    static FAILING_EVENT_ADAPTER: FailingEventAdapter = FailingEventAdapter;

    struct OrderedEventAdapter(&'static str, u64);
    impl crate::collectors::CollectorAdapter for OrderedEventAdapter {
        fn id(&self) -> &'static str {
            self.0
        }
        fn turn_source(&self, _: &mut super::super::Session) -> Source {
            Source {
                scope: "fixture".into(),
                source: self.0.into(),
                clock_domain: Some("a".repeat(64)),
                events_observed: Some(1),
                ..Default::default()
            }
        }
        fn turn_events(&self, _: &mut super::super::Session, _: &Boundaries) -> Vec<Event> {
            vec![Event {
                id: self.1,
                turn: 1,
                start_ns: 11,
                end_ns: 12,
                name: "fixture".into(),
                fields: Default::default(),
            }]
        }
    }
    static Z_ORDERED_EVENT: OrderedEventAdapter = OrderedEventAdapter("z-fixture", 1);
    static A_ORDERED_EVENT: OrderedEventAdapter = OrderedEventAdapter("a-fixture", 1);

    struct ManyEventsAdapter;
    impl crate::collectors::CollectorAdapter for ManyEventsAdapter {
        fn id(&self) -> &'static str {
            "many-events-fixture"
        }
        fn turn_source(&self, _: &mut super::super::Session) -> Source {
            Source {
                scope: "fixture".into(),
                source: self.id().into(),
                clock_domain: Some("a".repeat(64)),
                events_observed: Some(45_000),
                ..Default::default()
            }
        }
        fn turn_events(&self, _: &mut super::super::Session, _: &Boundaries) -> Vec<Event> {
            (1..=45_000)
                .map(|id| Event {
                    id,
                    turn: 1,
                    start_ns: 11,
                    end_ns: 12,
                    name: "fixture".into(),
                    fields: Default::default(),
                })
                .collect()
        }
    }
    static MANY_EVENTS_ADAPTER: ManyEventsAdapter = ManyEventsAdapter;

    #[test]
    fn oversized_optional_operations_preserve_turn_measurements_and_complete_report() {
        let root =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-oversized-operations-")
                .unwrap();
        let dir = root.join("sweep-results/000-0/measurements");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(root.join("sweep.toml"), "configs=['0.toml']\n").unwrap();
        std::fs::write(
            root.join("0.toml"),
            "agent='fixture'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("run.json"),
            br#"{"status":"completed","elapsed_ms":10}"#,
        )
        .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.adapters = vec![&MANY_EVENTS_ADAPTER];
        session.state::<State>().borrow_mut().boundaries = Some(boundaries());
        publish(&mut session, Some(2), &[]).unwrap();
        let operations: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("operation-events.json")).unwrap())
                .unwrap();
        assert_eq!(operations["status"], "unavailable");
        assert!(
            operations["reason"]
                .as_str()
                .unwrap()
                .contains("byte limit")
        );
        let turns: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("turn-measurements.json")).unwrap())
                .unwrap();
        assert_eq!(
            turns["collectors"]["many-events-fixture"]["events"]
                .as_array()
                .unwrap()
                .len(),
            45_000
        );
        crate::compare::run(root.join("sweep.toml").to_str().unwrap(), &mut Vec::new()).unwrap();
        assert!(
            root.join("results/sweep-comparison/agent-turn-report.html")
                .exists()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn publisher_preserves_reverse_alphabetical_nonempty_collector_order() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-turn-order-").unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.adapters = vec![&Z_ORDERED_EVENT, &A_ORDERED_EVENT];
        session.state::<State>().borrow_mut().boundaries = Some(boundaries());
        publish(&mut session, Some(2), &[]).unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("turn-measurements.json")).unwrap())
                .unwrap();
        let operations: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("operation-events.json")).unwrap())
                .unwrap();
        assert_eq!(
            operations["observed_collector_order"],
            serde_json::json!(["z-fixture", "a-fixture"])
        );
        assert_eq!(
            document["collectors"]["z-fixture"]["events"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            document["collectors"]["a-fixture"]["events"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(operations["observed_operations"][0]["id"], "observed-1");
        assert_eq!(operations["observed_operations"][1]["id"], "observed-2");
        assert_eq!(
            operations["observed_operations"][0]["source"],
            serde_json::json!({"collector":"z-fixture","event_id":1})
        );
        assert_eq!(
            operations["observed_operations"][1]["source"],
            serde_json::json!({"collector":"a-fixture","event_id":1})
        );
        assert!(validate_observed_sources(&dir, &operations, &document).unwrap());
        for field in ["collector", "event_id"] {
            let mut bad = operations.clone();
            bad["observed_operations"][0]["source"][field] = serde_json::json!(0);
            assert!(validate_observed_sources(&dir, &bad, &document).is_err());
        }
        let mut missing = operations.clone();
        missing["observed_operations"][0]
            .as_object_mut()
            .unwrap()
            .remove("source");
        assert!(validate_observed_sources(&dir, &missing, &document).is_err());
        let mut bad_version = operations.clone();
        bad_version["observed_source_version"] = serde_json::json!(2);
        assert!(validate_observed_sources(&dir, &bad_version, &document).is_err());
        let mut duplicate = document.clone();
        let extra = duplicate["collectors"]["a-fixture"]["events"][0].clone();
        duplicate["collectors"]["a-fixture"]["events"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        let mut duplicate_ops = operations.clone();
        let mut extra = duplicate_ops["observed_operations"][1].clone();
        extra["id"] = serde_json::json!("observed-3");
        duplicate_ops["observed_operations"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        assert!(validate_observed_sources(&dir, &duplicate_ops, &duplicate).is_err());
        let mut legacy = operations.clone();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("observed_source_version");
        for operation in legacy["observed_operations"].as_array_mut().unwrap() {
            operation.as_object_mut().unwrap().remove("source");
        }
        assert!(!validate_observed_sources(&dir, &legacy, &document).unwrap());
        assert!(
            validate_observed_sources(&dir, &operations, &serde_json::json!({"collectors":{}}))
                .is_err()
        );
    }

    #[test]
    fn publisher_does_not_promote_pi_envelope_for_unavailable_isolated_phase() {
        use crate::collectors::LifecycleEvent;
        for failed in [false, true] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-isolated-pi-publication-",
            )
            .unwrap();
            let mut session =
                super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
            session.mark_isolated_post_resume();
            if failed {
                session.event(LifecycleEvent::AgentExecuteBegin).unwrap();
                session.event(LifecycleEvent::AgentWaitFailed).unwrap();
            }
            let mut turns = boundaries();
            turns.edge_attribution_envelope = Some(EdgeAttributionEnvelope {
                source: "pi-extension-active-phase-v1".into(),
                start_ns: 5,
                end_ns: 35,
            });
            session.state::<State>().borrow_mut().boundaries = Some(turns);
            let execution = session.execution_window_document();
            assert_eq!(execution["status"], "unavailable");
            assert_eq!(execution["scope"], "controller-post-resume-observation-v1");
            publish(&mut session, Some(2), &[]).unwrap();
            let published: serde_json::Value =
                serde_json::from_slice(&std::fs::read(dir.join("turn-measurements.json")).unwrap())
                    .unwrap();
            assert_eq!(
                published["adapter_edge_attribution_envelope"]["source"],
                "pi-extension-active-phase-v1"
            );
            assert!(published["controller_execution_envelope"].is_null());
            assert!(published["attribution_edge_envelope"].is_null());
            assert_eq!(published["phase_enriched_turns"][0]["start_ns"], 10);
            assert_eq!(published["phase_enriched_turns"][1]["end_ns"], 30);
            drop(session);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn observed_sources_accept_empty_collectors_without_inventing_events() {
        let operations = serde_json::json!({"observed_source_version":1,"observed_collector_order":["empty"],"observed_operations":[],"observed_operation_pages":null});
        let turns =
            serde_json::json!({"collectors":{"empty":{"status":"unavailable","events":[]}}});
        assert!(validate_observed_sources(std::path::Path::new("."), &operations, &turns).unwrap());
        let empty = serde_json::json!({"observed_source_version":1,"observed_collector_order":[],"observed_operations":[],"observed_operation_pages":null});
        assert!(
            validate_observed_sources(
                std::path::Path::new("."),
                &empty,
                &serde_json::json!({"collectors":{}})
            )
            .unwrap()
        );
    }

    #[test]
    fn publisher_links_unique_proxy_ids_and_strips_join_secrets() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-proxy-turn-publish-")
                .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        let key = [42; 32];
        let mut raw = boundaries();
        raw.turns[0].tool_calls = Some(2);
        let operation = |id: &str, kind: &str, parent: Option<&str>, digest| SemanticOperation {
            id: id.into(),
            turn: 1,
            parent: parent.map(str::to_owned),
            kind: kind.into(),
            source: PI_OPERATION_SOURCE.into(),
            proxy_call_id_sha256: digest,
            native_call_id_sha256: None,
        };
        let mut operations = vec![
            operation("turn-1", "agent.turn", None, None),
            operation("turn-1-model", "model.response", Some("turn-1"), None),
            operation(
                "turn-1-tool-1",
                "process.execute",
                Some("turn-1"),
                Some(proxy_call_hmac(&key, b"private-call-alpha")),
            ),
            operation(
                "turn-1-tool-2",
                "process.execute",
                Some("turn-1"),
                Some(proxy_call_hmac(&key, b"private-call-beta")),
            ),
        ];
        operations.extend([
            SemanticOperation {
                id: "turn-2".into(),
                turn: 2,
                parent: None,
                kind: "agent.turn".into(),
                source: PI_OPERATION_SOURCE.into(),
                proxy_call_id_sha256: None,
                native_call_id_sha256: None,
            },
            SemanticOperation {
                id: "turn-2-model".into(),
                turn: 2,
                parent: Some("turn-2".into()),
                kind: "model.response".into(),
                source: PI_OPERATION_SOURCE.into(),
                proxy_call_id_sha256: None,
                native_call_id_sha256: None,
            },
        ]);
        let state = session.state::<State>();
        {
            let mut state = state.borrow_mut();
            state.boundaries = Some(raw);
            state.operations = operations;
            state.proxy_call_key = Some(key);
        }
        let call = |id: Option<&str>| crate::proxy::tool_calls::ToolCall {
            ordinal: 1,
            source: "llmtape.provider_response",
            kind: "tool_call".into(),
            name: None,
            id: id.map(str::to_owned),
            arguments_present: false,
            response_observed_unix_ms: None,
            execution_duration_ms: None,
            classes: vec![],
        };
        publish(
            &mut session,
            Some(2),
            &[
                call(Some("private-call-alpha")),
                call(Some("private-call-beta")),
                call(Some("private-call-beta")),
                call(None),
            ],
        )
        .unwrap();
        let bytes = std::fs::read(dir.join("operation-events.json")).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            document["assigned_proxy_observations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(document["assigned_proxy_observations"][0]["turn"], 1);
        assert_eq!(
            document["unassigned_proxy_observations"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            document["proxy_join_diagnostics"],
            serde_json::json!({
                "schema_version":1,"key_available":true,"semantic_tool_operations":2,
                "semantic_with_join_digest":2,"semantic_duplicate_digest_operations":0,
                "provider_observations":4,"provider_ids_eligible":3,
                "provider_duplicate_id_observations":2,"assigned":1
            })
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("proxy_call_id_sha256"));
        assert!(!text.contains(&proxy_call_hmac(&key, b"private-call-alpha")));
        assert!(!text.contains(&"2a".repeat(32)));
        assert!(!text.contains("private-call-alpha"));
        assert!(!text.contains("private-call-beta"));
    }

    #[test]
    fn replay_receipt_guest_json_to_published_operation_document_is_private() {
        use crate::agents::auxiliary::{ReplayExchange, ReplayObservation};
        for (agent, source) in [
            ("pi", PI_OPERATION_SOURCE),
            ("opencode", OPENCODE_OPERATION_SOURCE),
        ] {
            let dir = crate::fixture_namespace::allocate(
                &std::env::temp_dir(),
                "asb-replay-identity-publish-",
            )
            .unwrap();
            let mut session =
                super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
            let key = [42; 32];
            let call_id = "private-replay-call";
            let digest = proxy_call_hmac(&key, call_id.as_bytes());
            let receipt = ReplayObservation {
                schema_version: 2,
                agent: agent.into(),
                completed_exchanges: 1,
                overflow: false,
                entries: vec![ReplayExchange {
                    ordinal: 0,
                    digest: Some(digest.clone()),
                    snapshot_sequence: Some(2),
                }],
            };
            #[derive(serde::Deserialize)]
            struct GuestEnvelope {
                #[serde(
                    default,
                    deserialize_with = "crate::agents::driver::optional_replay_observation"
                )]
                replay_observation: Option<NativeReplayIdentity>,
            }
            let semantic = vec![SemanticOperation {
                id: "turn-1-tool-1".into(),
                turn: 1,
                parent: Some("turn-1".into()),
                kind: "tool.call".into(),
                source: source.into(),
                proxy_call_id_sha256: Some(digest.clone()),
                native_call_id_sha256: Some(digest.clone()),
            }];
            let identity = correlate_native_replay_operations(&semantic, &receipt, true);
            let guest: GuestEnvelope = serde_json::from_slice(
                &serde_json::to_vec(&serde_json::json!({"replay_observation":identity})).unwrap(),
            )
            .unwrap();
            {
                let state = session.state::<State>();
                let mut state = state.borrow_mut();
                let mut raw = boundaries();
                raw.turns[0].tool_calls = Some(1);
                raw.turns[1].tool_calls = Some(0);
                state.boundaries = Some(raw);
                state.operations = vec![
                    SemanticOperation {
                        id: "turn-1".into(),
                        turn: 1,
                        parent: None,
                        kind: "agent.turn".into(),
                        source: source.into(),
                        proxy_call_id_sha256: None,
                        native_call_id_sha256: None,
                    },
                    SemanticOperation {
                        id: "turn-1-model".into(),
                        turn: 1,
                        parent: Some("turn-1".into()),
                        kind: "model.response".into(),
                        source: source.into(),
                        proxy_call_id_sha256: None,
                        native_call_id_sha256: None,
                    },
                    SemanticOperation {
                        id: "turn-1-tool-1".into(),
                        turn: 1,
                        parent: Some("turn-1".into()),
                        kind: "tool.call".into(),
                        source: source.into(),
                        proxy_call_id_sha256: Some(digest.clone()),
                        native_call_id_sha256: Some(digest.clone()),
                    },
                    SemanticOperation {
                        id: "turn-2".into(),
                        turn: 2,
                        parent: None,
                        kind: "agent.turn".into(),
                        source: source.into(),
                        proxy_call_id_sha256: None,
                        native_call_id_sha256: None,
                    },
                    SemanticOperation {
                        id: "turn-2-model".into(),
                        turn: 2,
                        parent: Some("turn-2".into()),
                        kind: "model.response".into(),
                        source: source.into(),
                        proxy_call_id_sha256: None,
                        native_call_id_sha256: None,
                    },
                ];
                state.proxy_call_key = Some(key);
                state.replay_observation = guest.replay_observation;
                state.replay_attempt = Some("asb-00000000000000010000000000000002".into());
            }
            publish(&mut session, Some(2), &[]).unwrap();
            let text = std::fs::read_to_string(dir.join("operation-events.json")).unwrap();
            let output: serde_json::Value = serde_json::from_str(&text).unwrap();
            let identity = validate_native_replay_identity_pages(&dir, &output)
                .unwrap()
                .unwrap();
            assert_eq!(
                output["native_replay_observation_pages"]["pages"][0]["count"],
                1
            );
            assert_eq!(
                identity["assigned"][0]["broker_observed_snapshot_sequence"],
                2
            );
            let attempt = "asb-00000000000000010000000000000002";
            assert_eq!(
                output["native_replay_controller_attempt_v1"]["attempt_id"],
                attempt
            );
            let observation = serde_json::json!({"schema_version":2,"scope":"live-attach-unqualified",
                "controller_attempt":attempt,"settlement_status":"settled-unqualified",
                "target":{"pid":42,"start_time_ticks":100},"collectors":{
                  "apparmor":{"status":"observed","quality":"unqualified-live-attach","hook_quality":"unqualified-live-attach",
                    "markers":[
                      {"sequence":1,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":1,"generation":10,"leader_generation":10,"monotonic_ns":100,"pid":42,"tid":42},
                      {"sequence":3,"attempt_hi":1,"attempt_lo":2,"ordinal":0,"operation":2,"phase":2,"generation":10,"leader_generation":10,"monotonic_ns":200,"pid":42,"tid":42}],
                    "events":[{"sequence":2,"pid":42,"tid":42,"generation":10,"leader_generation":10,"hook_id":7,"entry_ns":120,"exit_ns":130}]},
                  "landlock":{"status":"unavailable"}}});
            let mut run = serde_json::json!({"supervisor_observation":observation,"native_replay_consumed":true,
                "replay_selection":{"tools":"native-snapshot"},"task":{"attempt_id":attempt}});
            let report = crate::compare::test_supervisor_run_report(&dir, &run).unwrap();
            let html = crate::compare::test_native_replay_turn_html(&dir, &run).unwrap();
            assert!(html.contains("Native replay call identity correspondences: 1 linked"));
            assert_eq!(
                report["collectors"]["apparmor"]["assigned"],
                serde_json::json!([{"turn":1,"hook_id":7,"count":1}])
            );
            let next_attempt = "asb-00000000000000010000000000000003";
            run["task"]["attempt_id"] = next_attempt.into();
            run["supervisor_observation"]["controller_attempt"] = next_attempt.into();
            for marker in run["supervisor_observation"]["collectors"]["apparmor"]["markers"]
                .as_array_mut()
                .unwrap()
            {
                marker["attempt_lo"] = 3.into();
            }
            session
                .state::<State>()
                .borrow_mut()
                .boundaries
                .as_mut()
                .unwrap()
                .completed = false;
            assert!(publish(&mut session, Some(2), &[]).is_err());
            let stale = crate::compare::test_supervisor_run_report(&dir, &run).unwrap();
            let html = crate::compare::test_native_replay_turn_html(&dir, &run).unwrap();
            assert!(!html.contains("Native replay call identity correspondences: 1 linked"));
            assert_eq!(
                stale["collectors"]["apparmor"]["assigned"],
                serde_json::json!([])
            );
            {
                let state = session.state::<State>();
                let mut state = state.borrow_mut();
                state.boundaries.as_mut().unwrap().completed = true;
                state.replay_attempt = Some(next_attempt.into());
            }
            publish(&mut session, Some(2), &[]).unwrap();
            let retry = crate::compare::test_supervisor_run_report(&dir, &run).unwrap();
            let html = crate::compare::test_native_replay_turn_html(&dir, &run).unwrap();
            assert!(html.contains("Native replay call identity correspondences: 1 linked"));
            let mut missing = run.clone();
            missing["task"]
                .as_object_mut()
                .unwrap()
                .remove("attempt_id");
            let html = crate::compare::test_native_replay_turn_html(&dir, &missing).unwrap();
            assert!(!html.contains("Native replay call identity correspondences: 1 linked"));
            assert_eq!(
                retry["collectors"]["apparmor"]["assigned"],
                serde_json::json!([{"turn":1,"hook_id":7,"count":1}])
            );
            assert!(!text.contains(call_id));
            assert!(!text.contains(&digest));
            assert!(!text.contains(&"2a".repeat(32)));
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn pi_join_diagnostics_count_missing_and_duplicate_inputs_without_identity_data() {
        let key = [7; 32];
        let operation = |digest| SemanticOperation {
            id: "turn-1-tool-1".into(),
            turn: 1,
            parent: Some("turn-1".into()),
            kind: "tool.call".into(),
            source: PI_OPERATION_SOURCE.into(),
            proxy_call_id_sha256: digest,
            native_call_id_sha256: None,
        };
        let digest = proxy_call_hmac(&key, b"private-semantic-identity");
        let semantic = vec![
            operation(Some(digest.clone())),
            operation(Some(digest)),
            operation(None),
        ];
        let call = |id: Option<&str>| crate::proxy::tool_calls::ToolCall {
            ordinal: 1,
            source: "fixture",
            kind: "tool_call".into(),
            name: None,
            id: id.map(str::to_owned),
            arguments_present: false,
            response_observed_unix_ms: None,
            execution_duration_ms: None,
            classes: vec![],
        };
        let calls = [
            call(Some("private-provider-identity")),
            call(Some("private-provider-identity")),
            call(None),
            call(Some("")),
        ];
        let value =
            serde_json::to_value(proxy_join_diagnostics(&semantic, &calls, false, 0)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"schema_version":1,"key_available":false,
            "semantic_tool_operations":3,"semantic_with_join_digest":2,"semantic_duplicate_digest_operations":2,
            "provider_observations":4,"provider_ids_eligible":2,"provider_duplicate_id_observations":2,"assigned":0})
        );
        let text = value.to_string();
        assert!(!text.contains("private-semantic-identity"));
        assert!(!text.contains("private-provider-identity"));
        assert!(!text.contains(&proxy_call_hmac(&key, b"private-semantic-identity")));
    }

    fn boundaries() -> Boundaries {
        Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: "a".repeat(64),
            kernel_monotonic_offset_seconds: None,
            kernel_monotonic_offset_nanos: None,
            kernel_monotonic_boot_domain: None,
            edge_attribution_envelope: None,
            completed: true,
            turn_end_events: 2,
            total_turns: 2,
            turns: vec![
                Turn {
                    index: 1,
                    start_ns: 10,
                    end_ns: 20,
                    ..Default::default()
                },
                Turn {
                    index: 2,
                    start_ns: 20,
                    end_ns: 30,
                    ..Default::default()
                },
            ],
        }
    }

    #[test]
    fn session_timeline_accepts_overlapping_sessions_but_rejects_bad_graphs() {
        let root = boundaries();
        let mut graph = SessionTimeline {
            schema_version: 1,
            source: OPENCODE_OPERATION_SOURCE.into(),
            clock: root.clock.clone(),
            clock_domain: root.clock_domain.clone(),
            publication: None,
            sessions: vec![
                ObservedSession {
                    id: 1,
                    parent: None,
                    completed: true,
                    turns: root.turns.clone(),
                },
                ObservedSession {
                    id: 2,
                    parent: Some(1),
                    completed: false,
                    turns: vec![Turn {
                        index: 1,
                        start_ns: 15,
                        end_ns: 25,
                        tool_calls: None,
                    }],
                },
            ],
        };
        assert!(graph.validate(&root).is_ok());
        let mut incomplete =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        incomplete.observe(Some(11), Some(12));
        let uncertain = incomplete.document("fixture");
        assert_eq!(uncertain["incomplete_sessions"], true);
        assert_eq!(uncertain["incomplete_session_uncertain"], 1);
        assert_eq!(uncertain["by_session_turn"], serde_json::json!([]));
        graph.sessions[1].completed = true;
        let mut counter =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        counter.observe(Some(11), Some(12));
        counter.observe(Some(16), Some(17));
        counter.observe(Some(9), Some(10));
        counter.observe(Some(31), Some(32));
        counter.observe(None, Some(32));
        let document = counter.document("fixture");
        assert_eq!(document["observed"], 5);
        assert_eq!(
            document["by_session_turn"],
            serde_json::json!([{"session":1,"turn":1,"events":1,"hooks":[]}])
        );
        assert_eq!(document["overlapping_windows"], 1);
        assert_eq!(document["boundary"], 1);
        assert_eq!(document["outside_observed_windows"], 1);
        assert_eq!(document["invalid_clock_or_interval"], 1);
        graph.sessions[1].completed = false;
        graph.sessions[1].parent = Some(2);
        assert!(graph.validate(&root).is_err());
        graph.sessions[1].parent = Some(1);
        graph.sessions[1].turns.push(Turn {
            index: 2,
            start_ns: 20,
            end_ns: 30,
            tool_calls: None,
        });
        assert!(graph.validate(&root).is_err());
        graph.sessions[1].turns.pop();
        graph.sessions[0].turns[0].end_ns = 19;
        assert!(graph.validate(&root).is_err());
        graph.sessions[0].turns = root.turns.clone();
        graph.clock_domain = "b".repeat(64);
        assert!(graph.validate(&root).is_err());
        assert!(
            serde_json::from_value::<SessionTimeline>(serde_json::json!({
                "schema_version":1,"source":OPENCODE_OPERATION_SOURCE,
                "clock":root.clock,"clock_domain":root.clock_domain,"sessions":[],"unknown":true
            }))
            .is_err()
        );
    }

    #[test]
    fn security_session_counter_rejects_invalid_timeline_and_keeps_distinct_turns() {
        let root = boundaries();
        let mut graph = SessionTimeline::pi_root(&root);
        let mut counter =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        counter.observe(Some(11), Some(12));
        counter.observe(Some(21), Some(22));
        counter.observe(Some(20), Some(21));
        let output = counter.document("landlock");
        assert_eq!(output["observed"], 3);
        assert_eq!(
            output["by_session_turn"],
            serde_json::json!([
                {"session":1,"turn":1,"events":1,"hooks":[]},
                {"session":1,"turn":2,"events":1,"hooks":[]}
            ])
        );
        assert_eq!(output["overlapping_windows"], 1);
        graph.clock_domain = "b".repeat(64);
        assert!(super::super::turn_attribution::SessionCounter::new(&root, &graph).is_err());
    }

    #[test]
    fn optional_session_summary_read_failure_does_not_fail_turn_publication() {
        use crate::collectors::CollectorAdapter;
        struct FailingOptional;
        impl CollectorAdapter for FailingOptional {
            fn id(&self) -> &'static str {
                "apparmor"
            }
            fn session_temporal_job(
                &self,
                _: &mut super::super::Session,
                _: &Boundaries,
                _: Option<&SessionTimeline>,
                _: &str,
                _: Option<&super::super::callback_windows::Projection>,
                _: Option<&EdgeAttributionEnvelope>,
            ) -> Result<Option<crate::collectors::SessionTemporalJob>, String> {
                Ok(Some(Box::new(|| {
                    Err("simulated optional read failure".into())
                })))
            }
        }
        static ADAPTER: FailingOptional = FailingOptional;
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-optional-turn-")
            .unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.set_test_adapters(vec![&ADAPTER]);
        session.state::<State>().borrow_mut().boundaries = Some(boundaries());
        publish(&mut session, Some(2), &[]).unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("turn-measurements.json")).unwrap())
                .unwrap();
        assert!(document["session_temporal_publication"].as_str().is_some());
        assert_eq!(
            session.agent_temporal_observations["apparmor"]["status"],
            "unavailable"
        );
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_agent_summary_cannot_write_after_turn_publication() {
        if std::env::var_os("ASB_TEST_STALLED_AGENT_PUBLICATION").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "measurements::turns::tests::stalled_agent_summary_cannot_write_after_turn_publication"])
                .env("ASB_TEST_STALLED_AGENT_PUBLICATION", "1").status().unwrap();
            assert!(status.success());
            return;
        }
        use crate::collectors::CollectorAdapter;
        static RELEASED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        struct Slow;
        impl CollectorAdapter for Slow {
            fn id(&self) -> &'static str {
                "apparmor"
            }
            fn session_temporal_job(
                &self,
                _: &mut super::super::Session,
                _: &Boundaries,
                _: Option<&SessionTimeline>,
                _: &str,
                _: Option<&super::super::callback_windows::Projection>,
                _: Option<&EdgeAttributionEnvelope>,
            ) -> Result<Option<crate::collectors::SessionTemporalJob>, String> {
                Ok(Some(Box::new(|| {
                    while !RELEASED.load(std::sync::atomic::Ordering::Acquire) {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Ok(serde_json::json!({"status":"late"}))
                })))
            }
        }
        static ADAPTER: Slow = Slow;
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-stalled-turn-").unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.set_test_adapters(vec![&ADAPTER]);
        session.state::<State>().borrow_mut().boundaries = Some(boundaries());
        publish(&mut session, Some(2), &[]).unwrap();
        assert_eq!(
            session.agent_temporal_observations["apparmor"]["status"],
            "unavailable"
        );
        let output = std::fs::read(dir.join("turn-measurements.json")).unwrap();
        let owner = std::sync::Arc::downgrade(&session._directory_owner);
        drop(session);
        assert!(
            owner.upgrade().is_some(),
            "stalled reader must retain output ownership"
        );
        RELEASED.store(true, std::sync::atomic::Ordering::Release);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while owner.upgrade().is_some() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            owner.upgrade().is_none(),
            "reader must release output ownership"
        );
        assert_eq!(
            std::fs::read(dir.join("turn-measurements.json")).unwrap(),
            output
        );
        assert!(!dir.join("apparmor-session-temporal.json").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn session_summary_uses_current_timeline_without_writing_optional_files() {
        use crate::collectors::CollectorAdapter;
        struct SummaryAdapter;
        impl CollectorAdapter for SummaryAdapter {
            fn id(&self) -> &'static str {
                "apparmor"
            }
            fn session_temporal_job(
                &self,
                _: &mut super::super::Session,
                _: &Boundaries,
                sessions: Option<&SessionTimeline>,
                publication: &str,
                _: Option<&super::super::callback_windows::Projection>,
                _: Option<&EdgeAttributionEnvelope>,
            ) -> Result<Option<crate::collectors::SessionTemporalJob>, String> {
                let sessions = sessions.ok_or("timeline unavailable")?.clone();
                let publication = publication.to_owned();
                Ok(Some(Box::new(move || {
                    Ok(serde_json::json!({"publication":publication,"timeline":sessions}))
                })))
            }
        }
        static ADAPTER: SummaryAdapter = SummaryAdapter;
        let dir = crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-session-fault-")
            .unwrap();
        let timeline_path = dir.join("agent-sessions.json");
        let summary_path = dir.join("session-summary-fixture.json");
        std::fs::write(&timeline_path, "old timeline").unwrap();
        std::fs::write(&summary_path, "old summary").unwrap();
        std::fs::create_dir(dir.join("apparmor-session-temporal.json")).unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.set_test_adapters(vec![&ADAPTER]);
        {
            let cell = session.state::<State>();
            let mut state = cell.borrow_mut();
            let boundaries = boundaries();
            state.sessions = Some(SessionTimeline::pi_root(&boundaries));
            state.boundaries = Some(boundaries);
        }
        publish(&mut session, Some(2), &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&timeline_path).unwrap(),
            "old timeline"
        );
        assert_eq!(
            std::fs::read_to_string(&summary_path).unwrap(),
            "old summary"
        );
        assert!(dir.join("apparmor-session-temporal.json").is_dir());
        assert!(dir.join("turn-measurements.json").is_file());

        let summary = &session.agent_temporal_observations["apparmor"];
        assert_eq!(summary["publication"], session.session_temporal_publication);
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn security_session_counter_stays_bounded_for_large_stream() {
        let root = boundaries();
        let graph = SessionTimeline::pi_root(&root);
        let mut counter =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        for _ in 0..100_000 {
            counter.observe(Some(11), Some(12));
            counter.observe(Some(31), Some(32));
        }
        let output = counter.document("apparmor");
        assert_eq!(output["observed"], 200_000);
        assert_eq!(output["by_session_turn"][0]["events"], 100_000);
        assert_eq!(output["outside_observed_windows"], 100_000);
        assert!(serde_json::to_vec(&output).unwrap().len() < 2048);
    }

    #[test]
    fn security_session_counter_finds_observed_child_turn_outside_root() {
        let root = boundaries();
        let mut graph = SessionTimeline::pi_root(&root);
        graph.source = OPENCODE_OPERATION_SOURCE.into();
        graph.sessions.push(ObservedSession {
            id: 2,
            parent: Some(1),
            completed: true,
            turns: vec![Turn {
                index: 1,
                start_ns: 31,
                end_ns: 40,
                tool_calls: None,
            }],
        });
        let mut counter =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        counter.observe(Some(32), Some(33));
        assert_eq!(
            counter.document("landlock")["by_session_turn"],
            serde_json::json!([{"session":2,"turn":1,"events":1,"hooks":[]}])
        );
        graph.sessions[1].completed = false;
        let mut counter =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        counter.observe(Some(32), Some(33));
        let output = counter.document("landlock");
        assert_eq!(output["incomplete_session_uncertain"], 1);
        assert_eq!(output["by_session_turn"], serde_json::json!([]));
    }

    #[test]
    fn security_session_counter_keeps_parent_matches_uncertain_for_active_child() {
        let root = boundaries();
        let mut graph = SessionTimeline::pi_root(&root);
        graph.source = OPENCODE_OPERATION_SOURCE.into();
        graph.sessions.push(ObservedSession {
            id: 2,
            parent: Some(1),
            completed: false,
            turns: vec![],
        });
        let mut counter =
            super::super::turn_attribution::SessionCounter::new(&root, &graph).unwrap();
        // The child's active turn has no retained end, so the first interval
        // might overlap it even though it fits one completed parent turn.
        counter.observe(Some(11), Some(12));
        counter.observe(Some(1), Some(2));
        counter.observe(None, Some(12));
        let output = counter.document("landlock");
        assert_eq!(output["incomplete_sessions"], true);
        assert_eq!(output["observed"], 3);
        assert_eq!(output["by_session_turn"], serde_json::json!([]));
        assert_eq!(output["incomplete_session_uncertain"], 1);
        assert_eq!(output["outside_observed_windows"], 1);
        assert_eq!(output["invalid_clock_or_interval"], 1);
    }

    #[test]
    fn security_session_counter_matches_reference_on_small_window_matrix() {
        use super::super::turn_attribution::SessionCounter;
        let root = boundaries();
        let graph = SessionTimeline::pi_root(&root);
        let mut counter = SessionCounter::new(&root, &graph).unwrap();
        let mut expected = [0u64; 5];
        for start in 1..35 {
            for end in start + 1..36 {
                counter.observe(Some(start), Some(end));
                let overlaps: Vec<_> = root
                    .turns
                    .iter()
                    .filter(|turn| turn.start_ns <= end && turn.end_ns >= start)
                    .collect();
                match overlaps.as_slice() {
                    [] => expected[2] += 1,
                    [turn] if turn.start_ns < start && end < turn.end_ns => {
                        expected[(turn.index - 1) as usize] += 1
                    }
                    [_] => expected[3] += 1,
                    _ => expected[4] += 1,
                }
            }
        }
        let output = counter.document("fixture");
        assert_eq!(output["by_session_turn"][0]["events"], expected[0]);
        assert_eq!(output["by_session_turn"][1]["events"], expected[1]);
        assert_eq!(output["outside_observed_windows"], expected[2]);
        assert_eq!(output["boundary"], expected[3]);
        assert_eq!(output["overlapping_windows"], expected[4]);
    }

    #[test]
    fn security_session_counter_does_not_claim_ownership_or_complete_coverage() {
        let root = boundaries();
        let mut counter = super::super::turn_attribution::SessionCounter::new(
            &root,
            &SessionTimeline::pi_root(&root),
        )
        .unwrap();
        counter.observe(Some(11), Some(12));
        let output = counter.document("fixture");
        assert_eq!(output["by_session_turn"][0]["events"], 1);
        assert!(output["scope"].as_str().unwrap().contains("not causal"));
        assert!(
            output["quality"]
                .as_str()
                .unwrap()
                .contains("not established")
        );
    }

    #[test]
    fn security_session_counter_rejects_malformed_and_oversized_timeline() {
        let root = boundaries();
        let mut graph = SessionTimeline::pi_root(&root);
        graph.sessions[0].turns[0].end_ns = 21;
        assert!(super::super::turn_attribution::SessionCounter::new(&root, &graph).is_err());
        let mut graph = SessionTimeline::pi_root(&root);
        graph.sessions = (1..=1025)
            .map(|id| ObservedSession {
                id,
                parent: (id > 1).then_some(1),
                completed: true,
                turns: Vec::new(),
            })
            .collect();
        graph.sessions[0].turns = root.turns.clone();
        assert!(super::super::turn_attribution::SessionCounter::new(&root, &graph).is_err());
    }

    #[test]
    fn shared_context_keeps_raw_turns_lifecycle_and_allocation_distinct() {
        let mut raw = boundaries();
        raw.turns[1].start_ns = 25;
        let envelope = EdgeAttributionEnvelope {
            source: "asb-controller-execution-phase-v1".into(),
            start_ns: 5,
            end_ns: 35,
        };
        let timeline = ContextTimeline::new(&raw, Some(envelope)).unwrap();
        let classify = |start, end| timeline.classify(&raw.clock_domain, start, end);
        let turn = classify(10, 20);
        assert_eq!(
            (turn.phase, turn.turn, turn.allocated_turn),
            ("turn", Some(1), Some(1))
        );
        let startup = classify(5, 10);
        assert_eq!(
            (startup.phase, startup.turn, startup.allocated_turn),
            ("startup", None, Some(1))
        );
        assert_eq!(startup.causal_ownership, "unknown");
        let between = classify(20, 25);
        assert_eq!(
            (
                between.phase,
                between.adjacent_turns,
                between.allocated_turn
            ),
            ("inter-turn", vec![1, 2], Some(1))
        );
        let teardown = classify(30, 35);
        assert_eq!(
            (teardown.phase, teardown.turn, teardown.allocated_turn),
            ("teardown", None, Some(2))
        );
        for (start, end) in [(9, 11), (19, 21), (24, 26), (29, 31)] {
            let crossing = classify(start, end);
            assert_eq!(crossing.phase, "boundary-crossing");
            assert_eq!(crossing.turn, None);
            assert_eq!(crossing.allocated_turn, None);
        }
        assert_eq!(classify(4, 5).phase, "outside-execution");
        assert_eq!(classify(4, 6).phase, "execution-boundary-crossing");
        assert_eq!(classify(35, 36).phase, "outside-execution");
        assert_eq!(classify(34, 36).phase, "execution-boundary-crossing");
        assert_eq!(classify(10, 10).phase, "clock-unavailable");
        assert_eq!(
            timeline.classify(&"b".repeat(64), 10, 11).phase,
            "clock-unavailable"
        );
        let no_envelope = ContextTimeline::new(&raw, None).unwrap();
        assert_eq!(
            no_envelope.classify(&raw.clock_domain, 1, 2).phase,
            "before-first-turn"
        );
        assert_eq!(
            no_envelope.classify(&raw.clock_domain, 31, 32).phase,
            "after-last-turn"
        );
        assert_eq!(raw.turns[0].start_ns, 10);
    }

    #[test]
    fn shared_context_scales_to_large_turn_streams_without_revalidating_each_event() {
        let mut raw = boundaries();
        raw.turns = (0..4096)
            .map(|index| Turn {
                index: index + 1,
                start_ns: 10 + index * 10,
                end_ns: 15 + index * 10,
                ..Default::default()
            })
            .collect();
        raw.total_turns = raw.turns.len() as u64;
        raw.turn_end_events = raw.total_turns;
        let timeline = ContextTimeline::new(&raw, None).unwrap();
        for sample in 0..100_000u64 {
            let index = sample % 4096;
            let context = timeline.classify(&raw.clock_domain, 10 + index * 10, 12 + index * 10);
            assert_eq!(context.turn, Some(index + 1));
        }
    }

    #[test]
    fn publication_propagates_errors_created_during_event_attribution() {
        let dir =
            crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-turn-error-").unwrap();
        let mut session = super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
        session.adapters = vec![&FAILING_EVENT_ADAPTER];
        let mut one_turn = boundaries();
        one_turn.turns.truncate(1);
        one_turn.total_turns = 1;
        one_turn.turn_end_events = 1;
        let state = session.state::<State>();
        {
            let mut state = state.borrow_mut();
            state.boundaries = Some(one_turn);
            state.operations = vec![
                SemanticOperation {
                    id: "turn-1".into(),
                    turn: 1,
                    parent: None,
                    kind: "agent.turn".into(),
                    source: PI_OPERATION_SOURCE.into(),
                    proxy_call_id_sha256: None,
                    native_call_id_sha256: None,
                },
                SemanticOperation {
                    id: "turn-1-model".into(),
                    turn: 1,
                    parent: Some("turn-1".into()),
                    kind: "model.response".into(),
                    source: PI_OPERATION_SOURCE.into(),
                    proxy_call_id_sha256: None,
                    native_call_id_sha256: None,
                },
            ];
        }
        assert_eq!(
            publish(&mut session, Some(1), &[]).unwrap_err(),
            "collector failing-event-fixture: specific event conversion failure"
        );
        assert!(!dir.join("turn-measurements.json").exists());
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_publication_distinguishes_unavailable_clocks_and_invalid_events() {
        use crate::collectors::adapters::landlock::{
            CORE_ADAPTER, DIAGNOSTIC_ADAPTER, implementation::set_test_turn_fixture,
        };

        let boot = "12345678-1234-1234-1234-123456789abc";
        let _boot = TestBoundaryBoot::new(boot);
        let current = KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let other = KernelMonotonicClock::from_recorded_domain("a".repeat(64), 0, 0).unwrap();
        let evidence = MonotonicClockEvidence {
            boot_domain: boot_domain_from(boot).unwrap(),
            offset_seconds: 0,
            offset_nanos: 0,
        };
        for (core, adapter) in [
            (
                true,
                &CORE_ADAPTER as &dyn crate::collectors::CollectorAdapter,
            ),
            (
                false,
                &DIAGNOSTIC_ADAPTER as &dyn crate::collectors::CollectorAdapter,
            ),
        ] {
            for (clock, invalid, witness, outcome) in [
                (None, None, "matching", "unavailable"),
                (None, Some(false), "matching", "unavailable"),
                (Some(other.clone()), Some(false), "matching", "unavailable"),
                (Some(current.clone()), Some(false), "missing", "unavailable"),
                (
                    Some(current.clone()),
                    Some(false),
                    "inconsistent",
                    "unavailable",
                ),
                (Some(current.clone()), Some(false), "matching", "partial"),
                (Some(current.clone()), Some(true), "matching", "invalid"),
            ] {
                let dir = crate::fixture_namespace::allocate(
                    &std::env::temp_dir(),
                    "asb-landlock-publication-",
                )
                .unwrap();
                let mut session =
                    super::super::Session::start_with_collectors(&dir, &[], None).unwrap();
                session.adapters = vec![adapter];
                set_test_turn_fixture(&mut session, core, clock, invalid);
                let mut one_turn = boundaries();
                one_turn.clock_domain = current.domain.clone();
                one_turn.kernel_monotonic_offset_seconds = Some(evidence.offset_seconds);
                one_turn.kernel_monotonic_offset_nanos = Some(evidence.offset_nanos);
                if witness == "missing" {
                    one_turn.kernel_monotonic_offset_seconds = None;
                    one_turn.kernel_monotonic_offset_nanos = None;
                } else if witness == "inconsistent" {
                    one_turn.kernel_monotonic_offset_seconds = Some(evidence.offset_seconds + 1);
                }
                one_turn.turns.truncate(1);
                one_turn.total_turns = 1;
                one_turn.turn_end_events = 1;
                {
                    let state = session.state::<State>();
                    let mut state = state.borrow_mut();
                    state.boundaries = Some(one_turn);
                    state.operations = vec![
                        SemanticOperation {
                            id: "turn-1".into(),
                            turn: 1,
                            parent: None,
                            kind: "agent.turn".into(),
                            source: PI_OPERATION_SOURCE.into(),
                            proxy_call_id_sha256: None,
                            native_call_id_sha256: None,
                        },
                        SemanticOperation {
                            id: "turn-1-model".into(),
                            turn: 1,
                            parent: Some("turn-1".into()),
                            kind: "model.response".into(),
                            source: PI_OPERATION_SOURCE.into(),
                            proxy_call_id_sha256: None,
                            native_call_id_sha256: None,
                        },
                    ];
                }
                let result = publish(&mut session, Some(1), &[]);
                if outcome == "invalid" {
                    assert!(
                        result
                            .unwrap_err()
                            .contains("event 1: unclassified Landlock candidate")
                    );
                    assert!(!dir.join("turn-measurements.json").exists());
                } else {
                    result.unwrap();
                    let document: serde_json::Value = serde_json::from_slice(
                        &std::fs::read(dir.join("turn-measurements.json")).unwrap(),
                    )
                    .unwrap();
                    let collector = &document["collectors"][adapter.id()];
                    assert_eq!(collector["status"], outcome);
                    if outcome == "unavailable" {
                        assert!(collector["source_evidence"]["events_observed"].is_null());
                        assert!(
                            collector["source_evidence"]["reason"]
                                .as_str()
                                .unwrap()
                                .contains("clock is unavailable or does not match")
                        );
                        assert_eq!(collector["events"].as_array().unwrap().len(), 0);
                        assert_eq!(
                            collector["unattributed_events"].as_array().unwrap().len(),
                            0
                        );
                        assert_eq!(
                            collector["source_evidence"]["intervals_observed"],
                            usize::from(invalid.is_some())
                        );
                    } else {
                        assert_eq!(collector["events"].as_array().unwrap().len(), 1);
                        assert_eq!(collector["events"][0]["turn"], 1);
                    }
                }
                drop(session);
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn turn_clock_requires_independent_matching_root_witness() {
        let boot = "12345678-1234-1234-1234-123456789abc";
        let root = KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let matching = KernelMonotonicClock::new(boot, 0, 0).unwrap();
        let other_namespace = KernelMonotonicClock::new(boot, 1, 0).unwrap();
        let other_boot =
            KernelMonotonicClock::new("22345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        assert!(qualified_turn_clock(Some(&root), Some(matching)).is_some());
        assert!(qualified_turn_clock(Some(&root), Some(other_namespace)).is_none());
        assert!(qualified_turn_clock(Some(&root), Some(other_boot)).is_none());
        assert!(qualified_turn_clock(Some(&root), None).is_none());
        assert!(qualified_turn_clock(None, Some(root)).is_none());
    }

    #[test]
    fn kernel_clock_evidence_requires_the_declared_clock_domain() {
        let boot = "12345678-1234-1234-1234-123456789abc";
        let domain = clock_domain_from(boot, "monotonic -1 500000000").unwrap();
        let clock = kernel_monotonic_clock_from_evidence(boot, -1, 500_000_000, &domain).unwrap();
        assert_eq!(clock.normalize(1_000_000_000), Some(500_000_000));
        assert!(
            kernel_monotonic_clock_from_evidence(boot, -1, 500_000_000, &"0".repeat(64)).is_none()
        );
        assert!(kernel_monotonic_clock_from_evidence(boot, 0, 1_000_000_000, &domain).is_none());
    }

    #[test]
    fn edge_attribution_envelope_encloses_raw_edges_without_rewriting_them() {
        let mut value = boundaries();
        value.edge_attribution_envelope = Some(EdgeAttributionEnvelope {
            source: "pi-extension-active-phase-v1".into(),
            start_ns: 5,
            end_ns: 35,
        });
        value.validate(Some(2)).unwrap();
        assert_eq!(value.turns[0].start_ns, 10);
        assert_eq!(value.turns[1].end_ns, 30);
        assert_eq!(
            value
                .attribution_turns()
                .into_iter()
                .map(|turn| (turn.start_ns, turn.end_ns))
                .collect::<Vec<_>>(),
            vec![(5, 20), (20, 35)]
        );
        value.edge_attribution_envelope.as_mut().unwrap().start_ns = 11;
        assert!(value.validate(Some(2)).is_err());
        value.edge_attribution_envelope.as_mut().unwrap().start_ns = 5;
        value.edge_attribution_envelope.as_mut().unwrap().source = "unknown".into();
        assert!(value.validate(Some(2)).is_err());
    }

    fn controller_receipt(
        start: u64,
        end: u64,
        evidence: &MonotonicClockEvidence,
    ) -> serde_json::Value {
        serde_json::json!({
            "schema_version":1,
            "status":"observed",
            "scope":"controller-observed-execution-phase",
            "clock":"CLOCK_MONOTONIC",
            "root":null,
            "live_observations":0,
            "release_bound_ns":start,
            "exit_bound_ns":end,
            "phase_clock_begin":evidence,
            "phase_clock_end":evidence,
        })
    }

    #[test]
    fn controller_phase_envelope_uses_explicit_namespace_offset_conversion() {
        let boot = boot_domain_from("12345678-1234-1234-1234-123456789abc").unwrap();
        let controller = MonotonicClockEvidence {
            boot_domain: boot.clone(),
            offset_seconds: -1,
            offset_nanos: 500_000_000,
        };
        let mut value = boundaries();
        value.kernel_monotonic_boot_domain = Some(boot);
        value.kernel_monotonic_offset_seconds = Some(2);
        value.kernel_monotonic_offset_nanos = Some(0);
        value.turns[0].start_ns = 3_500_000_010;
        value.turns[0].end_ns = 3_500_000_020;
        value.turns[1].start_ns = 3_500_000_030;
        value.turns[1].end_ns = 3_500_000_040;
        let envelope = controller_execution_envelope_from_document(
            &controller_receipt(1_000_000_000, 1_000_000_100, &controller),
            &value,
        )
        .unwrap();
        assert_eq!(envelope.source, "asb-controller-execution-phase-v1");
        assert_eq!(envelope.start_ns, 3_500_000_000);
        assert_eq!(envelope.end_ns, 3_500_000_100);
    }

    #[test]
    fn controller_phase_envelope_rejects_unproven_or_non_enclosing_receipts() {
        let boot = boot_domain_from("12345678-1234-1234-1234-123456789abc").unwrap();
        let controller = MonotonicClockEvidence {
            boot_domain: boot.clone(),
            offset_seconds: 0,
            offset_nanos: 0,
        };
        let mut value = boundaries();
        value.kernel_monotonic_boot_domain = Some(boot);
        value.kernel_monotonic_offset_seconds = Some(0);
        value.kernel_monotonic_offset_nanos = Some(0);
        let receipt = controller_receipt(5, 35, &controller);
        assert!(controller_execution_envelope_from_document(&receipt, &value).is_some());

        // A post-resume observation is not a release-to-exit envelope, even
        // if its times happen to enclose all recorded logical turns.
        let mut partial = receipt.clone();
        partial["scope"] = serde_json::json!("controller-post-resume-observation-v1");
        partial["start_bound_ns"] = serde_json::json!(5);
        partial["end_bound_ns"] = serde_json::json!(35);
        partial["release_bound_ns"] = serde_json::Value::Null;
        assert!(controller_execution_envelope_from_document(&partial, &value).is_none());
        partial["release_bound_ns"] = serde_json::json!(5);
        assert!(controller_execution_envelope_from_document(&partial, &value).is_none());

        value.edge_attribution_envelope = Some(EdgeAttributionEnvelope {
            source: "pi-extension-active-phase-v1".into(),
            start_ns: 5,
            end_ns: 35,
        });
        assert!(recorded_attribution_envelope(&partial, &value, None).is_none());
        assert_eq!(
            recorded_attribution_envelope(&receipt, &value, None),
            value.edge_attribution_envelope
        );
        value.edge_attribution_envelope = None;

        value.edge_attribution_envelope = Some(EdgeAttributionEnvelope {
            source: "pi-extension-active-phase-v1".into(),
            start_ns: 4,
            end_ns: 36,
        });
        assert!(controller_execution_envelope_from_document(&receipt, &value).is_none());
        value.edge_attribution_envelope = None;

        let mut foreign = controller.clone();
        foreign.boot_domain = "b".repeat(64);
        assert!(
            controller_execution_envelope_from_document(
                &controller_receipt(5, 35, &foreign),
                &value
            )
            .is_none()
        );

        let mut changed = controller_receipt(5, 35, &controller);
        changed["phase_clock_end"]["offset_nanos"] = serde_json::json!(1);
        assert!(controller_execution_envelope_from_document(&changed, &value).is_none());

        let mut native = controller_receipt(5, 35, &controller);
        native["scope"] = serde_json::json!("verified-native-agent-principal-lifetime");
        native["root"] = serde_json::json!({"pid":1,"start_time_ticks":1});
        native["live_observations"] = serde_json::json!(2);
        assert!(controller_execution_envelope_from_document(&native, &value).is_none());

        assert!(
            controller_execution_envelope_from_document(
                &controller_receipt(11, 29, &controller),
                &value
            )
            .is_none()
        );
    }

    #[test]
    fn native_controller_phase_is_distinct_and_optional() {
        let boot = boot_domain_from("12345678-1234-1234-1234-123456789abc").unwrap();
        let witness = MonotonicClockEvidence {
            boot_domain: boot.clone(),
            offset_seconds: 0,
            offset_nanos: 0,
        };
        let mut turns = boundaries();
        turns.kernel_monotonic_boot_domain = Some(boot);
        turns.kernel_monotonic_offset_seconds = Some(0);
        turns.kernel_monotonic_offset_nanos = Some(0);
        let mut native = controller_receipt(1, 100, &witness);
        native["scope"] = serde_json::json!("verified-native-agent-principal-lifetime");
        native["root"] = serde_json::json!({"pid":1,"start_time_ticks":1});
        native["live_observations"] = serde_json::json!(2);
        native["release_bound_ns"] = serde_json::json!(6);
        native["start_bound_ns"] = serde_json::json!(7);
        native["end_bound_ns"] = serde_json::json!(32);
        native["exit_bound_ns"] = serde_json::json!(34);
        // Historical native-principal bounds do not establish controller phase.
        assert!(controller_execution_envelope_from_document(&native, &turns).is_none());
        native["controller_phase"] = serde_json::json!({
            "schema_version":1,"scope":"controller-observed-execution-phase",
            "clock":"CLOCK_MONOTONIC","start_ns":5,"end_ns":35
        });
        let envelope = controller_execution_envelope_from_document(&native, &turns).unwrap();
        assert_eq!((envelope.start_ns, envelope.end_ns), (5, 35));
        let timeline = ContextTimeline::new(&turns, Some(envelope)).unwrap();
        assert_eq!(
            timeline.classify(&turns.clock_domain, 6, 9).phase,
            "startup"
        );
        assert_eq!(
            timeline.classify(&turns.clock_domain, 31, 34).phase,
            "teardown"
        );
        assert_eq!(
            timeline.classify(&turns.clock_domain, 36, 37).phase,
            "outside-execution"
        );

        for (field, value) in [
            ("schema_version", serde_json::json!(2)),
            (
                "scope",
                serde_json::json!("verified-native-agent-principal-lifetime"),
            ),
            ("clock", serde_json::json!("CLOCK_REALTIME")),
            ("start_ns", serde_json::json!(11)),
            ("end_ns", serde_json::json!(29)),
        ] {
            let mut invalid = native.clone();
            invalid["controller_phase"][field] = value;
            assert!(controller_execution_envelope_from_document(&invalid, &turns).is_none());
        }
        for (field, value) in [
            ("release_bound_ns", serde_json::json!(4)),
            ("start_bound_ns", serde_json::json!(5)),
            ("end_bound_ns", serde_json::json!(7)),
            ("exit_bound_ns", serde_json::json!(31)),
            ("exit_bound_ns", serde_json::json!(36)),
        ] {
            let mut invalid = native.clone();
            invalid[field] = value;
            assert!(controller_execution_envelope_from_document(&invalid, &turns).is_none());
        }
        let mut mismatch = native;
        mismatch["phase_clock_end"]["offset_nanos"] = serde_json::json!(1);
        assert!(controller_execution_envelope_from_document(&mismatch, &turns).is_none());
        mismatch["phase_clock_end"] = serde_json::json!(witness);
        for (field, value) in [
            ("status", serde_json::json!("unavailable")),
            ("root", serde_json::Value::Null),
            ("live_observations", serde_json::json!(1)),
        ] {
            let mut invalid = mismatch.clone();
            invalid[field] = value;
            assert!(controller_execution_envelope_from_document(&invalid, &turns).is_none());
        }
    }

    #[test]
    fn event_details_require_a_complete_same_clock_turn_and_bounded_payload() {
        let boundaries = boundaries();
        let source = Source {
            clock_domain: Some(boundaries.clock_domain.clone()),
            ..Default::default()
        };
        let mut event = Event {
            id: 1,
            turn: 1,
            start_ns: 11,
            end_ns: 19,
            name: "interface-check".into(),
            fields: std::collections::BTreeMap::from([("inode".into(), serde_json::json!(123))]),
        };
        assert!(validate_events(&[event.clone()], &boundaries, &source).is_ok());
        event.end_ns = 21;
        assert!(validate_events(&[event.clone()], &boundaries, &source).is_err());
        event.end_ns = 19;
        event.turn = 2;
        assert!(validate_events(&[event.clone()], &boundaries, &source).is_err());
        event.turn = 1;
        assert!(validate_events(&[event.clone()], &boundaries, &Source::default()).is_err());
        event
            .fields
            .insert("too-large".into(), serde_json::json!("x".repeat(8193)));
        assert!(validate_events(&[event.clone()], &boundaries, &source).is_err());
        event.fields.remove("too-large");
        assert!(validate_events(&vec![event.clone(); 65537], &boundaries, &source).is_err());
        event
            .fields
            .insert("body".into(), serde_json::json!("x".repeat(8190)));
        assert!(
            validate_events(
                &(1..=2048)
                    .map(|id| Event {
                        id,
                        ..event.clone()
                    })
                    .collect::<Vec<_>>(),
                &boundaries,
                &source
            )
            .is_err()
        );
    }

    #[test]
    fn crossing_event_is_retained_without_a_false_turn_assignment() {
        let boundaries = boundaries();
        let source = Source {
            clock_domain: Some(boundaries.clock_domain.clone()),
            ..Default::default()
        };
        let event = UnattributedEvent {
            id: 1,
            start_ns: 19,
            end_ns: 21,
            name: "security_file_open".into(),
            fields: std::collections::BTreeMap::new(),
            reason: UnattributedReason::CrossesTurnBoundary,
            adjacent_turns: vec![1, 2],
        };
        assert!(
            validate_unattributed_events(std::slice::from_ref(&event), &boundaries, &source)
                .is_ok()
        );
        let mut single_edge = event.clone();
        single_edge.start_ns = 9;
        single_edge.end_ns = 11;
        single_edge.adjacent_turns = vec![1];
        assert!(
            validate_unattributed_events(std::slice::from_ref(&single_edge), &boundaries, &source)
                .is_ok()
        );
        single_edge.reason = UnattributedReason::OutsideCompletedTurn;
        assert!(
            validate_unattributed_events(std::slice::from_ref(&single_edge), &boundaries, &source)
                .is_err()
        );
        single_edge.reason = UnattributedReason::CrossesTurnBoundary;
        single_edge.start_ns = 9;
        single_edge.end_ns = 10;
        single_edge.adjacent_turns.clear();
        assert!(
            validate_unattributed_events(std::slice::from_ref(&single_edge), &boundaries, &source)
                .is_err()
        );
        let mut falsely_assigned = event.clone();
        falsely_assigned.start_ns = 11;
        falsely_assigned.end_ns = 12;
        falsely_assigned.adjacent_turns = vec![1];
        assert!(validate_unattributed_events(&[falsely_assigned], &boundaries, &source).is_err());
        assert!(
            validate_unattributed_events(
                std::slice::from_ref(&event),
                &boundaries,
                &Source::default()
            )
            .is_err()
        );
        assert!(
            validate_unattributed_events(
                &[event],
                &boundaries,
                &Source {
                    clock_domain: Some("b".repeat(64)),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn collectors_without_retained_events_do_not_need_a_turn_clock() {
        let boundaries = boundaries();
        assert!(validate_unattributed_events(&[], &boundaries, &Source::default()).is_ok());
    }

    #[test]
    fn event_partition_requires_each_decoded_event_once() {
        let event = Event {
            id: 1,
            turn: 1,
            start_ns: 11,
            end_ns: 19,
            name: "interface-check".into(),
            fields: std::collections::BTreeMap::new(),
        };
        let retained = UnattributedEvent {
            id: 2,
            start_ns: 19,
            end_ns: 21,
            name: "boundary-check".into(),
            fields: std::collections::BTreeMap::new(),
            reason: UnattributedReason::CrossesTurnBoundary,
            adjacent_turns: vec![1, 2],
        };
        let source = Source {
            events_observed: Some(2),
            ..Default::default()
        };
        assert!(
            validate_event_partition(
                std::slice::from_ref(&event),
                std::slice::from_ref(&retained),
                &source
            )
            .is_ok()
        );
        assert!(validate_event_partition(std::slice::from_ref(&event), &[], &source).is_err());
        let duplicate = UnattributedEvent {
            id: event.id,
            ..retained
        };
        assert!(validate_event_partition(&[event], &[duplicate], &source).is_err());
    }

    #[test]
    fn clock_domain_compares_boot_and_numerical_monotonic_offset() {
        let boot = "12345678-1234-1234-1234-123456789abc";
        let normal = clock_domain_from(boot, "monotonic 0 0\nboottime 0 0").unwrap();
        assert_eq!(
            clock_domain_from(boot, "  monotonic    +0 000\n"),
            Some(normal.clone())
        );
        assert_ne!(clock_domain_from(boot, "monotonic 1 0"), Some(normal));
        for bad in [
            "monotonic 0 1000000000",
            "monotonic x 0",
            "monotonic 0 0 extra",
            "monotonic 0 0\nmonotonic 1 0",
            "boottime 0 0",
        ] {
            assert_eq!(clock_domain_from(boot, bad), None);
        }
        assert_eq!(clock_domain_from("not-a-boot-id", "monotonic 0 0"), None);
    }

    #[test]
    fn count_invariant_rejects_missing_duplicate_and_disagreeing_ends() {
        let mut b = boundaries();
        assert!(b.validate(Some(2)).is_ok());
        for count in [0, 1, 3] {
            b.turn_end_events = count;
            assert!(b.validate(Some(2)).unwrap_err().contains("count mismatch"));
        }
        b.turn_end_events = 2;
        assert!(b.validate(Some(3)).is_err());
        assert!(b.validate(None).is_err());
        b.total_turns = 1;
        assert!(b.validate(Some(1)).is_err());
    }

    #[test]
    fn only_complete_matching_clock_intervals_belong_to_one_turn() {
        let b = boundaries();
        let domain = &b.clock_domain;
        assert_eq!(b.interval_turn(domain, 10, 20), Some(1));
        assert_eq!(b.interval_turn(domain, 20, 30), Some(2));
        assert_eq!(b.interval_turn(domain, 19, 21), None);
        assert_eq!(b.interval_turn(domain, 9, 15), None);
        assert_eq!(b.interval_turn(domain, 25, 31), None);
        assert_eq!(b.interval_turn(domain, 20, 20), None);
        assert_eq!(b.interval_turn(&"b".repeat(64), 11, 12), None);
    }

    #[test]
    fn edge_envelope_assigns_only_outer_phase_edges_not_interior_gaps() {
        let mut b = boundaries();
        b.turns[1].start_ns = 25;
        b.edge_attribution_envelope = Some(EdgeAttributionEnvelope {
            source: "pi-extension-active-phase-v1".into(),
            start_ns: 5,
            end_ns: 35,
        });
        b.validate(Some(2)).unwrap();
        let domain = &b.clock_domain;
        assert_eq!(b.interval_turn(domain, 6, 9), Some(1));
        assert_eq!(b.interval_turn(domain, 31, 34), Some(2));
        assert_eq!(b.interval_turn(domain, 21, 24), None);
        assert_eq!(b.interval_turn(domain, 19, 26), None);
    }

    #[test]
    fn indexed_interval_lookup_matches_linear_reference() {
        for count in [1, 2, 8, 64] {
            let mut b = boundaries();
            b.turns = (0..count)
                .map(|index| Turn {
                    index: index + 1,
                    start_ns: 10 + index * 10,
                    end_ns: 16 + index * 10,
                    tool_calls: None,
                })
                .collect();
            b.total_turns = count;
            b.turn_end_events = count;
            for enveloped in [false, true] {
                b.edge_attribution_envelope = enveloped.then(|| EdgeAttributionEnvelope {
                    source: "pi-extension-active-phase-v1".into(),
                    start_ns: 5,
                    end_ns: 20 + (count - 1) * 10,
                });
                b.validate(Some(count)).unwrap();
                let turns = b.attribution_turns();
                for start in 0..(24 + (count - 1) * 10) {
                    for width in [0, 1, 5, 10, 25] {
                        let end = start + width;
                        let expected = if end > start {
                            turns.iter().find_map(|turn| {
                                (start >= turn.start_ns && end <= turn.end_ns).then_some(turn.index)
                            })
                        } else {
                            None
                        };
                        assert_eq!(b.interval_turn(&b.clock_domain, start, end), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn indexed_interval_lookup_handles_adjacent_turns_at_u64_max() {
        let mut b = boundaries();
        b.turns[0].start_ns = u64::MAX - 4;
        b.turns[0].end_ns = u64::MAX - 2;
        b.turns[1].start_ns = u64::MAX - 2;
        b.turns[1].end_ns = u64::MAX;
        b.validate(Some(2)).unwrap();
        let domain = &b.clock_domain;
        assert_eq!(b.interval_turn(domain, u64::MAX - 4, u64::MAX - 2), Some(1));
        assert_eq!(b.interval_turn(domain, u64::MAX - 2, u64::MAX), Some(2));
        assert_eq!(b.interval_turn(domain, u64::MAX - 3, u64::MAX - 1), None);
        assert_eq!(b.interval_turn(domain, u64::MAX, u64::MAX), None);
    }

    #[test]
    fn partial_overlapping_and_reordered_turns_are_rejected() {
        let mut b = boundaries();
        b.completed = false;
        assert!(b.validate(Some(2)).is_err());
        b.completed = true;
        b.turns[1].start_ns = 19;
        assert!(b.validate(Some(2)).is_err());
        b.turns[1].start_ns = 20;
        b.turns[1].index = 1;
        assert!(b.validate(Some(2)).is_err());
    }

    #[test]
    fn semantic_operations_enforce_the_pi_profile_and_reject_hostile_graphs() {
        let boundaries = boundaries();
        let profile = |turn| {
            vec![
                SemanticOperation {
                    id: format!("turn-{turn}"),
                    turn,
                    parent: None,
                    kind: "agent.turn".into(),
                    source: PI_OPERATION_SOURCE.into(),
                    proxy_call_id_sha256: None,
                    native_call_id_sha256: None,
                },
                SemanticOperation {
                    id: format!("turn-{turn}-model"),
                    turn,
                    parent: Some(format!("turn-{turn}")),
                    kind: "model.response".into(),
                    source: PI_OPERATION_SOURCE.into(),
                    proxy_call_id_sha256: None,
                    native_call_id_sha256: None,
                },
            ]
        };
        let mut valid = profile(1);
        valid.extend(profile(2));
        assert!(validate_semantic_operations(&valid, &boundaries).is_ok());
        let mut opencode = valid.clone();
        for operation in &mut opencode {
            operation.source = OPENCODE_OPERATION_SOURCE.into();
        }
        assert!(validate_semantic_operations(&opencode, &boundaries).is_ok());
        opencode[0].source = PI_OPERATION_SOURCE.into();
        assert!(validate_semantic_operations(&opencode, &boundaries).is_err());
        let mut unknown = valid.clone();
        unknown[0].kind = "filesystem.mount".into();
        assert!(validate_semantic_operations(&unknown, &boundaries).is_err());
        let mut process_root = valid.clone();
        process_root[0].kind = "process.execute".into();
        assert!(validate_semantic_operations(&process_root, &boundaries).is_err());
        let mut child_root = valid.clone();
        child_root[0].parent = Some("turn-1-model".into());
        assert!(validate_semantic_operations(&child_root, &boundaries).is_err());
        let mut model_below_tool = valid.clone();
        model_below_tool.push(SemanticOperation {
            id: "turn-1-tool-1".into(),
            turn: 1,
            parent: Some("turn-1".into()),
            kind: "process.execute".into(),
            source: PI_OPERATION_SOURCE.into(),
            proxy_call_id_sha256: None,
            native_call_id_sha256: None,
        });
        model_below_tool[1].parent = Some("turn-1-tool-1".into());
        assert!(validate_semantic_operations(&model_below_tool, &boundaries).is_err());
        let mut missing_turn = valid;
        missing_turn.retain(|operation| operation.turn != 2);
        assert!(validate_semantic_operations(&missing_turn, &boundaries).is_err());

        let mut tool_boundaries = boundaries.clone();
        tool_boundaries.turns[0].tool_calls = Some(2);
        let mut canonical_tools = profile(1);
        canonical_tools.extend([
            SemanticOperation {
                id: "turn-1-tool-1".into(),
                turn: 1,
                parent: Some("turn-1".into()),
                kind: "process.execute".into(),
                source: PI_OPERATION_SOURCE.into(),
                proxy_call_id_sha256: None,
                native_call_id_sha256: None,
            },
            SemanticOperation {
                id: "turn-1-tool-2".into(),
                turn: 1,
                parent: Some("turn-1".into()),
                kind: "filesystem.read".into(),
                source: PI_OPERATION_SOURCE.into(),
                proxy_call_id_sha256: None,
                native_call_id_sha256: None,
            },
        ]);
        canonical_tools.extend(profile(2));
        assert!(validate_semantic_operations(&canonical_tools, &tool_boundaries).is_ok());

        let mut leading_zero_ordinal = canonical_tools.clone();
        leading_zero_ordinal
            .iter_mut()
            .find(|operation| operation.id == "turn-1-tool-2")
            .unwrap()
            .id = "turn-1-tool-02".into();
        assert!(validate_semantic_operations(&leading_zero_ordinal, &tool_boundaries).is_err());

        let mut duplicate_ordinal = canonical_tools;
        duplicate_ordinal
            .iter_mut()
            .find(|operation| operation.id == "turn-1-tool-2")
            .unwrap()
            .id = "turn-1-tool-1".into();
        assert!(validate_semantic_operations(&duplicate_ordinal, &tool_boundaries).is_err());
    }

    #[test]
    fn proxy_tool_links_require_unique_ids_on_both_sides() {
        let key = [0x0b; 32];
        assert_eq!(
            proxy_call_hmac(&key, b"Hi There"),
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );
        let operation = |turn, id: &str| SemanticOperation {
            id: format!("turn-{turn}-tool-1"),
            turn,
            parent: Some(format!("turn-{turn}")),
            kind: "process.execute".into(),
            source: PI_OPERATION_SOURCE.into(),
            proxy_call_id_sha256: Some(proxy_call_hmac(&key, id.as_bytes())),
            native_call_id_sha256: None,
        };
        let call = |id: Option<&str>| crate::proxy::tool_calls::ToolCall {
            ordinal: 1,
            source: "llmtape.provider_response",
            kind: "tool_call".into(),
            name: None,
            id: id.map(str::to_owned),
            arguments_present: false,
            response_observed_unix_ms: Some(123),
            execution_duration_ms: None,
            classes: vec![],
        };
        let semantic = vec![operation(1, "a"), operation(2, "b")];
        let mut opencode_operation = operation(1, "opencode-call");
        opencode_operation.source = OPENCODE_OPERATION_SOURCE.into();
        let (opencode_assigned, opencode_unassigned) = correlate_proxy_operations(
            &[opencode_operation],
            &[call(Some("opencode-call"))],
            Some(&key),
        );
        assert_eq!(opencode_assigned[0]["turn"], 1);
        assert!(opencode_unassigned.is_empty());
        let (assigned, unassigned) = correlate_proxy_operations(
            &semantic,
            &[call(Some("b")), call(Some("a")), call(None)],
            Some(&key),
        );
        assert_eq!(assigned.len(), 2);
        assert_eq!(assigned[0]["turn"], 2);
        assert_eq!(assigned[1]["turn"], 1);
        assert_eq!(unassigned.len(), 1);
        assert!(!serde_json::to_string(&assigned).unwrap().contains("123"));
        let (assigned, unassigned) =
            correlate_proxy_operations(&semantic, &[call(Some("a")), call(Some("a"))], Some(&key));
        assert!(assigned.is_empty());
        assert_eq!(unassigned.len(), 2);
        let (assigned, unassigned) = correlate_proxy_operations(
            &[operation(1, "a"), operation(2, "a")],
            &[call(Some("a"))],
            Some(&key),
        );
        assert!(assigned.is_empty());
        assert_eq!(unassigned.len(), 1);
        let boundaries = boundaries().turns.iter().map(|turn| turn.index).collect();
        let mut valid = operation(1, "a");
        assert!(valid.validate(&boundaries).is_ok());
        valid.proxy_call_id_sha256 = Some("not-a-digest".into());
        assert!(valid.validate(&boundaries).is_err());
        valid = operation(1, "a");
        valid.source = OPENCODE_OPERATION_SOURCE.into();
        assert!(valid.validate(&boundaries).is_ok());
        valid.source = PI_OPERATION_SOURCE.into();
        valid.kind = "agent.turn".into();
        assert!(valid.validate(&boundaries).is_err());
        let (assigned, unassigned) =
            correlate_proxy_operations(&[], &[call(Some("a"))], Some(&key));
        assert!(assigned.is_empty());
        assert_eq!(unassigned.len(), 1);
        let (assigned, unassigned) =
            correlate_proxy_operations(&semantic, &[call(Some("a"))], None);
        assert!(assigned.is_empty());
        assert_eq!(unassigned.len(), 1);
        assert_ne!(
            proxy_call_hmac(&key, b"a"),
            proxy_call_hmac(&[0x0c; 32], b"a")
        );
    }

    #[test]
    fn operation_document_limits_are_enforced_before_publication() {
        assert!(validate_operation_document_record_count(1, 2, 3).is_ok());
        assert!(
            validate_operation_document_record_count(MAX_OPERATION_DOCUMENT_RECORDS, 0, 1).is_err()
        );
        let path = std::env::temp_dir().join(format!(
            "asb-operation-document-{}.json",
            crate::tools::runtime::unique_id()
        ));
        let oversized = serde_json::json!({"payload":"x".repeat(MAX_OPERATION_DOCUMENT_BYTES)});
        assert!(write_operation_document(&path, &oversized).is_err());
        assert!(!path.exists());

        let records = (0..45_000)
            .map(|id| {
                serde_json::json!({
                    "id": format!("observed-{id}"), "turn": 1, "kind": "other",
                    "evidence": "observed", "source": {"collector":"apparmor", "event_id":id}
                })
            })
            .collect::<Vec<_>>();
        let document = serde_json::json!({"operations":records});
        assert!(serde_json::to_vec(&document).unwrap().len() <= MAX_OPERATION_DOCUMENT_BYTES);
        assert!(
            crate::evidence::json_bytes(&document).unwrap().len() > MAX_OPERATION_DOCUMENT_BYTES
        );
        std::fs::write(&path, b"existing evidence").unwrap();
        assert!(write_operation_document(&path, &document).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"existing evidence");
        std::fs::remove_file(path).unwrap();
    }
}
