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

/// A kernel `CLOCK_MONOTONIC` timestamp normalized to one agent root's time
/// namespace. eBPF programs run in the host kernel clock, while an agent can
/// report its turn boundaries from a nested time namespace.
#[derive(Clone, Debug)]
pub(crate) struct KernelMonotonicClock {
    pub(crate) domain: String,
    offset_ns: i128,
}

impl KernelMonotonicClock {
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

/// Versioned, transcript-free evidence supplied by an agent lifecycle hook.
#[derive(Clone, Debug, Deserialize, Serialize)]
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
            {
                return Err(
                    "agent turns must be ordered, nonoverlapping completed intervals".into(),
                );
            }
            previous_end = turn.end_ns;
        }
        Ok(())
    }

    /// Rates/deltas cover the entire observed interval; a crossing interval
    /// cannot be assigned by just its end timestamp or split proportionally.
    pub(crate) fn interval_turn(&self, domain: &str, start: u64, end: u64) -> Option<u64> {
        if domain != self.clock_domain || end <= start {
            return None;
        }
        self.turns
            .iter()
            .find_map(|turn| (start >= turn.start_ns && end <= turn.end_ns).then_some(turn.index))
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
    let mut bytes = 0usize;
    let mut ids = std::collections::BTreeSet::new();
    if events.len() > 65_536 {
        return Err("more than 65536 attributed events".into());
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
        if bytes > 8 * 1024 * 1024 {
            return Err("attributed event details exceed 8 MiB".into());
        }
    }
    Ok(())
}

fn validate_unattributed_events(
    events: &[UnattributedEvent],
    boundaries: &Boundaries,
    source: &Source,
) -> Result<(), String> {
    if !events.is_empty()
        && source.clock_domain.as_deref() != Some(boundaries.clock_domain.as_str())
    {
        return Err("retained events require proof of the agent turn clock domain".into());
    }
    let mut bytes = 0usize;
    let mut ids = std::collections::BTreeSet::new();
    if events.len() > 65_536 {
        return Err("more than 65536 retained non-exclusive events".into());
    }
    for event in events {
        let payload = serde_json::to_string(&event.fields).map_err(|error| error.to_string())?;
        let domain = source.clock_domain.as_deref().unwrap_or("");
        let expected_turns = boundaries
            .turns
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
                && expected_turns.len() < 2
        {
            return Err("malformed or falsely classified retained non-exclusive event".into());
        }
        bytes += event.name.len() + payload.len();
        if bytes > 8 * 1024 * 1024 {
            return Err("retained non-exclusive event details exceed 8 MiB".into());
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
    pub reason: Option<String>,
}

#[derive(Default)]
pub(crate) struct State(pub Option<Boundaries>);

pub(super) fn publish(session: &mut super::Session, reported: Option<u64>) -> Result<(), String> {
    let boundaries = session.state::<State>().borrow().0.clone();
    let Some(boundaries) = boundaries else {
        return super::write_json(
            &session.dir.join("agent-turns.json"),
            &serde_json::json!({
                "schema_version":1,"status":"unavailable",
                "reason":"agent adapter did not supply completed turn boundaries",
            }),
        );
    };
    boundaries.validate(reported)?;
    super::write_json(&session.dir.join("agent-turns.json"), &boundaries)?;
    let mut collectors = std::collections::BTreeMap::new();
    for adapter in session.adapters.clone() {
        let observations = adapter.turn_observations(session, &boundaries);
        let events = adapter.turn_events(session, &boundaries);
        let unattributed_events = adapter.turn_unattributed_events(session, &boundaries);
        let source = adapter.turn_source(session);
        validate_events(&events, &boundaries, &source)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        validate_unattributed_events(&unattributed_events, &boundaries, &source)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
        validate_event_partition(&events, &unattributed_events, &source)
            .map_err(|reason| format!("collector {}: {reason}", adapter.id()))?;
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
        collectors.insert(adapter.id(), serde_json::json!({
            "status":if observations.is_empty() && events.is_empty() && unattributed_events.is_empty() {"unavailable"} else {"partial"},
            "observations":observations,"events":events,"unattributed_events":unattributed_events,
            "source_evidence":source,
            "event_coverage":{"accepted_events":events.len(),"turns_with_events":events.iter().map(|event|event.turn).collect::<std::collections::BTreeSet<_>>().len()},
            "retained_event_coverage":{"decoded_events":source.events_observed,"accepted_events":events.len(),"non_exclusive_events":unattributed_events.len(),"crosses_turn_boundary":unattributed_events.iter().filter(|event|matches!(event.reason,UnattributedReason::CrossesTurnBoundary)).count()},
            "coverage":{"accepted_intervals":accepted,"unattributed_intervals":if observations.is_empty() {0} else {source.intervals_observed.saturating_sub(accepted)},"turns_with_observations":turns_seen,"total_turns":boundaries.total_turns},
            "limitations":"Only complete same-clock intervals wholly inside a turn are exclusive per-turn evidence. Crossing or gap events are retained separately without invented allocation; absent observations are unavailable, never zero.",
        }));
    }
    super::write_json(
        &session.dir.join("turn-measurements.json"),
        &serde_json::json!({
            "schema_version":1,"status":"observed","turns":boundaries.turns,
        "clock":boundaries.clock,"clock_domain":boundaries.clock_domain,
            "turn_end_events":boundaries.turn_end_events,"total_turns":boundaries.total_turns,
            "collectors":collectors,
        }),
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    fn boundaries() -> Boundaries {
        Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: "a".repeat(64),
            kernel_monotonic_offset_seconds: None,
            kernel_monotonic_offset_nanos: None,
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
}
