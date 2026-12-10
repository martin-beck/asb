//! Adapter-observed turn boundaries and conservative interval attribution.
use serde::{Deserialize, Serialize};

/// Equal Linux boot identities and equal monotonic namespace offsets identify
/// the same numerical clock even when Docker uses a distinct time namespace.
pub(crate) fn clock_domain() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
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
        clock_domain_from(&boot, &offsets)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn clock_domain_from(boot: &str, offsets: &str) -> Option<String> {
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
    pub completed: bool,
    pub turn_end_events: u64,
    pub total_turns: u64,
    pub turns: Vec<Turn>,
}

impl Boundaries {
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
        let source = adapter.turn_source(session);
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
            "status":if observations.is_empty() {"unavailable"} else {"partial"},
            "observations":observations,
            "source_evidence":source,
            "coverage":{"accepted_intervals":accepted,"unattributed_intervals":source.intervals_observed.saturating_sub(accepted),"turns_with_observations":turns_seen,"total_turns":boundaries.total_turns},
            "limitations":"Only complete same-clock observation intervals wholly inside a turn are attributed. Crossing intervals and whole-run totals are excluded; absent observations are unavailable, never zero.",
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

#[cfg(test)]
mod tests {
    use super::*;

    fn boundaries() -> Boundaries {
        Boundaries {
            schema_version: 1,
            clock: "CLOCK_MONOTONIC".into(),
            clock_domain: "a".repeat(64),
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
