//! Cancellable preparation rendezvous; never moves adapter sessions between threads.
use super::replica::Identity;
use crate::{Error, cassette::Compatibility};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub(crate) fn dataset_fingerprint(
    dataset: Option<&crate::workloads::session::DatasetIdentity>,
) -> Result<Option<String>, Error> {
    dataset
        .map(|dataset| serde_json::to_vec(dataset).map(|bytes| crate::cassette::digest(&bytes)))
        .transpose()
        .map_err(|error| Error::Run(error.to_string()))
}

pub(crate) fn replay_protocol_fingerprint(
    module: Option<&crate::workloads::contracts::ModuleDescriptor>,
    policy: &crate::workloads::outcome::MetricPolicy,
) -> Result<String, Error> {
    let mut identity = serde_json::json!({
        "contract":"asb-bundled-replay-v1",
        "agent_input":crate::agents::REPLAY_INPUT_CONTRACT,
        "tape_matching":crate::tape::REPLAY_MATCHING_CONTRACT,
        "material_scope":crate::workloads::session::REPLAY_MATERIAL_CONTRACT,
        "module":module,"metric_policy":policy
    });
    // SWE-bench client environment and Git dates are replay inputs. Existing
    // recordings used the image's base Python and must not be silently reused.
    if module.is_some_and(|module| module.family == "swe-bench") {
        identity["swe_client_environment"] =
            "sdk-conda-base-git-dates-and-full-object-ids-v2".into();
    }
    serde_json::to_vec(&identity)
        .map(|bytes| crate::cassette::digest(&bytes))
        .map_err(|error| Error::Run(error.to_string()))
}

/// Bind an explicitly selected normalization policy to the existing replay
/// protocol identity. The legacy digest remains byte-for-byte unchanged when
/// there is no selected policy, so old cassettes keep their existing contract.
#[cfg(test)]
pub(crate) fn replay_protocol_with_normalizers(
    legacy_digest: &str,
    policy: Option<&crate::project::replay_normalization::FrozenPolicy>,
) -> Result<String, Error> {
    let digest = policy
        .filter(|policy| !policy.normalizers.is_empty())
        .map(|policy| policy.sha256.as_str());
    replay_protocol_with_normalizer_digest(legacy_digest, digest)
}

pub(crate) fn replay_protocol_with_normalizer_digest(
    legacy_digest: &str,
    normalizer_digest: Option<&str>,
) -> Result<String, Error> {
    let Some(normalizer_digest) = normalizer_digest else {
        return Ok(legacy_digest.to_owned());
    };
    serde_json::to_vec(&serde_json::json!({
        "contract": "asb-replay-normalization-policy-v1",
        "protocol_sha256": legacy_digest,
        "normalization_sha256": normalizer_digest,
    }))
    .map(|bytes| crate::cassette::digest(&bytes))
    .map_err(|error| Error::Run(error.to_string()))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum GatePhase {
    Preparation,
    Collector,
}

// Workload/session materialization can fan out into container, package-manager,
// and agent helper processes. Keep it bounded independently from the configured
// execution concurrency: prepared replicas still wait at the launch gate and
// start their agent execution together.
const DEFAULT_PREPARATION_PARALLELISM: usize = 8;
const INTERRUPTION_REASON: &str = "ASB interruption requested; cancelling cohort admission";

struct PreparationSlots {
    active: Mutex<usize>,
    changed: Condvar,
    limit: usize,
}

impl PreparationSlots {
    fn new(total: usize, limit: usize) -> Self {
        Self {
            active: Mutex::new(0),
            changed: Condvar::new(),
            limit: total.min(limit),
        }
    }

    fn acquire(&self, gate: &Gate) -> Result<PreparationPermit<'_>, Error> {
        let mut active = self.active.lock().map_err(|_| unavailable())?;
        loop {
            if crate::interruption::requested() {
                drop(active);
                gate.abort(INTERRUPTION_REASON);
                return Err(Error::Run(INTERRUPTION_REASON.into()));
            }
            if let Some(reason) = gate.abort_reason()? {
                return Err(Error::Run(reason));
            }
            if *active < self.limit {
                *active += 1;
                return Ok(PreparationPermit { slots: self });
            }
            let (next, _) = self
                .changed
                .wait_timeout(active, Duration::from_millis(100))
                .map_err(|_| unavailable())?;
            active = next;
        }
    }

    fn release(&self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = active.saturating_sub(1);
        drop(active);
        self.changed.notify_one();
    }

    fn wake_all(&self) {
        self.changed.notify_all();
    }
}

struct PreparationPermit<'a> {
    slots: &'a PreparationSlots,
}

impl Drop for PreparationPermit<'_> {
    fn drop(&mut self) {
        self.slots.release();
    }
}

pub(crate) struct Gate {
    state: Mutex<State>,
    changed: Condvar,
    timeout: Duration,
    observer: Option<Arc<PreparationObserver>>,
    phase: GatePhase,
    preparation_slots: Option<Arc<PreparationSlots>>,
}

type PreparationObserver = dyn Fn(&Compatibility) -> Result<(), Error> + Send + Sync;

/// One actual dispatch owns both rendezvous and its immutable membership.
/// This runtime object is not deserializable and is not durable resume authority;
/// the workflow owner must publish/validate its generation before constructing it.
pub(super) struct Admission {
    claimed: std::sync::atomic::AtomicBool,
    material: Gate,
    launch: Gate,
    collectors: Gate,
    settlement: SettlementBarrier,
    cohort: crate::measurements::ExecutionCohort,
}

impl Admission {
    pub(super) fn new(
        total: usize,
        participants: Vec<usize>,
        expected: Option<Compatibility>,
        policy: crate::planning::BatchAdmissionPolicy,
    ) -> Result<Self, Error> {
        Self::from_cohort(Self::fresh_cohort(total, participants)?, expected, policy)
    }

    /// Retain the workflow's frozen cohort identity. This validates runtime
    /// shape only; the owning workflow must first verify durable admission.
    pub(super) fn from_cohort(
        cohort: crate::measurements::ExecutionCohort,
        expected: Option<Compatibility>,
        policy: crate::planning::BatchAdmissionPolicy,
    ) -> Result<Self, Error> {
        let material_timeout = policy.material_timeout_for(cohort.admitted_slots.len())?;
        Self::with_deadlines(
            cohort,
            expected,
            material_timeout,
            policy.preparation_parallelism(),
            policy.launch_timeout(),
            policy.collector_timeout(),
        )
    }

    #[cfg(test)]
    pub(super) fn for_test(
        total: usize,
        participants: Vec<usize>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::with_deadlines(
            Self::fresh_cohort(total, participants)?,
            None,
            timeout,
            DEFAULT_PREPARATION_PARALLELISM,
            timeout,
            timeout,
        )
    }

    fn fresh_cohort(
        total: usize,
        mut participants: Vec<usize>,
    ) -> Result<crate::measurements::ExecutionCohort, Error> {
        if !(1..=crate::benchmark::MAX_CONCURRENCY).contains(&total)
            || participants.is_empty()
            || participants.len() > total
        {
            return Err(Error::Input("invalid batch admission population".into()));
        }
        participants.sort_unstable();
        let mut cohort = crate::measurements::ExecutionCohort {
            id: crate::workloads::TaskIdentity::local("execution-cohort", None).attempt_id,
            selected_replicas: total,
            admitted_slots: participants,
            dispatch: None,
        };
        cohort.dispatch = Some(cohort.dispatch_for(cohort.admitted_slots[0], total)?);
        Ok(cohort)
    }

    fn with_deadlines(
        cohort: crate::measurements::ExecutionCohort,
        expected: Option<Compatibility>,
        material_timeout: Duration,
        preparation_parallelism: usize,
        launch_timeout: Duration,
        collector_timeout: Duration,
    ) -> Result<Self, Error> {
        let total = cohort.selected_replicas;
        if cohort
            .admitted_slots
            .first()
            .is_none_or(|index| !cohort.admits(*index, total))
            || cohort.dispatch.is_none()
        {
            return Err(Error::Input(
                "batch admission requires its frozen validated dispatch cohort".into(),
            ));
        }
        let material = Gate::selected_with_preparation_limit(
            total,
            &cohort.admitted_slots,
            expected,
            material_timeout,
            preparation_parallelism,
        )?;
        let launch = Gate::deferred_selected(total, &cohort.admitted_slots, launch_timeout)?;
        // A stopped target has joined `launch`; this second boundary admits
        // only replicas whose selected collectors have attached successfully.
        let collectors =
            Gate::deferred_collector_selected(total, &cohort.admitted_slots, collector_timeout)?;
        let settlement =
            SettlementBarrier::selected(total, &cohort.admitted_slots, launch_timeout)?;
        Ok(Self {
            claimed: std::sync::atomic::AtomicBool::new(false),
            material,
            launch,
            collectors,
            settlement,
            cohort,
        })
    }

    pub(super) fn observe(mut self, observer: Arc<PreparationObserver>) -> Self {
        self.material = self.material.observe(observer);
        self
    }

    pub(super) fn material(&self) -> &Gate {
        &self.material
    }
    pub(super) fn launch(&self) -> &Gate {
        &self.launch
    }
    pub(super) fn collectors(&self) -> &Gate {
        &self.collectors
    }
    pub(super) fn settlement(&self) -> &SettlementBarrier {
        &self.settlement
    }
    pub(super) fn cohort(&self) -> &crate::measurements::ExecutionCohort {
        &self.cohort
    }
    pub(super) fn count(&self) -> usize {
        self.cohort.admitted_slots.len()
    }

    pub(super) fn claim(&self) -> Result<(), Error> {
        self.claimed
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| {
                Error::Input(
                    "batch admission was already consumed; do not retry its original slots".into(),
                )
            })
    }

    pub(super) fn matches(
        &self,
        total: usize,
        reused: Option<&std::collections::BTreeMap<usize, serde_json::Value>>,
    ) -> bool {
        self.cohort.selected_replicas == total
            && !reused.is_some_and(|slots| slots.keys().any(|slot| !(1..=total).contains(slot)))
            && self
                .cohort
                .admitted_slots
                .iter()
                .copied()
                .eq((1..=total)
                    .filter(|slot| !reused.is_some_and(|slots| slots.contains_key(slot))))
    }
}

/// A second cohort boundary: no participant may enter official workload
/// grading until every admitted peer has finished its agent execution and
/// measurement collection.  Unlike preparation admission, this carries no
/// material identity; it only owns the original selected participant set.
///
/// The deadline begins with the first settled execution, so a slow benchmark
/// run does not consume the post-execution rendezvous budget.  Any failed,
/// cancelled, or panicked replica aborts the barrier and wakes its peers rather
/// than allowing an early evaluator to run or leaving a waiter stranded.
pub(crate) struct SettlementBarrier {
    state: Mutex<SettlementState>,
    changed: Condvar,
    timeout: Duration,
}

/// A member of a scheduler-admitted sweep-wide settlement cohort.  Local
/// replica identities stay local to their benchmark configuration; this maps
/// them into the immutable full-sweep population without changing preparation
/// or launch admission.
#[derive(Clone)]
pub(crate) struct SweepSettlement {
    barrier: Arc<SettlementBarrier>,
    first: usize,
    total: usize,
}

impl SweepSettlement {
    pub(crate) fn selected(
        barrier: Arc<SettlementBarrier>,
        first: usize,
        total: usize,
    ) -> Result<Self, Error> {
        if first == 0 || first > total {
            return Err(Error::Input("invalid sweep settlement member range".into()));
        }
        Ok(Self {
            barrier,
            first,
            total,
        })
    }

    pub(crate) fn arrive(&self, local: Identity) -> Result<(), Error> {
        if !local.valid()
            || self
                .first
                .checked_add(local.index - 1)
                .is_none_or(|index| index > self.total)
        {
            self.barrier
                .abort("invalid sweep-wide execution-settlement arrival");
            return Err(Error::Run(
                "invalid sweep-wide execution-settlement arrival".into(),
            ));
        }
        self.barrier.arrive(Identity {
            index: self.first + local.index - 1,
            total: self.total,
        })
    }

    pub(crate) fn abort(&self, reason: &str) {
        self.barrier.abort(reason);
    }
}

struct SettlementState {
    deadline: Option<Instant>,
    participants: Vec<bool>,
    arrived: Vec<bool>,
    released: bool,
    aborted: Option<String>,
}

impl SettlementBarrier {
    pub(crate) fn selected(
        total: usize,
        admitted: &[usize],
        timeout: Duration,
    ) -> Result<Self, Error> {
        if !(1..=crate::benchmark::MAX_CONCURRENCY).contains(&total)
            || admitted.is_empty()
            || admitted.len() > total
            || timeout.is_zero()
        {
            return Err(Error::Input("invalid execution-settlement cohort".into()));
        }
        let mut participants = vec![false; total];
        for slot in admitted {
            if !(1..=total).contains(slot) || participants[*slot - 1] {
                return Err(Error::Input(
                    "invalid or duplicate execution-settlement participant".into(),
                ));
            }
            participants[*slot - 1] = true;
        }
        Ok(Self {
            state: Mutex::new(SettlementState {
                deadline: None,
                participants,
                arrived: vec![false; total],
                released: false,
                aborted: None,
            }),
            changed: Condvar::new(),
            timeout,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(total: usize, timeout: Duration) -> Result<Self, Error> {
        Self::selected(total, &(1..=total).collect::<Vec<_>>(), timeout)
    }

    #[cfg(test)]
    pub(crate) fn wait_for_arrivals(&self, expected: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap();
        loop {
            if state.arrived.iter().filter(|arrived| **arrived).count() >= expected {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, _) = self.changed.wait_timeout(state, remaining).unwrap();
            state = next;
        }
    }

    pub(crate) fn arrive(&self, replica: Identity) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if crate::interruption::requested() {
            state
                .aborted
                .get_or_insert_with(|| INTERRUPTION_REASON.into());
            self.changed.notify_all();
            return Err(Error::Run(INTERRUPTION_REASON.into()));
        }
        if let Some(reason) = &state.aborted {
            return Err(Error::Run(reason.clone()));
        }
        if !replica.valid()
            || replica.total != state.arrived.len()
            || !state.participants[replica.index - 1]
            || state.arrived[replica.index - 1]
        {
            state
                .aborted
                .get_or_insert_with(|| "invalid or duplicate execution-settlement arrival".into());
            self.changed.notify_all();
            return Err(Error::Run(
                "invalid or duplicate execution-settlement arrival".into(),
            ));
        }
        if state.deadline.is_none() {
            state.deadline = Some(
                Instant::now()
                    .checked_add(self.timeout)
                    .ok_or_else(unavailable)?,
            );
        }
        state.arrived[replica.index - 1] = true;
        self.changed.notify_all();
        if state
            .arrived
            .iter()
            .zip(&state.participants)
            .all(|(arrived, selected)| !selected || *arrived)
        {
            if crate::interruption::requested() {
                state
                    .aborted
                    .get_or_insert_with(|| INTERRUPTION_REASON.into());
                self.changed.notify_all();
                return Err(Error::Run(INTERRUPTION_REASON.into()));
            }
            state.released = true;
            self.changed.notify_all();
        }
        loop {
            if crate::interruption::requested() {
                drop(state);
                self.abort(INTERRUPTION_REASON);
                return Err(Error::Run(INTERRUPTION_REASON.into()));
            }
            if let Some(reason) = &state.aborted {
                return Err(Error::Run(reason.clone()));
            }
            if state.released {
                return Ok(());
            }
            let deadline = state.deadline.ok_or_else(unavailable)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.aborted =
                    Some("execution-settlement cohort timed out before grading could begin".into());
                self.changed.notify_all();
                continue;
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, remaining.min(Duration::from_secs(1)))
                .map_err(|_| unavailable())?;
            state = next;
        }
    }

    pub(crate) fn abort(&self, reason: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.released && state.aborted.is_none() {
            state.aborted = Some(reason.into());
        }
        self.changed.notify_all();
    }
}

struct State {
    deadline: Option<Instant>,
    participants: Vec<bool>,
    registered: Vec<bool>,
    ready: Vec<bool>,
    identity: Option<Compatibility>,
    aborted: Option<String>,
    released: bool,
}

pub(crate) struct Arrival<'a> {
    gate: &'a Gate,
    index: usize,
    settled: bool,
    preparation_permit: Option<PreparationPermit<'a>>,
}

impl Gate {
    /// Full budget for a deferred boundary that has not necessarily armed yet.
    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    fn abort_reason(&self) -> Result<Option<String>, Error> {
        Ok(self
            .state
            .lock()
            .map_err(|_| unavailable())?
            .aborted
            .clone())
    }
    fn arm_deadline(&self) -> Result<(), Error> {
        if self.phase != GatePhase::Collector {
            return Err(Error::Run(
                "only the final collector barrier may arm a deferred deadline".into(),
            ));
        }
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if let Some(reason) = &state.aborted {
            return Err(Error::Run(reason.clone()));
        }
        if crate::interruption::requested() {
            drop(state);
            self.abort(INTERRUPTION_REASON);
            return Err(Error::Run(INTERRUPTION_REASON.into()));
        }
        if state.released {
            return Err(Error::Run(
                "shared readiness gate was already released".into(),
            ));
        }
        let armed = state.deadline.is_none();
        if armed {
            state.deadline = Some(
                Instant::now()
                    .checked_add(self.timeout)
                    .ok_or_else(unavailable)?,
            );
            self.changed.notify_all();
        }
        Ok(())
    }

    pub(crate) fn watch_collector_deadline(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if state.released || state.aborted.is_some() {
                return;
            }
            let Some(deadline) = state.deadline else {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.aborted = Some(self.timeout_reason(&state));
                self.changed.notify_all();
                return;
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, remaining.min(Duration::from_secs(1)))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = next;
        }
    }

    fn timeout_reason(&self, state: &State) -> String {
        if self.phase == GatePhase::Collector {
            let missing = state
                .participants
                .iter()
                .zip(&state.ready)
                .enumerate()
                .filter_map(|(index, (selected, ready))| {
                    (*selected && !*ready).then_some(index + 1)
                })
                .map(|index| index.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return format!(
                "shared collector readiness timed out; collector attachment or release missing for replica(s) {missing}"
            );
        }
        "batch preparation timed out; no agent was admitted".into()
    }

    pub(crate) fn expected_material(&self) -> Result<Option<String>, Error> {
        let state = self.state.lock().map_err(|_| unavailable())?;
        Ok(state
            .identity
            .as_ref()
            .map(|value| value.material_sha256.clone()))
    }
    pub(crate) fn expected_normalization(&self) -> Result<Option<Option<String>>, Error> {
        let state = self.state.lock().map_err(|_| unavailable())?;
        Ok(state
            .identity
            .as_ref()
            .map(|value| value.normalization_sha256.clone()))
    }
    pub(crate) fn new(
        total: usize,
        expected: Option<Compatibility>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        if total > crate::benchmark::MAX_CONCURRENCY {
            return Err(Error::Input("invalid preparation gate population".into()));
        }
        Self::selected(total, &(1..=total).collect::<Vec<_>>(), expected, timeout)
    }

    /// Wait for actual admitted original slots, never synthetic arrivals for
    /// reused peers. Identity.total remains the original selected concurrency.
    pub(crate) fn selected(
        total: usize,
        admitted: &[usize],
        expected: Option<Compatibility>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::selected_with_preparation_limit(
            total,
            admitted,
            expected,
            timeout,
            DEFAULT_PREPARATION_PARALLELISM,
        )
    }

    fn selected_with_preparation_limit(
        total: usize,
        admitted: &[usize],
        expected: Option<Compatibility>,
        timeout: Duration,
        preparation_parallelism: usize,
    ) -> Result<Self, Error> {
        if !(1..=crate::benchmark::MAX_CONCURRENCY).contains(&total) || timeout.is_zero() {
            return Err(Error::Input(
                "invalid preparation gate population or timeout".into(),
            ));
        }
        let mut participants = vec![false; total];
        if admitted.is_empty() || admitted.len() > total {
            return Err(Error::Input(
                "invalid preparation participant population".into(),
            ));
        }
        if !(1..=crate::benchmark::MAX_CONCURRENCY).contains(&preparation_parallelism) {
            return Err(Error::Input("invalid batch preparation parallelism".into()));
        }
        for slot in admitted {
            if !(1..=total).contains(slot) || participants[*slot - 1] {
                return Err(Error::Input(
                    "invalid or duplicate preparation participant".into(),
                ));
            }
            participants[*slot - 1] = true;
        }
        if let Some(identity) = &expected {
            identity
                .validate()
                .map_err(|error| Error::Input(error.to_string()))?;
        }
        Ok(Self {
            state: Mutex::new(State {
                deadline: Some(
                    Instant::now()
                        .checked_add(timeout)
                        .ok_or_else(|| Error::Input("preparation deadline overflows".into()))?,
                ),
                registered: vec![false; total],
                participants,
                ready: vec![false; total],
                identity: expected,
                aborted: None,
                released: false,
            }),
            changed: Condvar::new(),
            timeout,
            observer: None,
            phase: GatePhase::Preparation,
            preparation_slots: Some(Arc::new(PreparationSlots::new(
                admitted.len(),
                preparation_parallelism,
            ))),
        })
    }

    /// A separate launch budget starts at the first post-material registration.
    #[cfg(test)]
    pub(crate) fn deferred(total: usize, timeout: Duration) -> Result<Self, Error> {
        if total > crate::benchmark::MAX_CONCURRENCY {
            return Err(Error::Input("invalid preparation gate population".into()));
        }
        Self::deferred_selected(total, &(1..=total).collect::<Vec<_>>(), timeout)
    }

    pub(crate) fn deferred_selected(
        total: usize,
        admitted: &[usize],
        timeout: Duration,
    ) -> Result<Self, Error> {
        let mut gate = Self::selected(total, admitted, None, timeout)?;
        gate.state.get_mut().map_err(|_| unavailable())?.deadline = None;
        gate.preparation_slots = None;
        Ok(gate)
    }

    fn deferred_collector_selected(
        total: usize,
        admitted: &[usize],
        timeout: Duration,
    ) -> Result<Self, Error> {
        let mut gate = Self::deferred_selected(total, admitted, timeout)?;
        gate.phase = GatePhase::Collector;
        Ok(gate)
    }

    pub(crate) fn observe(mut self, observer: Arc<PreparationObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    pub(crate) fn confirmed_identity(&self) -> Result<Compatibility, Error> {
        let state = self.state.lock().map_err(|_| unavailable())?;
        if !state.released || state.aborted.is_some() {
            return Err(Error::Run("batch preparation was not confirmed".into()));
        }
        state.identity.clone().ok_or_else(unavailable)
    }

    pub(crate) fn register(&self, replica: Identity) -> Result<Arrival<'_>, Error> {
        let preparation_permit = self
            .preparation_slots
            .as_deref()
            .map(|slots| slots.acquire(self))
            .transpose()?;
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if let Some(reason) = &state.aborted {
            return Err(Error::Run(reason.clone()));
        }
        if crate::interruption::requested() {
            drop(state);
            drop(preparation_permit);
            self.abort(INTERRUPTION_REASON);
            return Err(Error::Run(INTERRUPTION_REASON.into()));
        }
        if !replica.valid()
            || replica.total != state.registered.len()
            || !state.participants[replica.index - 1]
            || state.registered[replica.index - 1]
            || state.released
        {
            state.aborted = Some("invalid or duplicate preparation slot".into());
            self.changed.notify_all();
            return Err(Error::Run("invalid or duplicate preparation slot".into()));
        }
        if state.deadline.is_none() {
            state.deadline = Some(
                Instant::now()
                    .checked_add(self.timeout)
                    .ok_or_else(unavailable)?,
            );
        }
        state.registered[replica.index - 1] = true;
        Ok(Arrival {
            gate: self,
            index: replica.index - 1,
            settled: false,
            preparation_permit,
        })
    }

    pub(super) fn abort(&self, reason: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.released && state.aborted.is_none() {
            state.aborted = Some(reason.into());
        }
        self.changed.notify_all();
        if let Some(slots) = &self.preparation_slots {
            slots.wake_all();
        }
    }
}

impl Arrival<'_> {
    /// Absolute material deadline, shared by every admitted replica.
    pub(crate) fn deadline(&self) -> Result<Instant, Error> {
        let state = self.gate.state.lock().map_err(|_| unavailable())?;
        if let Some(reason) = &state.aborted {
            return Err(Error::Run(reason.clone()));
        }
        state
            .deadline
            .filter(|deadline| *deadline > Instant::now())
            .ok_or_else(|| Error::Run("batch preparation deadline exceeded".into()))
    }

    pub(crate) fn abort(&mut self, reason: &str) {
        self.gate.abort(reason);
    }

    pub(crate) fn ready(&mut self, identity: Compatibility) -> Result<(), Error> {
        self.ready_with_legacy(identity, None)
    }

    pub(crate) fn ready_with_legacy(
        &mut self,
        mut identity: Compatibility,
        legacy_material: Option<String>,
    ) -> Result<(), Error> {
        // Preparation is complete at the material rendezvous. Release the
        // bounded setup slot before waiting for every peer at the launch gate.
        self.preparation_permit.take();
        if crate::interruption::requested() {
            self.gate.abort(INTERRUPTION_REASON);
            return Err(Error::Run(INTERRUPTION_REASON.into()));
        }
        let mut state = self.gate.state.lock().map_err(|_| unavailable())?;
        if let (Some(expected), Some(legacy)) = (&state.identity, legacy_material)
            && expected != &identity
        {
            let mut alternate = identity.clone();
            alternate.material_sha256 = legacy;
            if &alternate == expected {
                identity = alternate;
            }
        }
        if let Some(reason) = &state.aborted {
            return Err(Error::Run(reason.clone()));
        }
        if crate::interruption::requested() {
            drop(state);
            self.gate.abort(INTERRUPTION_REASON);
            return Err(Error::Run(INTERRUPTION_REASON.into()));
        }
        let deadline = state.deadline.ok_or_else(unavailable)?;
        if Instant::now() >= deadline && !state.released {
            state.aborted = Some(self.gate.timeout_reason(&state));
        } else if self.settled || state.ready[self.index] {
            state.aborted = Some("preparation slot arrived more than once".into());
        } else if let Err(error) = identity.validate() {
            state.aborted = Some(error.to_string());
        } else if state
            .identity
            .as_ref()
            .is_some_and(|expected| expected != &identity)
        {
            state.aborted =
                Some("prepared workload material or prompt differs within/across batches".into());
        } else {
            state.identity.get_or_insert(identity);
            state.ready[self.index] = true;
            if state
                .ready
                .iter()
                .zip(&state.participants)
                .all(|(ready, selected)| !selected || *ready)
                && state.aborted.is_none()
            {
                // Publication can block: do not hold the coordination mutex while
                // writing it, so peers can still time out and abort admission.
                let identity = state.identity.clone().ok_or_else(unavailable)?;
                drop(state);
                let published = self
                    .gate
                    .observer
                    .as_ref()
                    .map_or(Ok(()), |observe| observe(&identity));
                state = self.gate.state.lock().map_err(|_| unavailable())?;
                if state.aborted.is_none() {
                    if crate::interruption::requested() {
                        state.aborted = Some(INTERRUPTION_REASON.into());
                    } else if let Err(error) = published {
                        state.aborted =
                            Some(format!("cannot publish prepared batch identity: {error}"));
                    } else if Instant::now() >= deadline {
                        state.aborted = Some(self.gate.timeout_reason(&state));
                    } else {
                        state.released = true;
                    }
                }
            }
        }
        self.gate.changed.notify_all();
        loop {
            if crate::interruption::requested() {
                drop(state);
                self.gate.abort(INTERRUPTION_REASON);
                return Err(Error::Run(INTERRUPTION_REASON.into()));
            }
            if let Some(reason) = &state.aborted {
                return Err(Error::Run(reason.clone()));
            }
            if state.released {
                self.settled = true;
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.aborted = Some(self.gate.timeout_reason(&state));
                self.gate.changed.notify_all();
                continue;
            }
            let (next, _) = self
                .gate
                .changed
                .wait_timeout(state, remaining.min(Duration::from_secs(1)))
                .map_err(|_| unavailable())?;
            state = next;
        }
    }
}

/// The runner binds verified material once; adapters cannot fabricate identity.
pub(crate) struct LaunchAdmission<'a> {
    arrival: Mutex<Arrival<'a>>,
    identity: Compatibility,
}

impl<'a> LaunchAdmission<'a> {
    pub(crate) fn new(
        gate: &'a Gate,
        replica: Identity,
        identity: Compatibility,
    ) -> Result<Self, Error> {
        Ok(Self {
            arrival: Mutex::new(gate.register(replica)?),
            identity,
        })
    }
}

impl crate::workloads::session::LaunchReadiness for LaunchAdmission<'_> {
    fn ready(&self) -> Result<(), String> {
        self.arrival
            .lock()
            .map_err(|_| unavailable().to_string())?
            .ready(self.identity.clone())
            .map_err(|error| error.to_string())
    }
    fn abort(&self) {
        self.arrival
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort("replica failed before shared launch readiness");
    }
    fn abort_with_reason(&self, reason: &str) {
        self.arrival
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort(reason);
    }
    fn remaining(&self) -> Result<Duration, String> {
        let arrival = self.arrival.lock().map_err(|_| unavailable().to_string())?;
        let state = arrival
            .gate
            .state
            .lock()
            .map_err(|_| unavailable().to_string())?;
        if let Some(reason) = &state.aborted {
            return Err(reason.clone());
        }
        state
            .deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| "shared launch preparation deadline exceeded".into())
    }
}

/// A final release boundary whose deadline starts only after a replica has
/// attached its collector set. Unlike target launch admission, registration is
/// deliberately deferred: workload preparation must not consume the bounded
/// post-attachment release budget.
pub(crate) struct CollectorAdmission<'a> {
    gate: &'a Gate,
    replica: Identity,
    identity: Compatibility,
    arrival: Mutex<Option<Arrival<'a>>>,
}

impl<'a> CollectorAdmission<'a> {
    pub(crate) fn new(gate: &'a Gate, replica: Identity, identity: Compatibility) -> Self {
        Self {
            gate,
            replica,
            identity,
            arrival: Mutex::new(None),
        }
    }
}

impl crate::workloads::session::LaunchReadiness for CollectorAdmission<'_> {
    fn arm(&self) -> Result<(), String> {
        self.gate.arm_deadline().map_err(|error| error.to_string())
    }

    fn ready(&self) -> Result<(), String> {
        let mut arrival = self.arrival.lock().map_err(|_| unavailable().to_string())?;
        if arrival.is_none() {
            *arrival = Some(
                self.gate
                    .register(self.replica)
                    .map_err(|error| error.to_string())?,
            );
        }
        arrival
            .as_mut()
            .expect("registered collector arrival")
            .ready(self.identity.clone())
            .map_err(|error| error.to_string())
    }

    fn abort(&self) {
        self.gate
            .abort("replica failed before shared collector readiness");
    }
    fn abort_with_reason(&self, reason: &str) {
        self.gate.abort(reason);
    }

    fn remaining(&self) -> Result<Duration, String> {
        let state = self
            .gate
            .state
            .lock()
            .map_err(|_| unavailable().to_string())?;
        if let Some(reason) = &state.aborted {
            return Err(reason.clone());
        }
        state
            .deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| "shared collector readiness deadline has not started".into())
    }
}

impl Drop for Arrival<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.abort(&format!(
                "replica {} left before batch preparation completed",
                self.index + 1
            ));
        }
    }
}

fn unavailable() -> Error {
    Error::Run("batch preparation coordination was interrupted".into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn normalization_policy_changes_protocol_identity_but_absence_is_legacy() {
        use crate::project::replay_normalization::{FrozenNormalizer, FrozenPolicy};
        let legacy = crate::cassette::digest(b"legacy protocol");
        let empty = FrozenPolicy {
            normalizers: Vec::new(),
            sha256: "a".repeat(64),
        };
        assert_eq!(
            super::replay_protocol_with_normalizers(&legacy, None).unwrap(),
            legacy
        );
        assert_eq!(
            super::replay_protocol_with_normalizers(&legacy, Some(&empty)).unwrap(),
            legacy
        );
        let mut policy = FrozenPolicy {
            normalizers: vec![FrozenNormalizer {
                id: "one".into(),
                source: b"one".to_vec(),
                sha256: "b".repeat(64),
                selectors: Default::default(),
            }],
            sha256: "c".repeat(64),
        };
        let bound = super::replay_protocol_with_normalizers(&legacy, Some(&policy)).unwrap();
        assert_ne!(bound, legacy);
        policy.sha256 = "d".repeat(64);
        assert_ne!(
            super::replay_protocol_with_normalizers(&legacy, Some(&policy)).unwrap(),
            bound
        );
    }
    use super::*;
    #[cfg(unix)]
    #[test]
    fn interrupted_prepared_workload_cancels_and_wakes_stalled_sibling() {
        struct Prepared(std::sync::mpsc::Sender<()>);
        impl crate::workloads::WorkloadSession for Prepared {
            fn invocation(&self) -> &crate::workloads::session::TaskInvocation {
                unreachable!()
            }
            fn evaluation_kind(&self) -> crate::workloads::KnownEvaluationKind {
                crate::workloads::KnownEvaluationKind::Ungraded
            }
            fn baseline_passed(&self) -> Option<bool> {
                None
            }
            fn evaluate(&mut self, _: &str) -> Result<crate::workloads::Evaluation, String> {
                unreachable!()
            }
            fn cancel_prepared(&mut self) -> Result<(), String> {
                self.0.send(()).unwrap();
                Ok(())
            }
        }
        let gate = Gate::selected_with_preparation_limit(
            4,
            &[1, 2, 3, 4],
            None,
            Duration::from_secs(30),
            2,
        )
        .unwrap();
        let interrupt = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (cancel_tx, cancel_rx) = mpsc::channel();
        let (peer_tx, peer_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let stalled = gate.register(Identity { index: 2, total: 4 }).unwrap();
            let prepared_gate = &gate;
            let prepared_interrupt = Arc::clone(&interrupt);
            let prepared = scope.spawn(move || {
                let mut arrival = Some(
                    prepared_gate
                        .register(Identity { index: 1, total: 4 })
                        .unwrap(),
                );
                crate::interruption::request_from_for_test(prepared_interrupt);
                let error = arrival.as_mut().unwrap().ready(material()).unwrap_err();
                let _ = super::super::attempt::cancel_prepared(
                    error,
                    &mut arrival,
                    &mut Prepared(cancel_tx),
                );
                crate::interruption::clear_for_test();
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while !gate.state.lock().unwrap().registered[0] {
                assert!(
                    Instant::now() < deadline,
                    "prepared replica did not register"
                );
                std::thread::yield_now();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while !gate.state.lock().unwrap().ready[0] {
                assert!(
                    Instant::now() < deadline,
                    "prepared replica did not enter the gate wait"
                );
                std::thread::yield_now();
            }
            let stalled_second = gate.register(Identity { index: 3, total: 4 }).unwrap();
            let peer = scope.spawn(|| {
                peer_tx
                    .send(gate.register(Identity { index: 4, total: 4 }).is_err())
                    .unwrap();
            });
            interrupt.store(true, std::sync::atomic::Ordering::Release);
            cancel_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(peer_rx.recv_timeout(Duration::from_secs(2)).unwrap());
            drop(stalled_second);
            drop(stalled);
            prepared.join().unwrap();
            peer.join().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_final_settlement_arrival_never_releases_waiters() {
        let barrier = SettlementBarrier::for_test(2, Duration::from_secs(30)).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                done_tx
                    .send(barrier.arrive(Identity { index: 1, total: 2 }))
                    .unwrap();
            });
            assert!(barrier.wait_for_arrivals(1, Duration::from_secs(2)));
            let interrupting = scope.spawn(|| {
                crate::interruption::request_for_test();
                let result = barrier.arrive(Identity { index: 2, total: 2 });
                crate::interruption::clear_for_test();
                result
            });
            assert!(interrupting.join().unwrap().is_err());
            assert!(
                done_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .is_err()
            );
            peer.join().unwrap();
            assert!(!barrier.state.lock().unwrap().released);
        });
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_permit_wait_aborts_ready_peer() {
        let gate =
            Gate::selected_with_preparation_limit(2, &[1, 2], None, Duration::from_secs(30), 1)
                .unwrap();
        let held = gate.register(Identity { index: 1, total: 2 }).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                crate::interruption::request_for_test();
                let result = gate.register(Identity { index: 2, total: 2 });
                crate::interruption::clear_for_test();
                result.is_err()
            });
            assert!(waiter.join().unwrap());
            assert!(
                gate.abort_reason()
                    .unwrap()
                    .unwrap()
                    .contains("interruption")
            );
        });
        drop(held);
    }

    #[test]
    fn admission_deadline_is_existing_bounded_gate_and_rejects_abort_or_expiry() {
        let gate = Gate::selected(1, &[1], None, Duration::from_secs(30)).unwrap();
        let mut arrival = gate.register(Identity { index: 1, total: 1 }).unwrap();
        let deadline = arrival.deadline().unwrap();
        assert!(deadline > Instant::now());
        assert_eq!(deadline, arrival.deadline().unwrap());
        arrival.abort("fixture admission cancelled");
        assert!(
            arrival
                .deadline()
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );

        let gate = Gate::selected(1, &[1], None, Duration::from_secs(30)).unwrap();
        let arrival = gate.register(Identity { index: 1, total: 1 }).unwrap();
        gate.state.lock().unwrap().deadline = Some(Instant::now());
        assert!(
            arrival
                .deadline()
                .unwrap_err()
                .to_string()
                .contains("deadline")
        );
    }

    #[test]
    fn swe_client_environment_changes_only_swe_replay_identity() {
        let policy = crate::workloads::outcome::MetricPolicy::default();
        for (name, changed) in [("swe-bench-lite", true), ("terminal-bench-1.0", false)] {
            let module = crate::workloads::descriptor(name).unwrap();
            let legacy = serde_json::json!({
                "contract":"asb-bundled-replay-v1",
                "agent_input":crate::agents::REPLAY_INPUT_CONTRACT,
                "tape_matching":crate::tape::REPLAY_MATCHING_CONTRACT,
                "material_scope":crate::workloads::session::REPLAY_MATERIAL_CONTRACT,
                "module":module,"metric_policy":policy
            });
            let old = crate::cassette::digest(&serde_json::to_vec(&legacy).unwrap());
            let current = replay_protocol_fingerprint(Some(&module), &policy).unwrap();
            assert_eq!(current != old, changed, "{name}");
        }
    }
    #[test]
    fn replica_spawn_failure_releases_waiting_material_and_launch_gates() {
        let material_gate = Gate::new(2, None, Duration::from_secs(30)).unwrap();
        let launch_gate = Gate::new(2, None, Duration::from_secs(30)).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut arrival = material_gate
                    .register(Identity { index: 1, total: 2 })
                    .unwrap();
                ready_tx.send(()).unwrap();
                done_tx.send(arrival.ready(material()).is_err()).unwrap();
            });
            ready_rx.recv().unwrap();
            super::super::abort_replica_gates(
                super::super::RunOptions {
                    preparation_gate: Some(&material_gate),
                    launch_gate: Some(&launch_gate),
                    ..Default::default()
                },
                "cannot start benchmark replica 2",
            );
            assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
            assert!(
                launch_gate
                    .register(Identity { index: 1, total: 2 })
                    .is_err()
            );
        });
    }

    #[test]
    fn material_preparation_is_throttled_before_the_shared_launch_gate() {
        let gate = Gate::new(9, None, Duration::from_secs(5)).unwrap();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (ninth_tx, ninth_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let gate = &gate;
            for index in 1..=DEFAULT_PREPARATION_PARALLELISM {
                let release = Arc::clone(&release);
                let entered_tx = entered_tx.clone();
                scope.spawn(move || {
                    let mut arrival = gate
                        .register(Identity { index, total: 9 })
                        .expect("initial preparation slot is admitted");
                    entered_tx.send(()).unwrap();
                    let (lock, changed) = &*release;
                    let held = lock.lock().unwrap();
                    drop(changed.wait_while(held, |released| !*released).unwrap());
                    arrival.ready(material()).unwrap();
                });
            }
            for _ in 0..DEFAULT_PREPARATION_PARALLELISM {
                entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            }
            scope.spawn(move || {
                let mut arrival = gate
                    .register(Identity { index: 9, total: 9 })
                    .expect("released preparation slot is admitted");
                ninth_tx.send(()).unwrap();
                arrival.ready(material()).unwrap();
            });
            assert!(ninth_rx.recv_timeout(Duration::from_millis(100)).is_err());
            let (lock, changed) = &*release;
            *lock.lock().unwrap() = true;
            changed.notify_all();
            ninth_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        });
    }

    #[test]
    fn preparation_waiter_keeps_the_original_abort_reason() {
        let gate = Gate::new(9, None, Duration::from_secs(5)).unwrap();
        let mut held = Vec::new();
        for index in 1..=DEFAULT_PREPARATION_PARALLELISM {
            held.push(gate.register(Identity { index, total: 9 }).unwrap());
        }
        let (result_tx, result_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                result_tx
                    .send(gate.register(Identity { index: 9, total: 9 }))
                    .unwrap();
            });
            std::thread::sleep(Duration::from_millis(50));
            held[0].abort("fixture preparation failure");
            let error = match result_rx.recv_timeout(Duration::from_secs(1)).unwrap() {
                Ok(_) => panic!("aborted preparation queue must reject the waiter"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("fixture preparation failure"));
        });
    }

    #[test]
    fn deferred_launch_gate_has_no_preparation_throttle() {
        let gate = Gate::deferred(9, Duration::from_secs(5)).unwrap();
        let arrivals = (1..=9)
            .map(|index| gate.register(Identity { index, total: 9 }))
            .collect::<Result<Vec<_>, _>>()
            .expect("all launch slots register without preparation queueing");
        assert_eq!(arrivals.len(), 9);
    }

    #[test]
    fn settlement_barrier_holds_grading_until_every_execution_has_arrived() {
        let barrier = SettlementBarrier::for_test(2, Duration::from_secs(3)).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                entered_tx.send(()).unwrap();
                barrier
                    .arrive(Identity { index: 1, total: 2 })
                    .expect("first settled execution is released after its peer settles");
                released_tx.send(()).unwrap();
            });
            entered_rx.recv().unwrap();
            // This models the evaluator entry point. It must remain blocked
            // while replica 2 is still executing/collecting measurements.
            assert!(released_rx.recv_timeout(Duration::from_millis(50)).is_err());
            barrier
                .arrive(Identity { index: 2, total: 2 })
                .expect("second settled execution releases the cohort");
            released_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        });
    }

    #[test]
    fn settlement_barrier_failure_releases_waiters_without_grading() {
        let barrier = SettlementBarrier::for_test(2, Duration::from_secs(3)).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                entered_tx.send(()).unwrap();
                result_tx
                    .send(barrier.arrive(Identity { index: 1, total: 2 }))
                    .unwrap();
            });
            entered_rx.recv().unwrap();
            barrier.abort("replica 2 failed while settling execution evidence");
            let error = result_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .expect_err("failed peers must not authorize early grading");
            assert!(
                error
                    .to_string()
                    .contains("replica 2 failed while settling execution evidence")
            );
        });
    }

    #[test]
    fn sweep_settlement_maps_distinct_configuration_slots_into_one_cohort() {
        let barrier = Arc::new(SettlementBarrier::for_test(3, Duration::from_secs(2)).unwrap());
        let first = SweepSettlement::selected(barrier.clone(), 1, 3).unwrap();
        let second = SweepSettlement::selected(barrier, 2, 3).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                first.arrive(Identity { index: 1, total: 1 }).unwrap();
                sender.send(()).unwrap();
            });
            assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
            let second_first = second.clone();
            scope.spawn(move || {
                second_first
                    .arrive(Identity { index: 1, total: 2 })
                    .unwrap();
            });
            std::thread::sleep(Duration::from_millis(50));
            second.arrive(Identity { index: 2, total: 2 }).unwrap();
            receiver.recv_timeout(Duration::from_secs(1)).unwrap();
        });
    }

    #[test]
    fn sweep_settlement_abort_wakes_waiting_peer_without_timeout() {
        let barrier = Arc::new(SettlementBarrier::for_test(2, Duration::from_secs(2)).unwrap());
        let first = SweepSettlement::selected(barrier.clone(), 1, 2).unwrap();
        let second = SweepSettlement::selected(barrier, 2, 2).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                sender
                    .send(first.arrive(Identity { index: 1, total: 1 }))
                    .unwrap();
            });
            std::thread::sleep(Duration::from_millis(50));
            second.abort("fixture ordinary configuration failure");
            let failure = receiver.recv_timeout(Duration::from_millis(500)).unwrap();
            assert!(
                failure
                    .unwrap_err()
                    .to_string()
                    .contains("ordinary configuration failure")
            );
        });
    }

    #[test]
    fn distinct_sweep_repeat_cohorts_do_not_cross_release() {
        let first = Arc::new(SettlementBarrier::for_test(2, Duration::from_secs(2)).unwrap());
        let second = Arc::new(SettlementBarrier::for_test(2, Duration::from_secs(2)).unwrap());
        let first_a = SweepSettlement::selected(first.clone(), 1, 2).unwrap();
        let first_b = SweepSettlement::selected(first, 2, 2).unwrap();
        let second_a = SweepSettlement::selected(second.clone(), 1, 2).unwrap();
        let second_b = SweepSettlement::selected(second, 2, 2).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                sender
                    .send(first_a.arrive(Identity { index: 1, total: 1 }))
                    .unwrap();
            });
            std::thread::sleep(Duration::from_millis(50));
            scope.spawn(move || {
                let _ = second_a.arrive(Identity { index: 1, total: 1 });
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(receiver.recv_timeout(Duration::from_millis(100)).is_err());
            first_b.arrive(Identity { index: 1, total: 1 }).unwrap();
            receiver
                .recv_timeout(Duration::from_millis(500))
                .unwrap()
                .unwrap();
            second_b.abort("fixture closes unused second cohort");
        });
    }

    #[test]
    fn replica_panic_before_registration_aborts_waiting_peer_and_keeps_output() {
        let gate = Gate::new(2, None, Duration::from_secs(30)).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut arrival = gate.register(Identity { index: 1, total: 2 }).unwrap();
                ready_tx.send(()).unwrap();
                done_tx.send(arrival.ready(material()).is_err()).unwrap();
            });
            ready_rx.recv().unwrap();
            let (index, result, output) = super::super::run_replica_catching(
                1,
                super::super::RunOptions {
                    preparation_gate: Some(&gate),
                    ..Default::default()
                },
                |output| {
                    output.extend_from_slice(b"prior output");
                    panic!("injected replica failure before registration");
                },
            );
            assert_eq!(index, 1);
            assert!(result.unwrap_err().to_string().contains("replica 2"));
            assert_eq!(output, b"prior output");
            assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        });
    }
    #[test]
    fn owned_admission_keeps_both_gates_on_actual_original_participants() {
        let observed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = observed.clone();
        let admission = Admission::for_test(4, vec![4, 2], Duration::from_secs(5))
            .unwrap()
            .observe(Arc::new(move |_| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }));
        let reused = std::collections::BTreeMap::from([
            (1, serde_json::Value::Null),
            (3, serde_json::Value::Null),
        ]);
        assert_eq!(admission.cohort().admitted_slots, vec![2, 4]);
        assert_eq!(admission.count(), 2);
        assert!(admission.matches(4, Some(&reused)));
        assert!(!admission.matches(2, Some(&reused)));
        assert!(!admission.matches(4, None));
        for gate in [admission.material(), admission.launch()] {
            let state = gate.state.lock().unwrap();
            assert_eq!(state.participants, vec![false, true, false, true]);
            assert_eq!(state.registered, vec![false; 4]);
            assert_eq!(state.ready, vec![false; 4]);
        }
        std::thread::scope(|scope| {
            let handles: Vec<_> = [2, 4]
                .into_iter()
                .map(|index| {
                    let admission = &admission;
                    scope.spawn(move || {
                        let replica = Identity { index, total: 4 };
                        admission
                            .material()
                            .register(replica)
                            .unwrap()
                            .ready(material())
                            .unwrap();
                        admission
                            .launch()
                            .register(replica)
                            .unwrap()
                            .ready(material())
                            .unwrap();
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
        assert_eq!(observed.load(std::sync::atomic::Ordering::SeqCst), 1);
        for gate in [admission.material(), admission.launch()] {
            let state = gate.state.lock().unwrap();
            assert_eq!(state.registered, vec![false, true, false, true]);
            assert_eq!(state.ready, vec![false, true, false, true]);
            assert!(state.released);
        }
        for (total, members) in [
            (0, vec![1]),
            (crate::benchmark::MAX_CONCURRENCY + 1, vec![1]),
            (4, vec![]),
            (4, vec![2, 2]),
            (4, vec![0, 2]),
            (4, vec![2, 5]),
        ] {
            assert!(Admission::for_test(total, members, Duration::from_secs(1)).is_err());
        }
    }

    #[test]
    fn owned_admission_arms_runtime_gates_without_reminting_frozen_cohort() {
        let original = Admission::new(
            4,
            vec![2, 4],
            None,
            crate::planning::BatchAdmissionPolicy::current(),
        )
        .unwrap();
        let frozen = original.cohort().clone();
        let admission = Admission::from_cohort(
            frozen.clone(),
            Some(material()),
            crate::planning::BatchAdmissionPolicy::current(),
        )
        .unwrap();
        assert_eq!(admission.cohort(), &frozen);
        assert!(
            admission
                .material()
                .state
                .lock()
                .unwrap()
                .deadline
                .is_some()
        );
        assert!(admission.launch().state.lock().unwrap().deadline.is_none());
        admission.claim().unwrap();
        assert!(admission.claim().is_err());
        // In-memory state belongs to this runtime activation, not the earlier
        // planner's temporary object with the same frozen metadata.
        assert!(original.claim().is_ok());
        for change in ["unknown", "population", "members", "id"] {
            let mut forged = frozen.clone();
            match change {
                "unknown" => forged.dispatch = None,
                "population" => forged.selected_replicas = 2,
                "members" => forged.admitted_slots = vec![4, 2],
                "id" => forged.id = "not/a/cohort".into(),
                _ => unreachable!(),
            }
            assert!(
                Admission::from_cohort(
                    forged,
                    None,
                    crate::planning::BatchAdmissionPolicy::current()
                )
                .is_err(),
                "{change}"
            );
        }
    }
    use std::sync::mpsc;

    fn material() -> Compatibility {
        Compatibility {
            agent: "agent".into(),
            provider: "provider".into(),
            model: "model".into(),
            workload: "workload".into(),
            task: "task".into(),
            dataset_sha256: None,
            prompt_sha256: "a".repeat(64),
            material_sha256: "b".repeat(64),
            protocol_sha256: None,
            normalization_sha256: None,
        }
    }

    #[test]
    fn expected_material_is_available_before_any_arrival() {
        let expected = material();
        let gate = Gate::new(1, Some(expected.clone()), Duration::from_secs(1)).unwrap();
        assert_eq!(
            gate.expected_material().unwrap(),
            Some(expected.material_sha256)
        );
        let empty = Gate::new(1, None, Duration::from_secs(1)).unwrap();
        assert_eq!(empty.expected_material().unwrap(), None);
    }

    #[test]
    fn replay_material_mismatch_is_rejected_at_admission() {
        let expected = material();
        let gate = Gate::new(1, Some(expected.clone()), Duration::from_secs(1)).unwrap();
        let mut changed = expected;
        changed.material_sha256 = "c".repeat(64);
        let mut arrival = gate.register(Identity { index: 1, total: 1 }).unwrap();
        let error = arrival.ready(changed).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("prepared workload material or prompt differs")
        );
    }

    #[test]
    fn legacy_material_only_matches_the_exact_expected_compatibility() {
        let mut expected = material();
        expected.material_sha256 = "a".repeat(64);
        let gate = Gate::new(1, Some(expected.clone()), Duration::from_secs(1)).unwrap();
        let mut arrival = gate.register(Identity { index: 1, total: 1 }).unwrap();
        arrival
            .ready_with_legacy(material(), Some("a".repeat(64)))
            .unwrap();
        assert_eq!(gate.confirmed_identity().unwrap(), expected);

        let gate = Gate::new(1, Some(expected.clone()), Duration::from_secs(1)).unwrap();
        let mut changed = material();
        changed.model = "different".into();
        let mut arrival = gate.register(Identity { index: 1, total: 1 }).unwrap();
        assert!(
            arrival
                .ready_with_legacy(changed, Some("a".repeat(64)))
                .is_err()
        );

        let gate = Gate::new(1, None, Duration::from_secs(1)).unwrap();
        let mut arrival = gate.register(Identity { index: 1, total: 1 }).unwrap();
        arrival
            .ready_with_legacy(material(), Some("a".repeat(64)))
            .unwrap();
        assert_eq!(gate.confirmed_identity().unwrap(), material());
    }

    #[test]
    fn noncontiguous_original_slots_release_only_after_genuine_subset_arrivals() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for deferred in [false, true] {
            let observations = Arc::new(AtomicUsize::new(0));
            let counter = observations.clone();
            let gate = if deferred {
                Gate::deferred_selected(4, &[2, 4], Duration::from_secs(3)).unwrap()
            } else {
                Gate::selected(4, &[2, 4], Some(material()), Duration::from_secs(3)).unwrap()
            }
            .observe(Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }));
            std::thread::scope(|scope| {
                let mut first = gate.register(Identity { index: 2, total: 4 }).unwrap();
                let (tx, rx) = mpsc::channel();
                scope.spawn(move || {
                    first.ready(material()).unwrap();
                    tx.send(()).unwrap();
                });
                assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
                assert_eq!(observations.load(Ordering::SeqCst), 0);
                gate.register(Identity { index: 4, total: 4 })
                    .unwrap()
                    .ready(material())
                    .unwrap();
                rx.recv_timeout(Duration::from_secs(1)).unwrap();
            });
            assert_eq!(gate.confirmed_identity().unwrap(), material());
            assert_eq!(observations.load(Ordering::SeqCst), 1);
            let state = gate.state.lock().unwrap();
            assert_eq!(state.registered, [false, true, false, true]);
            assert_eq!(state.ready, [false, true, false, true]);
        }
    }

    #[test]
    fn subset_gate_rejects_nonmembers_duplicate_or_renumbered_original_slots() {
        for admitted in [vec![], vec![0], vec![5], vec![2, 2]] {
            assert!(Gate::selected(4, &admitted, None, Duration::from_secs(1)).is_err());
        }
        for bad in [
            Identity { index: 1, total: 4 },
            Identity { index: 2, total: 2 },
            Identity { index: 2, total: 4 },
        ] {
            let gate = Gate::selected(4, &[2, 4], None, Duration::from_secs(1)).unwrap();
            let mut first = gate.register(Identity { index: 2, total: 4 }).unwrap();
            assert!(gate.register(bad).is_err());
            assert!(first.ready(material()).is_err());
            assert!(gate.confirmed_identity().is_err());
        }
    }

    #[test]
    fn subset_failure_or_expiry_cannot_release_waiting_original_peers() {
        for timeout in [false, true] {
            let gate =
                Gate::selected(4, &[2, 4], Some(material()), Duration::from_secs(3)).unwrap();
            let mut first = gate.register(Identity { index: 2, total: 4 }).unwrap();
            let mut second = gate.register(Identity { index: 4, total: 4 }).unwrap();
            if timeout {
                gate.state.lock().unwrap().deadline = Some(Instant::now() - Duration::from_secs(1));
            } else {
                second.abort("pending original slot failed before readiness");
            }
            assert!(first.ready(material()).is_err());
            assert!(second.ready(material()).is_err());
            assert!(gate.confirmed_identity().is_err());
        }
    }

    #[test]
    fn no_agent_admitted_until_all_material_matches() {
        let gate = Gate::new(2, None, Duration::from_secs(3)).unwrap();
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            let mut first = gate.register(Identity { index: 1, total: 2 }).unwrap();
            scope.spawn(move || {
                first.ready(material()).unwrap();
                tx.send(()).unwrap();
            });
            assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
            gate.register(Identity { index: 2, total: 2 })
                .unwrap()
                .ready(material())
                .unwrap();
            rx.recv_timeout(Duration::from_secs(1)).unwrap();
        });
    }

    #[test]
    fn launch_deadline_arms_once_after_material_and_never_restarts_for_siblings() {
        use crate::workloads::session::LaunchReadiness;
        let gate = Gate::deferred(2, Duration::from_secs(1800)).unwrap();
        assert!(gate.state.lock().unwrap().deadline.is_none());
        let first =
            LaunchAdmission::new(&gate, Identity { index: 1, total: 2 }, material()).unwrap();
        let deadline = gate.state.lock().unwrap().deadline.unwrap();
        let second =
            LaunchAdmission::new(&gate, Identity { index: 2, total: 2 }, material()).unwrap();
        assert_eq!(gate.state.lock().unwrap().deadline, Some(deadline));
        assert!(first.remaining().unwrap() > Duration::from_secs(1700));
        gate.state.lock().unwrap().deadline = Some(Instant::now() - Duration::from_secs(1));
        assert!(first.remaining().is_err());
        assert!(second.ready().is_err());
        assert!(first.ready().is_err());
        assert!(gate.confirmed_identity().is_err());
    }

    #[test]
    fn collector_deadline_starts_after_verified_targets_before_attachment() {
        use crate::workloads::session::LaunchReadiness;
        let gate = Gate::deferred_collector_selected(2, &[1, 2], Duration::from_secs(3)).unwrap();
        let first = CollectorAdmission::new(&gate, Identity { index: 1, total: 2 }, material());
        let second = CollectorAdmission::new(&gate, Identity { index: 2, total: 2 }, material());
        assert!(gate.state.lock().unwrap().deadline.is_none());
        first.arm().unwrap();
        assert!(gate.state.lock().unwrap().deadline.is_some());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                entered_tx.send(()).unwrap();
                done_tx.send(first.ready()).unwrap();
            });
            entered_rx.recv().unwrap();
            second.ready().unwrap();
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .unwrap();
        });
    }

    #[test]
    fn collector_attachment_deadline_rejects_a_replica_that_never_arrives() {
        use crate::workloads::session::LaunchReadiness;
        let gate =
            Gate::deferred_collector_selected(2, &[1, 2], Duration::from_millis(40)).unwrap();
        let first = CollectorAdmission::new(&gate, Identity { index: 1, total: 2 }, material());
        let _second = CollectorAdmission::new(&gate, Identity { index: 2, total: 2 }, material());
        first.arm().unwrap();
        let error = first.ready().unwrap_err();
        assert!(error.contains("timed out"));
    }

    #[test]
    fn collector_watchdog_aborts_when_every_replica_stalls_before_arrival() {
        use crate::workloads::session::LaunchReadiness;
        let gate =
            Gate::deferred_collector_selected(2, &[1, 2], Duration::from_millis(40)).unwrap();
        let first = CollectorAdmission::new(&gate, Identity { index: 1, total: 2 }, material());
        std::thread::scope(|scope| {
            scope.spawn(|| gate.watch_collector_deadline());
            first.arm().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let error = first.remaining().unwrap_err();
            assert!(error.contains("shared collector readiness timed out"));
            assert!(error.contains("replica(s) 1, 2"));
        });
    }

    #[test]
    fn late_readiness_and_duplicate_registration_preserve_first_failure() {
        let gate = Gate::deferred(2, Duration::from_secs(1800)).unwrap();
        let mut first = gate.register(Identity { index: 1, total: 2 }).unwrap();
        let mut second = gate.register(Identity { index: 2, total: 2 }).unwrap();
        first.abort("original preparation failure");
        gate.state.lock().unwrap().deadline = Some(Instant::now() - Duration::from_secs(1));
        assert!(
            second
                .ready(material())
                .unwrap_err()
                .to_string()
                .contains("original preparation failure")
        );
        let error = match gate.register(Identity { index: 2, total: 2 }) {
            Ok(_) => panic!("aborted launch cannot register another slot"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("original preparation failure"));
    }

    #[test]
    fn early_return_panic_mismatch_duplicate_and_timeout_abort_waiters() {
        for fault in ["return", "panic", "mismatch", "duplicate", "timeout"] {
            let gate = Gate::new(2, None, Duration::from_millis(200)).unwrap();
            std::thread::scope(|scope| {
                let mut first = gate.register(Identity { index: 1, total: 2 }).unwrap();
                let waiter = scope.spawn(move || first.ready(material()));
                if fault != "timeout" {
                    let mut second = gate.register(Identity { index: 2, total: 2 }).unwrap();
                    match fault {
                        "return" => drop(second),
                        "panic" => {
                            assert!(
                                scope
                                    .spawn(move || {
                                        let _guard = second;
                                        panic!("fixture");
                                    })
                                    .join()
                                    .is_err()
                            );
                        }
                        "mismatch" => {
                            let mut value = material();
                            value.material_sha256 = "c".repeat(64);
                            assert!(second.ready(value).is_err());
                        }
                        "duplicate" => {
                            assert!(gate.register(Identity { index: 2, total: 2 }).is_err());
                            drop(second);
                        }
                        _ => unreachable!(),
                    }
                }
                assert!(waiter.join().unwrap().is_err(), "{fault}");
            });
            assert!(gate.register(Identity { index: 2, total: 2 }).is_err());
        }
    }

    #[test]
    fn reference_from_earlier_batch_rejects_changed_material() {
        let gate = Gate::new(1, Some(material()), Duration::from_secs(1)).unwrap();
        let mut changed = material();
        changed.prompt_sha256 = "d".repeat(64);
        assert!(
            gate.register(Identity::default())
                .unwrap()
                .ready(changed)
                .is_err()
        );
        assert!(Gate::new(0, None, Duration::from_secs(1)).is_err());
        assert!(
            Gate::new(
                crate::benchmark::MAX_CONCURRENCY,
                None,
                Duration::from_secs(1)
            )
            .is_ok()
        );
        assert!(
            Gate::new(
                crate::benchmark::MAX_CONCURRENCY + 1,
                None,
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(Gate::new(usize::MAX, None, Duration::from_secs(1)).is_err());
        assert!(Gate::deferred(usize::MAX, Duration::from_secs(1)).is_err());
        assert!(Gate::new(1, None, Duration::ZERO).is_err());
    }

    #[test]
    fn expired_gate_never_releases_single_or_all_late_arrivals() {
        for total in [1, 2] {
            let gate = Gate::new(total, None, Duration::from_millis(1)).unwrap();
            let mut arrivals: Vec<_> = (1..=total)
                .map(|index| gate.register(Identity { index, total }).unwrap())
                .collect();
            std::thread::sleep(Duration::from_millis(5));
            for arrival in &mut arrivals {
                assert!(
                    arrival
                        .ready(material())
                        .unwrap_err()
                        .to_string()
                        .contains("timed out")
                );
            }
        }
    }

    #[test]
    fn failed_or_slow_prepared_publication_cannot_admit_agents_or_block_peer_timeout() {
        let gate = Gate::new(1, None, Duration::from_secs(1))
            .unwrap()
            .observe(Arc::new(|_| {
                Err(Error::Io("fixture publication failure".into()))
            }));
        assert!(
            gate.register(Identity::default())
                .unwrap()
                .ready(material())
                .unwrap_err()
                .to_string()
                .contains("publication failure")
        );
        assert!(gate.confirmed_identity().is_err());
        let (begun_tx, begun_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let gate = Gate::new(2, None, Duration::from_millis(100))
            .unwrap()
            .observe(Arc::new(move |_| {
                begun_tx.send(()).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap();
                Ok(())
            }));
        std::thread::scope(|scope| {
            let (done_tx, done_rx) = mpsc::channel();
            let mut first = gate.register(Identity { index: 1, total: 2 }).unwrap();
            let mut second = gate.register(Identity { index: 2, total: 2 }).unwrap();
            let first_done = done_tx.clone();
            let a = scope.spawn(move || {
                assert!(first.ready(material()).is_err());
                first_done.send(()).unwrap();
            });
            let b = scope.spawn(move || {
                assert!(second.ready(material()).is_err());
                done_tx.send(()).unwrap();
            });
            begun_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            // The waiting peer must time out while publication remains blocked.
            done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            release_tx.send(()).unwrap();
            a.join().unwrap();
            b.join().unwrap();
            assert!(gate.confirmed_identity().is_err());
        });
    }

    #[test]
    fn runner_abort_notifies_peers_before_slow_cancellation_and_preserves_cleanup_error() {
        struct Session(std::sync::mpsc::Receiver<()>);
        impl crate::workloads::WorkloadSession for Session {
            fn invocation(&self) -> &crate::workloads::session::TaskInvocation {
                unreachable!()
            }
            fn evaluation_kind(&self) -> crate::workloads::KnownEvaluationKind {
                crate::workloads::KnownEvaluationKind::Ungraded
            }
            fn baseline_passed(&self) -> Option<bool> {
                None
            }
            fn evaluate(&mut self, _: &str) -> Result<crate::workloads::Evaluation, String> {
                unreachable!()
            }
            fn cancel_prepared(&mut self) -> Result<(), String> {
                self.0
                    .recv_timeout(Duration::from_secs(1))
                    .expect("peer must wake before cleanup completes");
                Err("fixture preservation failure".into())
            }
        }
        let gate = Gate::new(2, None, Duration::from_secs(3)).unwrap();
        std::thread::scope(|scope| {
            let mut first = gate.register(Identity { index: 1, total: 2 }).unwrap();
            let mut second = gate.register(Identity { index: 2, total: 2 }).unwrap();
            let (tx, rx) = mpsc::channel();
            let peer = scope.spawn(move || {
                assert!(first.ready(material()).is_err());
                tx.send(()).unwrap();
            });
            let error = super::super::abort_prepared(
                Error::Run("identity unavailable".into()),
                &mut second,
                &mut Session(rx),
            );
            assert!(error.to_string().contains("identity unavailable"));
            assert!(error.to_string().contains("fixture preservation failure"));
            peer.join().unwrap();
        });
    }

    #[test]
    fn abort_during_publication_keeps_first_failure_after_error_or_expiry() {
        for publication_error in [false, true] {
            let (begun_tx, begun_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let release_rx = Mutex::new(release_rx);
            let gate = Gate::new(2, None, Duration::from_secs(1))
                .unwrap()
                .observe(Arc::new(move |_| {
                    begun_tx.send(()).unwrap();
                    release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(3))
                        .unwrap();
                    if publication_error {
                        Err(Error::Io("later publication error".into()))
                    } else {
                        Ok(())
                    }
                }));
            std::thread::scope(|scope| {
                let mut first = gate.register(Identity { index: 1, total: 2 }).unwrap();
                let mut second = gate.register(Identity { index: 2, total: 2 }).unwrap();
                let a = scope.spawn(move || first.ready(material()));
                let b = scope.spawn(move || second.ready(material()));
                begun_rx.recv_timeout(Duration::from_secs(1)).unwrap();
                gate.abort("original sibling failure during publication");
                if !publication_error {
                    std::thread::sleep(Duration::from_millis(1100));
                }
                release_tx.send(()).unwrap();
                for result in [a.join().unwrap(), b.join().unwrap()] {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("original sibling failure during publication")
                    );
                }
            });
            assert!(gate.confirmed_identity().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn runner_single_and_multi_errors_abort_scoped_collector_watchdogs() {
        use std::fs;
        use std::os::unix::fs::symlink;
        let _disk = crate::disk_space::test_available_mib(100_000);
        for concurrency in [1, 2] {
            let root = std::env::temp_dir()
                .join(crate::workloads::TaskIdentity::local("batch-runner", None).attempt_id);
            fs::create_dir_all(root.join(".asb")).unwrap();
            fs::write(
                root.join(".asb/project.toml"),
                toml::to_string(&crate::project::ProjectConfig::default()).unwrap(),
            )
            .unwrap();
            fs::create_dir(root.join("workloads")).unwrap();
            crate::workloads::populate(&root.join("workloads")).unwrap();
            let workspace = root.join(if concurrency == 1 {
                "workspace"
            } else {
                "workspace-concurrency-1"
            });
            fs::create_dir(&workspace).unwrap();
            if concurrency == 1 {
                symlink("/does/not/exist", workspace.join("unsupported")).unwrap();
            } else {
                fs::write(
                    workspace.join("different-initial-content"),
                    "preserve user file",
                )
                .unwrap();
            }
            let config = root.join("benchmark.toml");
            fs::write(&config, format!("agent='/must-not-launch-fixture-agent'\nprovider='fixture'\nmodel='fixture'\nworkload='bug-fix'\nworkspace='workspace'\nlog_file='run.log'\nconcurrency={concurrency}\n")).unwrap();
            let cassette = root.join("input.jsonl");
            // Satisfies preflight; intentionally not a valid proxy trace. If the
            // gate is bypassed the error changes, so an unrelated proxy failure
            // cannot make this no-launch regression pass accidentally.
            fs::write(
                &cassette,
                "{\"request\":{\"body\":{\"model\":\"fixture\",\"tools\":[{}]}}}\n",
            )
            .unwrap();
            let started = Instant::now();
            let error = super::super::run_with_tape(
                config.to_str().unwrap(),
                super::super::RunOptions {
                    verify_initial_material: true,
                    mode: Some(crate::tape::Mode::Replay),
                    cassette: cassette.to_str(),
                    json: true,
                    ..Default::default()
                },
                &mut Vec::new(),
            )
            .unwrap_err()
            .to_string();
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{concurrency}: early dispatch failure left the scoped collector watchdog waiting"
            );
            let expected = if concurrency == 1 {
                "unsupported symlink"
            } else {
                "differs within/across batches"
            };
            assert!(error.contains(expected), "{concurrency}: {error}");
            assert!(!root.join("run.log").exists());
            assert!(!workspace.with_extension("asb-agent-runtime").exists());
            if concurrency == 2 {
                assert_eq!(
                    fs::read_to_string(workspace.join("different-initial-content")).unwrap(),
                    "preserve user file"
                );
            }
            fs::remove_dir_all(root).unwrap();
        }
    }
}
