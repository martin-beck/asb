//! Pinned AppArmor hook observation, not policy reconstruction.
use super::super::{
    ArtifactDisplay, CollectorAdapter, PreflightContext, PreflightUnavailable, ProcessContext,
    ProcessData, ReportCommand,
};
use crate::{measurements, measurements::turns};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
};
mod protocol;

pub(crate) struct AppArmorCollector;
pub(crate) static ADAPTER: AppArmorCollector = AppArmorCollector;

#[derive(Default)]
struct State {
    prepared: bool,
    enabled: bool,
    object: Option<PathBuf>,
    attached: bool,
    root_clock: Option<turns::KernelMonotonicClock>,
    turn_clock: Option<turns::KernelMonotonicClock>,
    events: Vec<protocol::Event>,
    reason: Option<String>,
}

fn hooks() -> Result<Vec<String>, String> {
    let inventory: serde_json::Value =
        serde_json::from_str(include_str!("inventory.json")).map_err(|error| error.to_string())?;
    if inventory["linux_release"] != "7.3.8" || inventory["hook_count"] != 81 {
        return Err("unsupported AppArmor hook inventory".into());
    }
    let hooks = inventory["hooks"]
        .as_array()
        .ok_or("AppArmor inventory has no hooks")?;
    if hooks.len() != 81 {
        return Err("AppArmor hook count mismatch".into());
    }
    hooks
        .iter()
        .map(|hook| {
            hook["hook"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "AppArmor hook name missing".into())
        })
        .collect()
}

impl CollectorAdapter for AppArmorCollector {
    fn id(&self) -> &'static str {
        "apparmor"
    }
    fn description(&self) -> &'static str {
        "AppArmor hook and audit-attempt observations (Linux 7.3.8)"
    }
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "apparmor-core <project-local CO-RE object> <verified agent root TGID>",
            scope: "verified agent process tree",
        }
    }
    fn default_enabled(&self) -> bool {
        false
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some("ASB_MEASURE_APPARMOR")
    }
    fn tool_id(&self) -> Option<&'static str> {
        Some("apparmor-core")
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn prioritizes_artifact(&self, name: &str) -> bool {
        name.starts_with("apparmor.")
    }
    fn display_artifact(&self, name: &str) -> Option<ArtifactDisplay> {
        name.ends_with("apparmor.json")
            .then_some(ArtifactDisplay::Status {
                class: "apparmor-analysis",
                label: "AppArmor analysis",
                suffix: "JSON",
            })
    }
    fn estimated_disk_mib(&self) -> u64 {
        128
    }
    fn preflight_unavailable(
        &self,
        selected: &[String],
        tools: Option<&Path>,
    ) -> Option<PreflightUnavailable> {
        crate::collectors::selected_or_environment(self.id(), selected).then(|| {
            PreflightUnavailable::missing_executable(
                &measurements::resolve_executable(tools, "apparmor-core"),
                tools,
                "apparmor-core",
            )
        })?
    }
    fn preflight(&self, context: &mut PreflightContext<'_>) -> Result<(), String> {
        let enabled = crate::collectors::selected_or_environment(self.id(), context.selected);
        let mut state = State {
            prepared: true,
            enabled,
            ..Default::default()
        };
        if enabled {
            hooks()?;
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_err(|error| format!("cannot qualify AppArmor kernel release: {error}"))?;
            let active = std::fs::read_to_string("/sys/kernel/security/lsm")
                .map_err(|error| format!("cannot qualify active LSMs: {error}"))?;
            if release.trim() != "7.3.8" || !active.trim().split(',').any(|lsm| lsm == "apparmor") {
                return Err("AppArmor collector requires the reviewed Linux 7.3.8 kernel with AppArmor active".into());
            }
            let executable = measurements::resolve_executable(context.tool_dir, "apparmor-core");
            let object = context
                .tool_dir
                .map(|dir| dir.join("apparmor-core/apparmor_core.bpf.o"))
                .ok_or("AppArmor collection requires a project tools directory")?;
            if !executable.is_file() || !object.is_file() {
                return Err("AppArmor collection requires the project-local helper and object. Run asb tool install apparmor-core and retry.".into());
            }
            if !measurements::passwordless_sudo_available() {
                return Err(measurements::passwordless_sudo_error(
                    "apparmor-core",
                    &executable,
                ));
            }
            context.sudo_collectors.insert("apparmor-core".into());
            state.object = Some(object);
        }
        *context.states.state::<State>().borrow_mut() = state;
        Ok(())
    }
    fn configure(&self, session: &mut measurements::Session, _: &[String]) -> Result<(), String> {
        session
            .state::<State>()
            .borrow()
            .prepared
            .then_some(())
            .ok_or_else(|| "AppArmor preparation state is missing".into())
    }
    fn attach_pid(&self, session: &mut measurements::Session, pid: u32) -> Result<(), String> {
        session.attach_apparmor(pid)
    }
    fn producer_policy(&self, _: &str) -> measurements::ProducerPolicy {
        measurements::ProducerPolicy {
            stream_bytes: protocol::MAX_BYTES as u64,
            graceful: Some(std::time::Duration::from_secs(300)),
        }
    }
    fn process(
        &self,
        session: &mut measurements::Session,
        context: &ProcessContext<'_>,
    ) -> Result<ProcessData, String> {
        let mut data = ProcessData::from_output(context);
        if context.name != self.id() {
            return Ok(data);
        }
        if data.status != "completed" {
            return Err("AppArmor collector did not complete; hook coverage is unavailable".into());
        }
        let mut bytes = Vec::new();
        context
            .stdout_reader()?
            .take((protocol::MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read AppArmor capture: {error}"))?;
        let stream = protocol::decode(&bytes)?;
        if stream.events.len() > 65_536 {
            return Err(
                "AppArmor event detail exceeds the 65536-record turn evidence bound".into(),
            );
        }
        let inventory = hooks()?;
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        if !state.attached || state.root_clock.is_none() {
            return Err("AppArmor admission or reference clock was not established".into());
        }
        data.metrics
            .insert("apparmor.hook_events".into(), stream.events.len() as f64);
        state.events = stream.events;
        state.reason = Some("bounded attached-symbol stream for calls executed by admitted tasks on active AppArmor Linux 7.3.8; rule and object-lifecycle coverage remain unqualified".into());
        let observations = state.events.iter().map(|event| {
            let hook = if event.id == 0 { "aa_audit_msg".to_owned() } else { inventory[event.id as usize - 1].clone() };
            serde_json::json!({"id":event.sequence,"hook":hook,"actor":{"pid":event.pid,"tid":event.tid,"start_ticks":event.start_ticks},
                "entry_kernel_ns":event.entry_ns,"exit_kernel_ns":event.exit_ns,"operation":if event.id == 0 { "audit-attempt" } else { "hook-call" },
                "result":if event.id == 0 { None } else { Some(event.result) }, "flags":event.flags,
                "audit_type_and_class":if event.id == 0 { Some(event.values[0]) } else { None },
                "requested_and_denied_masks":if event.id == 0 { Some(event.values[1]) } else { None },
                "operation_hash":if event.id == 0 && event.flags & 1 == 0 { Some(format!("{:016x}",event.values[2])) } else { None },
                "name_hash":if event.id == 0 && event.flags & 2 == 0 { Some(format!("{:016x}",event.values[3])) } else { None }})
        }).collect::<Vec<_>>();
        measurements::write_json(
            &session.dir.join("apparmor.json"),
            &serde_json::json!({
                "schema_version":1,"collector":"apparmor","status":"attached-symbol-observation-complete",
                "scope":"calls executed by verified agent process tree","classification":"AppArmor function calls and audit attempts; no object-lifecycle or policy-rule completeness claim",
                "coverage":{"linux_release":"7.3.8","inventory_hooks":inventory.len(),
                    "attached_hook_and_audit_receipts":stream.receipts.len(),"transport_losses":stream.losses,
                    "admission_precedes_execution":state.attached,"kernel_clock_proven":state.root_clock.is_some(),"reader_drained":true,
                    "active_lsm":"apparmor", "coverage_scope":"calls in admitted task context only; asynchronous object cleanup is not proven",
                    "rule_requirement_coverage":"unavailable: hashed identities and hook returns cannot reconstruct literal AppArmor rules"},
                "captured_hook_events":state.events.len(),"candidate_rules":null,"observations":observations,
            }),
        )?;
        Ok(data)
    }
    fn turn_source(&self, session: &mut measurements::Session) -> turns::Source {
        let state = session.state::<State>();
        let state = state.borrow();
        turns::Source {
            scope: "verified agent process tree, AppArmor function entry/exit".into(),
            source: "bounded CO-RE kprobe entry/return pairs with exact attachment receipts".into(),
            clock_domain: state.turn_clock.as_ref().map(|clock| clock.domain.clone()),
            intervals_observed: state.events.len(),
            events_observed: state.enabled.then_some(state.events.len()),
            reason: if !state.enabled {
                Some("AppArmor collector was not selected".into())
            } else {
                state.reason.clone()
            },
        }
    }
    fn supports_phase_enriched_turn_attribution(&self) -> bool {
        false
    }
    fn turn_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::Event> {
        attributed(session, boundaries).0
    }
    fn turn_unattributed_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::UnattributedEvent> {
        attributed(session, boundaries).1
    }
}

impl measurements::Session {
    fn attach_apparmor(&mut self, pid: u32) -> Result<(), String> {
        let target = self
            .measurement_target()
            .ok_or("AppArmor collection requires a verified agent root")?;
        if target.pid != pid {
            return Err("AppArmor root differs from verified measurement target".into());
        }
        let object = {
            let state = self.state::<State>();
            let mut state = state.borrow_mut();
            state.root_clock = turns::KernelMonotonicClock::for_pid(pid);
            if !state.enabled {
                return Ok(());
            }
            state
                .object
                .clone()
                .ok_or("AppArmor object was not prepared")?
        };
        let (mut command, route) = self.collector_command("apparmor-core")?;
        command.arg(object).arg(pid.to_string());
        let captures = [
            crate::evidence::Capture::create(&self.dir.join("apparmor.stdout"))?,
            crate::evidence::Capture::create(&self.dir.join("apparmor.stderr"))?,
        ];
        let mut collector = measurements::Collector::spawn_with_startup_timeout(
            ADAPTER.id(),
            &ADAPTER,
            command,
            route,
            captures,
            std::time::Duration::from_secs(15),
        )?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if let Some(done) = collector.producer.poll()? {
                let error = format!(
                    "AppArmor collector exited before hook receipts: {:?}; {}; {}",
                    done.exit,
                    done.error.unwrap_or_default(),
                    collector.captures[1].startup_diagnostic(4096)?
                );
                return Err(collector.startup_failure(error, self._directory_owner.clone()));
            }
            let prefix = collector.captures[0].startup_bytes(4096)?;
            match protocol::ready(&prefix) {
                Ok(true) => break,
                Err(error) => {
                    return Err(collector.startup_failure(error, self._directory_owner.clone()));
                }
                Ok(false) if std::time::Instant::now() >= deadline => {
                    return Err(collector.startup_failure(
                        "timed out waiting for AppArmor hook receipts".into(),
                        self._directory_owner.clone(),
                    ));
                }
                Ok(false) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        self.state::<State>().borrow_mut().attached = true;
        self.collectors.push(collector);
        Ok(())
    }
}

fn attributed(
    session: &mut measurements::Session,
    boundaries: &turns::Boundaries,
) -> (Vec<turns::Event>, Vec<turns::UnattributedEvent>) {
    let (events, clock) = {
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        state.turn_clock = boundaries.kernel_monotonic_clock();
        (state.events.clone(), state.turn_clock.clone())
    };
    let result: Result<_, String> = (|| {
        let clock = clock.ok_or("AppArmor turn clock proof unavailable")?;
        let inventory = hooks()?;
        let mut accepted = Vec::new();
        let mut retained = Vec::new();
        for event in events {
            let start = clock
                .normalize(event.entry_ns)
                .ok_or("AppArmor entry clock overflow")?;
            let end = clock
                .normalize(event.exit_ns)
                .ok_or("AppArmor exit clock overflow")?;
            if end <= start {
                return Err("AppArmor event interval is empty after normalization".into());
            }
            let name = if event.id == 0 {
                "aa_audit_msg".to_owned()
            } else {
                inventory[event.id as usize - 1].clone()
            };
            let fields = BTreeMap::from([
                ("hook".into(), serde_json::json!(name)),
                (
                    "operation".into(),
                    serde_json::json!(if event.operation == 1 {
                        "audit-attempt"
                    } else {
                        "hook-call"
                    }),
                ),
                (
                    "class".into(),
                    serde_json::json!(if event.id == 0 {
                        Some(event.values[0] >> 32)
                    } else {
                        None
                    }),
                ),
                (
                    "requested_mask".into(),
                    serde_json::json!(if event.id == 0 {
                        Some(event.values[1] as u32)
                    } else {
                        None
                    }),
                ),
                (
                    "denied_mask".into(),
                    serde_json::json!(if event.id == 0 {
                        Some((event.values[1] >> 32) as u32)
                    } else {
                        None
                    }),
                ),
                (
                    "object".into(),
                    serde_json::json!(if event.id == 0 && event.flags & 2 == 0 {
                        Some(format!("fnv64:{:016x}", event.values[3]))
                    } else {
                        None
                    }),
                ),
                (
                    "actor".into(),
                    serde_json::json!({"pid":event.pid,"tid":event.tid,"start_ticks":event.start_ticks}),
                ),
                ("profile".into(), serde_json::Value::Null),
                ("rule_candidate".into(), serde_json::Value::Null),
                (
                    "observed_result".into(),
                    serde_json::json!(if event.id == 0 {
                        None
                    } else {
                        Some(event.result)
                    }),
                ),
            ]);
            if let Some(turn) = clock.interval_turn(boundaries, event.entry_ns, event.exit_ns) {
                accepted.push(turns::Event {
                    id: event.sequence,
                    turn,
                    start_ns: start,
                    end_ns: end,
                    name,
                    fields,
                });
            } else {
                let adjacent_turns = boundaries
                    .attribution_turns()
                    .iter()
                    .filter(|turn| start < turn.end_ns && end > turn.start_ns)
                    .map(|turn| turn.index)
                    .collect::<Vec<_>>();
                let reason = if adjacent_turns.len() >= 2 {
                    turns::UnattributedReason::CrossesTurnBoundary
                } else {
                    turns::UnattributedReason::OutsideCompletedTurn
                };
                retained.push(turns::UnattributedEvent {
                    id: event.sequence,
                    start_ns: start,
                    end_ns: end,
                    name,
                    fields,
                    reason,
                    adjacent_turns,
                });
            }
        }
        Ok((accepted, retained))
    })();
    match result {
        Ok(value) => value,
        Err(error) => {
            session.state::<State>().borrow_mut().reason =
                Some(format!("AppArmor turn attribution unavailable: {error}"));
            (Vec::new(), Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_interval_inside_a_raw_turn_is_exclusive() {
        let clock =
            turns::KernelMonotonicClock::new("12345678-1234-1234-1234-123456789abc", 0, 0).unwrap();
        let boundaries: turns::Boundaries = serde_json::from_value(serde_json::json!({
            "schema_version":1,"clock":"CLOCK_MONOTONIC","clock_domain":clock.domain,
            "completed":true,"turn_end_events":2,"total_turns":2,
            "turns":[{"index":1,"start_ns":100,"end_ns":200},{"index":2,"start_ns":210,"end_ns":300}]
        })).unwrap();
        assert_eq!(clock.interval_turn(&boundaries, 110, 190), Some(1));
        assert_eq!(clock.interval_turn(&boundaries, 195, 220), None);
        assert_eq!(clock.interval_turn(&boundaries, 200, 210), None);
        assert_eq!(clock.interval_turn(&boundaries, 90, 110), None);
        assert_eq!(clock.interval_turn(&boundaries, 290, 310), None);
    }
}
