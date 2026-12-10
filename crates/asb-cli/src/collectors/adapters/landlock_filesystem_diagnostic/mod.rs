//! Landlock-restrictable interface use, independently of policy enrollment.
//!
//! A dispatcher result is never interpreted as Landlock's verdict or syscall
//! completion. The first production slice is filesystem hooks; unavailable
//! hooks are explicit evidence, not a claim that the interface was absent.
use crate::collectors::{
    ArtifactDisplay, CollectorAdapter, PreflightContext, PreflightUnavailable, ProcessContext,
    ProcessData, ReportCommand,
};
use crate::measurements;
use crate::measurements::turns;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

mod classification;
mod core_protocol;
mod coverage;
mod decoder;
mod events;
mod inventory;
mod program;

pub(crate) struct LandlockCollector;
pub(crate) static ADAPTER: LandlockCollector = LandlockCollector;

#[derive(Default)]
struct State {
    prepared: bool,
    enabled: bool,
    probes: Vec<program::Probe>,
    unavailable_hooks: Vec<String>,
    attached: bool,
    clock: Option<turns::KernelMonotonicClock>,
    events: Vec<(u64, events::Usage)>,
    reason: Option<String>,
}

impl CollectorAdapter for LandlockCollector {
    fn report_command(&self) -> ReportCommand {
        ReportCommand {
            invocation: "bpftrace -e <validated Landlock-restrictable filesystem hooks>",
            scope: "verified agent process tree",
        }
    }
    fn default_enabled(&self) -> bool {
        false
    }
    fn description(&self) -> &'static str {
        "Diagnostic Landlock-restrictable filesystem interface usage"
    }
    fn id(&self) -> &'static str {
        "landlock-filesystem-diagnostic"
    }
    fn accepts_selection(&self, selection: &str) -> bool {
        selection == self.id()
    }
    fn environment_flag(&self) -> Option<&'static str> {
        Some("ASB_MEASURE_LANDLOCK_FILESYSTEM_DIAGNOSTIC")
    }
    fn tool_id(&self) -> Option<&'static str> {
        Some("bpftrace")
    }
    fn requires_pid(&self) -> bool {
        true
    }
    fn prioritizes_artifact(&self, name: &str) -> bool {
        name.starts_with("landlock.")
    }
    fn display_artifact(&self, name: &str) -> Option<ArtifactDisplay> {
        name.ends_with("landlock.json")
            .then_some(ArtifactDisplay::Status {
                class: "landlock-analysis",
                label: "Landlock analysis",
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
                &measurements::resolve_executable(tools, "bpftrace"),
                tools,
                "bpftrace",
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
        if !enabled {
            *context.states.state::<State>().borrow_mut() = state;
            return Ok(());
        }
        let executable = measurements::resolve_executable(context.tool_dir, "bpftrace");
        if !executable.is_file() {
            return Err("Landlock analysis requires project-local bpftrace. Run `asb tool install bpftrace` and retry.".into());
        }
        if !measurements::passwordless_sudo_available() {
            return Err(measurements::passwordless_sudo_error(
                "bpftrace",
                &executable,
            ));
        }
        context.sudo_collectors.insert("bpftrace".into());
        for probe in program::filesystem() {
            if hook_attachable(&executable, probe.hook)? {
                state.probes.push(probe);
            } else {
                state.unavailable_hooks.push(probe.hook.into());
            }
        }
        if state.probes.is_empty() {
            return Err("Landlock filesystem diagnostic could not attach any filesystem LSM hook on this kernel. Install matching kernel tracing support or disable the `landlock-filesystem-diagnostic` collector.".into());
        }
        state.reason = (!state.unavailable_hooks.is_empty()).then(|| {
            format!(
                "{} filesystem hook(s) are unavailable on this kernel: {}",
                state.unavailable_hooks.len(),
                state.unavailable_hooks.join(", ")
            )
        });
        *context.states.state::<State>().borrow_mut() = state;
        Ok(())
    }
    fn configure(&self, session: &mut measurements::Session, _: &[String]) -> Result<(), String> {
        session
            .state::<State>()
            .borrow()
            .prepared
            .then_some(())
            .ok_or_else(|| "Landlock analysis preparation state is missing".into())
    }
    fn attach_pid(&self, session: &mut measurements::Session, pid: u32) -> Result<(), String> {
        session.attach_landlock(pid)
    }
    fn producer_policy(&self, _: &str) -> measurements::ProducerPolicy {
        measurements::ProducerPolicy {
            stream_bytes: 64 * 1024 * 1024,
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
            return Err(
                "Landlock trace did not complete; no interface-use evidence is authorized".into(),
            );
        }
        let output = crate::collectors::read_complete_output(context.stdout_reader()?)?;
        let probes = session.state::<State>().borrow().probes.clone();
        let parsed = decoder::parse(&output, &probes)?;
        let mut metrics = BTreeMap::new();
        metrics.insert(
            "landlock.filesystem.candidate_events".into(),
            parsed.events.len() as f64,
        );
        metrics.insert(
            "landlock.filesystem.captured_events".into(),
            parsed.captured_events as f64,
        );
        data.metrics = metrics;
        let state = session.state::<State>();
        let mut state = state.borrow_mut();
        state.events = parsed.events;
        let inventory = inventory::Inventory::bundled()?;
        let declared_hooks = inventory.declared_hooks();
        let coverage = coverage::Coverage::new(
            declared_hooks.iter().copied(),
            declared_hooks
                .iter()
                .map(|probe| coverage::HookCoverage {
                    hook: (*probe).into(),
                    state: if state.probes.iter().any(|attached| attached.hook == *probe) {
                        coverage::HookQualification::Unqualified
                    } else {
                        coverage::HookQualification::Unsupported
                    },
                })
                .collect(),
            coverage::Integrity {
                admission_precedes_execution: state.attached,
                ..Default::default()
            },
            "text bpftrace transport and per-hook runtime availability provide diagnostic candidate-interface evidence only; no bounded loss counter or complete generated-program qualification exists, so numeric absence is never a zero-use claim",
        );
        measurements::write_json(
            &session.dir.join("landlock.json"),
            &serde_json::json!({
                "schema_version":1,
                "collector":"landlock-filesystem-diagnostic",
                "status":"observed-incomplete",
                "scope":"verified agent process tree",
                "classification":"potential Landlock interface checks; no policy verdict or syscall-success claim",
                "coverage":{
                    "declared_surface":"landlock-abi-12",
                    "attached_hooks":state.probes.iter().map(|probe| probe.hook).collect::<Vec<_>>(),
                    "attached":state.attached,
                    "unimplemented_subsystems":["network","ipc","capabilities","namespaces"],
                    "status":coverage.status,
                    "reason":coverage.reason,
                    "receipt":coverage
                },
                "captured_hook_events":parsed.captured_events,
                "candidate_interface_events":state.events.iter().map(|(id, usage)| serde_json::json!({"id":id,"dispatcher":usage.dispatcher,"interfaces":usage.interfaces,"entry_kernel_ns":usage.entry_kernel_ns,"exit_kernel_ns":usage.exit_kernel_ns,"observed_result":usage.observed_result})).collect::<Vec<_>>(),
                "unavailable_hooks":state.unavailable_hooks,
            }),
        )?;
        Ok(data)
    }
    fn turn_source(&self, session: &mut measurements::Session) -> turns::Source {
        let state = session.state::<State>();
        let state = state.borrow();
        turns::Source {
            scope: "verified agent process tree, filesystem LSM hooks".into(),
            source: "bpftrace kprobe/kretprobe pairs with per-CPU sequence diagnostics; text transport is not loss-authoritative"
                .into(),
            clock_domain: state.clock.as_ref().map(|clock| clock.domain.clone()),
            intervals_observed: state.events.len(),
            events_observed: state.enabled.then_some(state.events.len()),
            reason: if !state.enabled {
                Some("landlock collector was not selected".into())
            } else {
                state.reason.clone()
            },
        }
    }
    fn turn_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::Event> {
        let (events, clock) = {
            let state = session.state::<State>();
            let state = state.borrow();
            (state.events.clone(), state.clock.clone())
        };
        let result: Result<Vec<turns::Event>, String> = (|| {
            let inventory = inventory::Inventory::bundled()?;
            let clock = clock.ok_or("reference agent monotonic clock is unavailable")?;
            events
                .iter()
                .filter_map(|(id, usage)| {
                    usage
                        .turn_event(*id, &inventory, &clock, boundaries)
                        .transpose()
                })
                .collect::<Result<Vec<_>, _>>()
        })();
        match result {
            Ok(events) => events,
            Err(error) => {
                append_reason(session, format!("turn attribution incomplete: {error}"));
                Vec::new()
            }
        }
    }
    fn turn_unattributed_events(
        &self,
        session: &mut measurements::Session,
        boundaries: &turns::Boundaries,
    ) -> Vec<turns::UnattributedEvent> {
        let (events, clock) = {
            let state = session.state::<State>();
            let state = state.borrow();
            (state.events.clone(), state.clock.clone())
        };
        let result: Result<Vec<turns::UnattributedEvent>, String> = (|| {
            let inventory = inventory::Inventory::bundled()?;
            let clock = clock.ok_or("reference agent monotonic clock is unavailable")?;
            events
                .iter()
                .filter_map(|(id, usage)| {
                    usage
                        .retained_turn_event(*id, &inventory, &clock, boundaries)
                        .transpose()
                })
                .collect()
        })();
        match result {
            Ok(events) => events,
            Err(error) => {
                append_reason(
                    session,
                    format!("retained-event attribution incomplete: {error}"),
                );
                Vec::new()
            }
        }
    }
}

impl measurements::Session {
    fn attach_landlock(&mut self, pid: u32) -> Result<(), String> {
        let target = self
            .measurement_target()
            .ok_or("Landlock analysis requires a verified agent root process")?;
        if target.pid != pid {
            return Err(
                "Landlock analysis root PID differs from the verified measurement target".into(),
            );
        }
        let (enabled, probes) = {
            let state = self.state::<State>();
            let mut state = state.borrow_mut();
            state.clock = turns::KernelMonotonicClock::for_pid(pid);
            (state.enabled, state.probes.clone())
        };
        if !enabled {
            return Ok(());
        }
        let hz = self
            .clock_ticks_per_second()
            .ok_or("Landlock analysis requires a valid kernel clock tick rate")?;
        let source = program::generate(target.pid, target.start_time_ticks, hz, &probes)?;
        let (mut command, route) = self.collector_command("bpftrace")?;
        command.args(["-B", "line", "-e", &source]);
        let captures = [
            crate::evidence::Capture::create(&self.dir.join("landlock.stdout"))?,
            crate::evidence::Capture::create(&self.dir.join("landlock.stderr"))?,
        ];
        let mut collector = measurements::Collector::spawn_with_startup_timeout(
            ADAPTER.id(),
            &ADAPTER,
            command,
            route,
            captures,
            crate::collectors::adapters::bpftrace::DENSE_PROFILE_GATE_STARTUP_TIMEOUT,
        )?;
        if let Err(error) = crate::collectors::adapters::bpftrace::wait_for_profile_ready(
            || collector.producer.poll(),
            &collector.captures[0],
            &collector.captures[1],
            crate::collectors::adapters::bpftrace::DENSE_PROFILE_READY_TIMEOUT,
        ) {
            return Err(collector.startup_failure(
                format!("Landlock analysis did not become ready: {error}"),
                self._directory_owner.clone(),
            ));
        }
        self.state::<State>().borrow_mut().attached = true;
        self.collectors.push(collector);
        Ok(())
    }
}

fn append_reason(session: &mut measurements::Session, reason: String) {
    let state = session.state::<State>();
    let mut state = state.borrow_mut();
    state.reason = Some(match state.reason.take() {
        Some(previous) => format!("{previous}; {reason}"),
        None => reason,
    });
}

fn hook_attachable(executable: &Path, hook: &str) -> Result<bool, String> {
    // `-l` verifies that bpftrace can resolve the kprobe target without
    // starting a program that waits for a rare operation to occur.
    let target = format!("kprobe:security_{hook}");
    let status = Command::new("sudo")
        .args(["-n", "--"])
        .arg(executable)
        .args(["-l", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("cannot probe Landlock hook security_{hook}: {error}"))?;
    Ok(status.success())
}
