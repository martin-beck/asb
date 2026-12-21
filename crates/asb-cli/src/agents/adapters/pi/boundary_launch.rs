//! Dormant Pi-owned launch specification for a future boundary lifecycle.
//!
//! This module neither starts a coordinator nor enables the SDK path. The
//! caller must own the socket, cancellation and collector lifetimes.

use std::path::{Path, PathBuf};

use crate::launch::ProcessLaunch;

pub(super) struct Settings<'a> {
    pub node: &'a Path,
    pub entry: &'a Path,
    pub sdk_index: &'a Path,
    pub workspace: &'a Path,
    pub agent_dir: &'a Path,
    pub model: &'a str,
    pub socket: &'a Path,
    pub attempt: [u8; 16],
}

pub(super) struct Prepared {
    pub launch: ProcessLaunch,
    pub workspace: PathBuf,
}

/// Build explicit argv only; secrets remain in the ordinary prepared process
/// environment and are never included in the bridge arguments.
pub(super) fn prepare(settings: Settings<'_>) -> Result<Prepared, &'static str> {
    for path in [
        settings.node,
        settings.entry,
        settings.sdk_index,
        settings.workspace,
        settings.agent_dir,
        settings.socket,
    ] {
        if !path.is_absolute() || path.as_os_str().is_empty() {
            return Err("Pi boundary paths must be absolute");
        }
    }
    if settings.model.is_empty() {
        return Err("Pi boundary model must not be empty");
    }
    if settings.attempt.iter().all(|byte| *byte == 0) {
        return Err("Pi boundary attempt identifier must not be zero");
    }
    let mut launch = ProcessLaunch::new(settings.node);
    launch
        .arg(settings.entry)
        .arg(settings.sdk_index)
        .arg(settings.workspace)
        .arg(settings.agent_dir)
        .arg(settings.model)
        .arg(settings.socket)
        .arg(hex_attempt(settings.attempt));
    Ok(Prepared {
        launch,
        workspace: settings.workspace.to_owned(),
    })
}

fn hex_attempt(attempt: [u8; 16]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(32);
    for byte in attempt {
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn settings() -> Settings<'static> {
        Settings {
            node: Path::new("/node"),
            entry: Path::new("/bridge.mjs"),
            sdk_index: Path::new("/sdk/index.js"),
            workspace: Path::new("/workspace"),
            agent_dir: Path::new("/config"),
            model: "model",
            socket: Path::new("/run/boundary.sock"),
            attempt: [7; 16],
        }
    }

    #[test]
    fn explicit_launch_keeps_arguments_separate() {
        let prepared = prepare(settings()).unwrap();
        let command = prepared.launch.direct();
        assert_eq!(command.get_program(), OsStr::new("/node"));
        assert_eq!(prepared.workspace, Path::new("/workspace"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "/bridge.mjs",
                "/sdk/index.js",
                "/workspace",
                "/config",
                "model",
                "/run/boundary.sock",
                "07070707070707070707070707070707",
            ]
            .map(OsStr::new)
        );
    }

    #[test]
    fn rejects_relative_paths_empty_input_and_zero_attempt() {
        let mut value = settings();
        value.socket = Path::new("relative");
        assert!(prepare(value).is_err());
        let mut value = settings();
        value.model = "";
        assert!(prepare(value).is_err());
        let mut value = settings();
        value.attempt = [0; 16];
        assert!(prepare(value).is_err());
    }
}
