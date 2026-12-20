//! Offline fixture joining the Pi socket prototype to two simulated collectors.
//! This is not a production bridge or evidence of collector causality.

use super::transport::{Driver, FRAME_BYTES, Message, decode, encode};
use super::{BoundaryKind, Status, Unavailable};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;

#[derive(Clone, Copy)]
enum Scenario {
    Success,
    Missing,
    Partial,
    Cancel,
    Unknown,
    Failed,
}

fn collector(
    mut socket: UnixStream,
    index: usize,
    scenario: Scenario,
    ready: mpsc::Sender<usize>,
    release: mpsc::Receiver<()>,
) {
    for sequence in 1u64..=4 {
        let mut frame = [0; FRAME_BYTES];
        if socket.read_exact(&mut frame).is_err() {
            return;
        }
        let (boundary, message) = decode(&frame).unwrap();
        assert_eq!(message, Message::Request);
        assert_eq!(boundary.sequence, sequence);
        assert_eq!(
            boundary.kind,
            if sequence % 2 == 1 {
                BoundaryKind::Begin
            } else {
                BoundaryKind::End
            }
        );
        ready.send(index).unwrap();
        if index == 1 && sequence == 1 {
            release.recv().unwrap();
            if matches!(scenario, Scenario::Missing) {
                return;
            }
            if matches!(scenario, Scenario::Partial) {
                let reply = encode(boundary, Message::Observed);
                let _ = socket.write_all(&reply[..13]);
                return;
            }
            if matches!(scenario, Scenario::Cancel) {
                // Wait for explicit driver cancellation/closure, not a timer.
                let mut byte = [0];
                let _ = socket.read(&mut byte);
                return;
            }
        }
        let reply = encode(
            boundary,
            match (index, scenario) {
                (1, Scenario::Unknown) => Message::Unknown,
                (1, Scenario::Failed) => Message::Failed,
                _ => Message::Observed,
            },
        );
        if socket.write_all(&reply[..13]).is_err() || socket.write_all(&reply[13..]).is_err() {
            return;
        }
    }
    let mut byte = [0];
    let _ = socket.read(&mut byte);
}

fn exercise(scenario: Scenario) {
    let root =
        crate::fixture_namespace::allocate(&std::env::temp_dir(), "asb-pi-coordinator-").unwrap();
    let path = root.join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/pi_sdk_coordinator_fixture.mjs");
    let mut child = Command::new("node")
        .arg(fixture)
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let (a, a_peer) = UnixStream::pair().unwrap();
    let (b, b_peer) = UnixStream::pair().unwrap();
    let (cancel, mut cancel_peer) = UnixStream::pair().unwrap();
    let mut driver = Driver::new([7; 16], vec![("landlock", a), ("apparmor", b)], cancel).unwrap();
    let (ready_send, ready_receive) = mpsc::channel();
    let (_release_a, release_a) = mpsc::channel();
    let (release_b, release_b_receive) = mpsc::channel();
    let a_thread = thread::spawn({
        let ready = ready_send.clone();
        move || collector(a_peer, 0, scenario, ready, release_a)
    });
    let b_thread =
        thread::spawn(move || collector(b_peer, 1, scenario, ready_send, release_b_receive));

    for sequence in 1u64..=4 {
        let (mut client, _) = listener.accept().unwrap();
        let mut frame = [0; FRAME_BYTES];
        client.read_exact(&mut frame).unwrap();
        let mut end = [0];
        assert_eq!(client.read(&mut end).unwrap(), 0);
        let (boundary, message) = decode(&frame).unwrap();
        assert_eq!(message, Message::Request);
        assert_eq!(boundary.sequence, sequence);
        assert!(matches!(driver.request(boundary), Status::Pending { .. }));
        let status = loop {
            let status = driver.drive();
            let Status::Pending { waiting, .. } = &status else {
                break status;
            };
            if sequence == 1 && waiting.len() == 1 && waiting.contains("apparmor") {
                let received = [ready_receive.recv().unwrap(), ready_receive.recv().unwrap()];
                assert!(received.contains(&0) && received.contains(&1));
                release_b.send(()).unwrap();
                if matches!(scenario, Scenario::Cancel) {
                    input.write_all(b"x").unwrap();
                    cancel_peer.write_all(b"x").unwrap();
                }
                break loop {
                    let status = driver.drive();
                    if !matches!(status, Status::Pending { .. }) {
                        break status;
                    }
                };
            }
        };
        if !matches!(scenario, Scenario::Success) {
            assert_eq!(
                status,
                Status::Unavailable(match scenario {
                    Scenario::Missing => Unavailable::MissingReceipt,
                    Scenario::Partial => Unavailable::MissingReceipt,
                    Scenario::Cancel => Unavailable::Cancelled,
                    Scenario::Unknown => Unavailable::UnknownReceipt,
                    Scenario::Failed => Unavailable::CollectorFailed,
                    Scenario::Success => unreachable!(),
                })
            );
            drop(client);
            break;
        }
        assert_eq!(status, Status::Ready);
        client
            .write_all(&encode(boundary, Message::Observed))
            .unwrap();
        drop(client);
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let expected = if sequence % 2 == 1 { "TOOL" } else { "DONE" };
        assert_eq!(line.trim(), format!("{expected} {}", sequence.div_ceil(2)));
    }
    if matches!(scenario, Scenario::Success) {
        assert_eq!(driver.finish_fixture(), Status::Finished);
    }
    drop(driver);
    drop(input);
    let status = child.wait().unwrap();
    assert_eq!(status.success(), matches!(scenario, Scenario::Success));
    a_thread.join().unwrap();
    b_thread.join().unwrap();
}

#[test]
fn pi_sdk_two_collector_handshake_and_failure_paths() {
    for scenario in [
        Scenario::Success,
        Scenario::Missing,
        Scenario::Partial,
        Scenario::Cancel,
        Scenario::Unknown,
        Scenario::Failed,
    ] {
        exercise(scenario);
    }
}
