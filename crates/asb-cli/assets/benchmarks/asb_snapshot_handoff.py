"""Experimental two-phase snapshot preparation and separate custody.

The controller owns both processes and must establish their common mount
namespace, process identities, and teardown order before admitting an agent.
This module does not independently establish those ownership facts.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading

from asb_snapshot_guest import receive_archive, unmount_when_idle
from asb_snapshot_service import (MarkerServer, SnapshotApplier, SnapshotReplay,
                                  SnapshotService, export_snapshot_streams,
                                  load_replay_boundaries, snapshot_python_command,
                                  snapshot_sync_command, ReplayApplyWitness,
                                  publish_replay_witness)
from asb_snapshot_workspace import (SnapshotWorkspace, replay_roots, write_typed_entry_layout,
                                    reconcile_isolated_replay_roots)


class BoundaryGuard:
    """Controller-mediated freeze; complete only after verified thaw."""
    def __init__(self,path):self.path=path;self.socket=None;self.reader=None
    def __enter__(self):
        self.socket=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.socket.settimeout(310)
        try:
            self.socket.connect(self.path)
            self.reader=self.socket.makefile('rb')
            self.socket.sendall(b'FREEZE\n')
            if self.reader.readline(32) != b'FROZEN\n':raise RuntimeError('snapshot task freeze was not confirmed')
            return self
        except BaseException:
            if self.reader:self.reader.close()
            self.socket.close();raise
    def check(self):
        # A release performs the actual controller-side watchdog and identity
        # check; the surrounding context must finish before journal or ack.
        if self.socket is None:raise RuntimeError('snapshot boundary is not active')
    def transfer_entry(self,restore=False):
        if self.socket is None:raise RuntimeError('snapshot boundary is not active')
        self.socket.sendall(b'RESTORE_ENTRY\n' if restore else b'CAPTURE_ENTRY\n')
        if self.reader.readline(32) != b'ENTRY_OK\n':
            raise RuntimeError('snapshot entry transfer was not confirmed')
    def __exit__(self,kind,value,traceback):
        try:
            if kind is None:
                self.socket.sendall(b'RELEASE\n')
                if self.reader.readline(32) != b'THAWED\n':
                    raise RuntimeError('snapshot task freeze expired or thaw failed')
        finally:
            self.reader.close();self.socket.close();self.socket=None


def prepare(args):
    root = Path(args.root)
    root.mkdir(parents=True, exist_ok=False)
    sync_command = snapshot_sync_command(args.rsync)
    workspace = SnapshotWorkspace(root/'workspace.img', root/'filesystem', args.size,
                                  [args.mkfs], [args.btrfs], sync_command)
    bound = []
    apply_final = False
    try:
        roots = [args.target] + args.extra_root
        mounted = workspace.prepare(args.target, args.extra_root, seed=not bool(args.replay_archive))
        if args.replay_archive:
            store = root/'filesystem/snapshots'
            receive_archive(args.replay_archive, store, [args.btrfs])
            baseline = store/'snapshot-00000001'
            roots = replay_roots(baseline, args.target, args.extra_root)
            mounted = workspace.restore_baseline(baseline)
        for index, target in enumerate(roots):
            source = mounted/str(index) if len(roots) > 1 else mounted
            subprocess.run(['mount', '--bind', str(source), target], check=True, timeout=60)
            bound.append((source, target))
        print('PREPARED', flush=True)
        if sys.stdin.readline() != 'CLEANUP\n':
            raise RuntimeError('snapshot preparer control ended unexpectedly')
        apply_final = args.apply_final
    finally:
        try:
            for source, target in reversed(bound):
                unmount_when_idle(target)
                if apply_final:
                    subprocess.run(sync_command + ['-aHAX', '--inplace', '--checksum', '--delete',
                                    str(source)+'/', target+'/'], check=True, timeout=300)
        finally:
            workspace.close()
    print('CLEANED', flush=True)


def isolated(args):
    """Keep Btrfs history separate from the task-visible overlay workspace."""
    # Scope is regular filesystem state at ordered tool boundaries, assuming
    # a trusted host/custodian and no uncontrolled external or async writers.
    # Existing descriptors and mappings are not transparently restored.
    if not args.freeze_socket:
        raise RuntimeError('isolated snapshot custody requires controller freeze coordination')
    names = [args.target, *args.extra_root]
    # Typed-entry metadata must not become visible inside a single bound task
    # root; the multi-root layout keeps it beside the individually bound roots.
    if args.typed_entry and len(names) < 2:
        raise ValueError('typed snapshot entry requires multiple isolated task roots')
    root = Path(args.root)
    root.mkdir(parents=True, exist_ok=False)
    source = Path(args.source_root)
    sources = [source/str(index) for index in range(len(names))] if not args.replay_archive else [source/'0']
    if not sources or any(not item.is_dir() or item.is_symlink() for item in sources):
        raise ValueError('snapshot input roots are unavailable')
    workspace = SnapshotWorkspace(root/'workspace.img', root/'filesystem', args.size,
                                  [args.mkfs], [args.btrfs], snapshot_sync_command(args.rsync))
    service = server = worker = marker = marker_control = None
    receipt_sink=[]
    overlay_mounted = False
    live = root/'live'
    upper = root/'upper'
    work = root/'work'
    lower = root/'lower'
    try:
        mounted = workspace.prepare(sources[0], sources[1:], seed=not bool(args.replay_archive),
                                    root_names=names if not args.replay_archive and len(names) > 1 else None,
                                    workspace_name='snapshot-staging')
        store = root/'filesystem/snapshots'
        if args.replay_archive:
            boundaries = receive_archive(args.replay_archive, store, [args.btrfs])
            baseline=store/'snapshot-00000001'
            names,args.typed_entry = reconcile_isolated_replay_roots(
                baseline, args.target, args.extra_root, args.typed_entry)
            mounted = workspace.restore_baseline(baseline, workspace_name='snapshot-staging')
        elif args.typed_entry:
            (mounted/'.asb-entry').mkdir(mode=0o700)
            write_typed_entry_layout(mounted)
        # The lower Btrfs tree and all history remain private. Overlayfs is
        # the only filesystem exposed to the task, so Btrfs ioctls cannot
        # target the history filesystem through the live workspace.
        for directory in (live,upper,work,lower):directory.mkdir(mode=0o700)
        subprocess.run(snapshot_sync_command(args.rsync)+['-aHAX',str(mounted)+'/',str(lower)+'/'],
                       check=True,stdin=subprocess.DEVNULL,timeout=300)
        subprocess.run(['mount','-t','overlay','overlay','-o',
                        f'lowerdir={lower},upperdir={upper},workdir={work}',str(live)],
                       check=True,stdin=subprocess.DEVNULL,timeout=60)
        overlay_mounted=True
        if args.replay_archive:
            applier = SnapshotApplier(store, live, snapshot_sync_command(args.rsync))
            if getattr(args,'kernel_marker',False):
                try:
                    from asb_replay_kernel_marker import supervisor_handshake
                    import time
                    marker_deadline=args.kernel_marker_deadline
                    if marker_deadline is None or marker_deadline <= time.monotonic():
                        raise TimeoutError('optional marker deadline expired')
                    marker_control=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
                    marker_control.settimeout(max(.001,min(5,marker_deadline-time.monotonic())))
                    marker_control.connect(args.kernel_marker_socket)
                    # The controller closes this optional channel on its own
                    # shorter attachment budget; leave time for that response.
                    marker_decision_deadline=min(args.kernel_marker_deadline+5,time.monotonic()+5)
                    marker_control.settimeout(max(.001,marker_decision_deadline-time.monotonic()))
                    marker=supervisor_handshake(marker_control,marker_decision_deadline,receipt_sink)
                except (ImportError,OSError,ValueError,TimeoutError):
                    marker=None
                finally:
                    if marker_control is not None:
                        try:marker_control.close()
                        except OSError:pass
                        marker_control=None
            service = SnapshotReplay(boundaries, applier, finalize=applier.apply_final,
                                     boundary=lambda:BoundaryGuard(args.freeze_socket),
                                     after_apply=(lambda guard:guard.transfer_entry(restore=True)) if args.typed_entry else None,
                                     witness=ReplayApplyWitness() if getattr(args,'replay_witness',None) else None,
                                     kernel_marker=marker,apply_receipt=receipt_sink[0] if receipt_sink else None)
        else:
            def capture(destination):
                subprocess.run(snapshot_sync_command(args.rsync)+['-aHAX','--inplace','--checksum','--delete',
                               str(live)+'/',str(mounted)+'/'],check=True,stdin=subprocess.DEVNULL,timeout=300)
                subprocess.run([args.btrfs,'subvolume','snapshot','-r',str(mounted),str(destination)],
                               check=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,timeout=300)
            service = SnapshotService(live, store, [args.btrfs], snapshot=capture,
                                      boundary=lambda:BoundaryGuard(args.freeze_socket),
                                      before_snapshot=(lambda guard:guard.transfer_entry()) if args.typed_entry else None)
        server = MarkerServer(args.socket,service)
        worker = threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        print('READY:'+json.dumps({'roots':names,'typed_entry':args.typed_entry},separators=(',',':')),flush=True)
        if sys.stdin.readline() != 'STOP\n':
            service.invalidate()
            raise RuntimeError('snapshot custody control ended unexpectedly')
        server.shutdown()
        service.finish()
        server.interrupt_clients();server.server_close();worker.join();server=None
        Path(args.socket).unlink(missing_ok=True)
        if args.replay_archive:
            publish_replay_witness(getattr(args,'replay_witness',None), service)
            if service.apply_receipt is not None:
                try:service.apply_receipt.finish()
                except Exception:pass
        service = None
        if not args.replay_archive:
            export_snapshot_streams(store,args.output,[args.btrfs])
        print('SAVED',flush=True)
        if sys.stdin.readline() != 'CLEANUP\n':
            raise RuntimeError('snapshot custody cleanup was not confirmed')
    finally:
        if receipt_sink:
            try:receipt_sink[0].abort()
            except Exception:pass
        if server is not None:
            if service is not None:service.invalidate()
            server.shutdown();server.interrupt_clients();server.server_close();worker.join()
            Path(args.socket).unlink(missing_ok=True)
        if service is not None:
            service.invalidate()
            try:service.finish()
            except RuntimeError:pass
        if marker is not None:marker.close()
        try:
            if overlay_mounted:unmount_when_idle(live)
        finally:
            workspace.close()


def custody(args):
    root = Path(args.root)/'filesystem'
    mounted, store = root/'workspace', root/'snapshots'
    if args.verify_mount:
        # The task's procfs names its init as PID 1 even though this
        # custodian is in a separate PID namespace. The controller compares
        # this inode with the task's pinned mount namespace before START.
        print('MOUNT:'+str(os.stat('/proc/1/ns/mnt').st_ino), flush=True)
        if sys.stdin.readline() != 'START\n':
            raise RuntimeError('snapshot custody identity was not accepted')
    if args.replay_archive:
        sync_command = snapshot_sync_command(args.rsync)
        applier = SnapshotApplier(store, mounted, sync_command)
        service = SnapshotReplay(load_replay_boundaries(store), applier, finalize=applier.apply_final,
                                 witness=ReplayApplyWitness() if getattr(args,'replay_witness',None) else None)
    else:
        service = SnapshotService(mounted, store, [args.btrfs])
    server = MarkerServer(args.socket, service)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    settled = False
    try:
        print('READY', flush=True)
        action = sys.stdin.readline()
        server.shutdown()
        try:
            if action == 'FORENSIC\n':
                service.invalidate()
                try:
                    service.finish()
                except RuntimeError:
                    pass
                forensic = root/'forensic-interrupted'
                subprocess.run([args.btrfs, 'subvolume', 'snapshot', '-r', str(mounted), str(forensic)],
                               check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=120)
                evidence = Path(args.root).parent/'forensic-interrupted.btrfs'
                with evidence.open('xb') as output:
                    subprocess.run([snapshot_python_command(), '-B', '-S', str(Path(__file__).with_name('asb_snapshot_send.py')),
                                    str(forensic)], check=True, stdin=subprocess.DEVNULL, stdout=output,
                                   stderr=subprocess.DEVNULL, timeout=300, env={})
                    output.flush()
                    os.fsync(output.fileno())
                metadata = Path(args.root).parent/'forensic-interrupted.json'
                with metadata.open('x', encoding='utf-8') as output:
                    json.dump({'schema_version': 1, 'complete': False,
                               'scope': 'interrupted-forensic-snapshot'}, output)
                    output.flush()
                    os.fsync(output.fileno())
                settled = True
            elif action != 'STOP\n':
                service.invalidate()
                raise RuntimeError('snapshot custodian stopped without complete settlement')
            else:
                service.finish()
                if args.replay_archive:
                    publish_replay_witness(getattr(args,'replay_witness',None), service)
                settled = True
        finally:
            server.interrupt_clients()
            server.server_close()
            worker.join()
            Path(args.socket).unlink(missing_ok=True)
        if action == 'STOP\n' and not args.replay_archive:
            export_snapshot_streams(store, args.output, [args.btrfs], direct_send=True)
        print('FORENSIC_SAVED_INCOMPLETE' if action == 'FORENSIC\n' else 'SAVED', flush=True)
    finally:
        if not settled:
            service.invalidate()
            server.shutdown()
            server.interrupt_clients()
            server.server_close()
            worker.join()
            Path(args.socket).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=('prepare', 'custody', 'isolated'), required=True)
    for name in ('target', 'root', 'socket', 'output', 'btrfs', 'mkfs', 'rsync'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--size', type=int)
    parser.add_argument('--apply-final', action='store_true')
    parser.add_argument('--verify-mount', action='store_true')
    parser.add_argument('--replay-archive')
    parser.add_argument('--replay-witness')
    parser.add_argument('--extra-root', action='append', default=[])
    parser.add_argument('--source-root')
    parser.add_argument('--freeze-socket')
    parser.add_argument('--typed-entry', action='store_true')
    parser.add_argument('--kernel-marker', action='store_true')
    parser.add_argument('--kernel-marker-socket')
    parser.add_argument('--kernel-marker-deadline',type=float)
    args = parser.parse_args()
    {'prepare':prepare,'custody':custody,'isolated':isolated}[args.role](args)


if __name__ == '__main__':
    main()
