"""Experimental guest-owned snapshot supervisor for a disposable task container."""
import argparse
import ctypes
import errno
import json
from pathlib import Path
import subprocess
import sys
import threading
import re
import shutil
import tarfile
import os
import time

from asb_snapshot_service import (MarkerServer, SnapshotService, SnapshotReplay,
                                  SnapshotApplier, export_snapshot_streams,
                                  load_replay_boundaries, snapshot_sync_command,
                                  ReplayApplyWitness, publish_replay_witness)
from asb_snapshot_workspace import SnapshotWorkspace, replay_roots


def unmount(target):
    """Unmount a guest path without executing a program from that path."""
    libc = ctypes.CDLL(None, use_errno=True)
    operation = libc.umount2
    operation.argtypes = (ctypes.c_char_p, ctypes.c_int)
    operation.restype = ctypes.c_int
    if operation(os.fsencode(target), 0) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), target)


def unmount_when_idle(target, timeout=25):
    """Wait for short-lived readers; never force or lazily detach the mount."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            unmount(target)
            return
        except OSError as error:
            remaining = deadline - time.monotonic()
            if error.errno != errno.EBUSY or remaining <= 0:
                print(f'unmount {target}: {error}', file=sys.stderr)
                raise
            time.sleep(min(0.2, remaining))


def unpack_streams(archive, destination):
    """Stream the flat snapshot archive into a fresh private directory."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    names = set()
    with tarfile.open(archive, 'r|*') as source:
        for member in source:
            name = member.name
            if (not member.isfile() or name in names or
                    not (name in ('boundaries.jsonl', 'markers.jsonl') or
                         re.fullmatch(r'snapshot-[0-9]{8}\.btrfs', name))):
                raise ValueError('snapshot archive contains an unexpected entry')
            names.add(name)
            content = source.extractfile(member)
            if content is None:
                raise ValueError('snapshot archive entry is unreadable')
            with content, (destination/name).open('xb') as output:
                shutil.copyfileobj(content, output, length=1024*1024)
    if not {'boundaries.jsonl', 'markers.jsonl'}.issubset(names):
        raise ValueError('snapshot archive is missing its journals')


def receive_archive(archive, destination, command):
    """Receive snapshot members directly, retaining the verified input archive."""
    destination = Path(destination)
    with tarfile.open(archive, 'r:*') as source:
        members = source.getmembers()
        names = [member.name for member in members]
        if (len(names) != len(set(names)) or any(not member.isfile() for member in members)
                or any(not (name in ('boundaries.jsonl', 'markers.jsonl') or
                            re.fullmatch(r'snapshot-[0-9]{8}\.btrfs', name)) for name in names)):
            raise ValueError('snapshot archive contains an unexpected entry')
        if not {'boundaries.jsonl', 'markers.jsonl'}.issubset(names):
            raise ValueError('snapshot archive is missing its journals')
        journals = {}
        for name in ('boundaries.jsonl', 'markers.jsonl'):
            with source.extractfile(name) as stream:
                journals[name] = stream.read()
        entries = [json.loads(line) for line in journals['boundaries.jsonl'].splitlines()]
        if len(entries) < 2:
            raise ValueError('snapshot stream set is incomplete')
        expected = []
        for index, entry in enumerate(entries, 1):
            name = f'snapshot-{index:08d}'
            if not isinstance(entry, dict) or entry.get('sequence') != index or entry.get('snapshot') != name:
                raise ValueError('snapshot stream set is malformed')
            expected.append(name+'.btrfs')
        if set(names) != set(expected) | set(journals):
            raise ValueError('snapshot stream set does not match its journal')
        destination.mkdir(parents=True, exist_ok=False)
        for name in expected:
            process = subprocess.Popen(list(command)+['receive',str(destination)], stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            failures = []
            def feed():
                try:
                    with source.extractfile(name) as stream:
                        shutil.copyfileobj(stream, process.stdin, length=1024*1024)
                except (OSError, tarfile.TarError) as error:
                    failures.append(error)
                finally:
                    try: process.stdin.close()
                    except OSError: pass
            worker = threading.Thread(target=feed, daemon=True)
            worker.start()
            try:
                code = process.wait(timeout=300)
            except BaseException:
                process.kill(); process.wait(); worker.join(timeout=10)
                raise
            worker.join(timeout=10)
            if worker.is_alive() or failures or code:
                raise RuntimeError('snapshot stream receive failed; retained partial output')
        for name, content in journals.items():
            with (destination/name).open('xb') as output:
                output.write(content)
        return load_replay_boundaries(destination)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('target','root','socket','output','btrfs','mkfs','rsync'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--size',type=int)
    parser.add_argument('--apply-final',action='store_true')
    parser.add_argument('--direct-send',action='store_true')
    parser.add_argument('--replay-archive')
    parser.add_argument('--replay-witness')
    parser.add_argument('--extra-root', action='append', default=[])
    args=parser.parse_args(argv)
    root=Path(args.root);root.mkdir(parents=True,exist_ok=False)
    sync_command = snapshot_sync_command(args.rsync)
    workspace=SnapshotWorkspace(root/'workspace.img',root/'filesystem',args.size,
                                [args.mkfs],[args.btrfs],sync_command)
    bound=[];server=None;worker=None;service=None;settled=False
    try:
        if args.replay_archive:
            mounted=workspace.prepare(args.target,args.extra_root,seed=False)
        else:
            mounted=(workspace.prepare(args.target,args.extra_root) if args.extra_root
                     else workspace.prepare(args.target))
        store = root/'filesystem/snapshots'
        roots = [args.target] + args.extra_root
        if args.replay_archive:
            boundaries = receive_archive(args.replay_archive, store, [args.btrfs])
            roots = replay_roots(store/'snapshot-00000001', args.target, args.extra_root)
            mounted=workspace.restore_baseline(store/'snapshot-00000001')
            applier = SnapshotApplier(store, mounted, sync_command)
            service = SnapshotReplay(boundaries, applier, finalize=applier.apply_final,
                                     witness=ReplayApplyWitness() if args.replay_witness else None)
        for index, target in enumerate(roots):
            source = mounted/str(index) if len(roots) > 1 else mounted
            subprocess.run(['mount','--bind',str(source),target],check=True,timeout=60)
            bound.append((source,target))
        if not args.replay_archive:
            service=SnapshotService(mounted,store,[args.btrfs])
        server=MarkerServer(args.socket,service)
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        print('READY',flush=True)
        if sys.stdin.readline()!='STOP\n':
            service.invalidate()
            raise RuntimeError('snapshot supervisor control ended unexpectedly')
        server.shutdown()
        try:
            # Closing the service wakes replay markers whose predecessor never
            # arrived. Joining server threads first would otherwise deadlock.
            service.finish()
        finally:
            server.interrupt_clients()
            server.server_close();worker.join();server=None
            Path(args.socket).unlink(missing_ok=True)
        if args.replay_archive:
            publish_replay_witness(args.replay_witness, service)
        service=None
        if not args.replay_archive:
            export_snapshot_streams(store,args.output,[args.btrfs],direct_send=args.direct_send)
        print('SAVED',flush=True)
        settled=True
    finally:
        if server is not None:
            if service is not None:
                service.invalidate()
            server.shutdown();server.interrupt_clients();server.server_close();worker.join()
            Path(args.socket).unlink(missing_ok=True)
        if service is not None:
            service.invalidate()
            try:service.finish()
            except RuntimeError:pass
        try:
            for source,target in reversed(bound):
                unmount_when_idle(target)
                if args.apply_final and settled:
                    subprocess.run(sync_command+['-aHAX','--inplace','--checksum','--delete',
                                    str(source)+'/',target+'/'],check=True,timeout=300)
        finally:
            workspace.close()


if __name__=='__main__':main()
