"""Opt-in disposable Docker qualification for a typed runtime snapshot entry."""
import os
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time
import uuid
import io
import tarfile

import docker

sys.path.insert(0, os.environ['ASB_SNAPSHOT_MODULES'])
from asb_execution import ManagedDockerWorkspace
from asb_guest import stage_auxiliary_tools
from asb_resources import ResourceJournal
from asb_snapshot_control import IsolatedSnapshot
from asb_snapshot_entry import transfer_entry

if os.environ.get('ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED') != '1':
    raise SystemExit('isolated snapshot custody must be enabled')
scratch=Path(os.environ['ASB_SNAPSHOT_TEST_SCRATCH']).resolve(strict=True)
tools={'btrfs':'/usr/bin/btrfs','mkfs.btrfs':'/usr/sbin/mkfs.btrfs',
       'rsync':'/usr/bin/rsync','python3':'/usr/bin/python3.12'}
client=docker.from_env(timeout=60)
directory=Path(tempfile.mkdtemp(prefix='typed-entry-',dir=scratch))
directory.chmod(0o700)
print('evidence='+str(directory),flush=True)


def attempt(replay, archive=None, legacy=False, entry='file', retained=False):
    label=('legacy-' if legacy else 'typed-')+('replay-'+entry if replay else 'record')
    if retained:label += '-retained'
    location=directory/label;location.mkdir(mode=0o700)
    storage=location/'storage';storage.mkdir(mode=0o700)
    if archive is not None:shutil.copyfile(archive,storage/'workspace-snapshots.tar')
    identity='asb-'+uuid.uuid4().hex
    journal=ResourceJournal(client,location,identity)
    workspace=ManagedDockerWorkspace(client,client.images.get(os.environ['ASB_SNAPSHOT_IMAGE']),
        identity,'/testbed',snapshot=True,snapshot_storage=storage,journal=journal,offline=True)
    supervisor=None
    try:
        workspace.__enter__()
        container=workspace.container
        def checked(command):
            result=container.exec_run(command,user='0')
            if result.exit_code:raise RuntimeError('fixture command failed: '+repr(command)+' '+repr(result.output[-2000:]))
            return result.output
        checked(['mkdir','-p','/opt/asb-private','/opt/asb-project','/opt/asb-runtime','/testbed'])
        checked(['/bin/sh','-c','rm -f /run/adduser; mkdir -p /run/mount; printf sentinel > /run/mount/other'])
        if legacy and not replay:
            checked(['mkdir','/run/adduser'])
            checked(['/bin/sh','-c','printf fixture-before > /run/adduser/value'])
        elif entry == 'file':checked(['/bin/sh','-c','printf fixture-before > /run/adduser'])
        elif entry == 'symlink':checked(['ln','-s','/run/mount/other','/run/adduser'])
        retained_snapshots=[]
        task=type('Task',(),{'workspace':workspace,'client':client,'journal':journal,
                            'artifacts':location,'attempt':identity,'checked':staticmethod(checked),
                            'defer_snapshot_cleanup':staticmethod(retained_snapshots.append)})()
        paths=stage_auxiliary_tools(task,tools,(0,0))
        roots=['/etc','/usr','/var']
        if legacy and not replay:roots.append('/run/adduser')
        supervisor=IsolatedSnapshot(task,paths,(0,0),['docker'],time.monotonic()+300,
                                    replay=replay,extra_roots=roots,typed_entry=not legacy or replay)
        marker=('import socket; s=socket.socket(socket.AF_UNIX);'
                's.connect("/opt/asb-private/snapshot.sock");'
                's.sendall(b"tool-%s:fixture\\n");'
                'assert s.makefile("rb").readline().strip().isdigit()')
        if not replay:
            checked(['python3','-c',marker % 'begin'])
            target='/run/adduser/value' if legacy else '/run/adduser'
            checked(['/bin/sh','-c','printf fixture-after > '+target])
        checked(['python3','-c',marker % 'end'])
        target='/run/adduser/value' if legacy else '/run/adduser'
        if checked(['cat',target]) != b'fixture-after':raise AssertionError('wrong entry state')
        if checked(['cat','/run/mount/other']) != b'sentinel':raise AssertionError('sibling changed')
        if retained:supervisor.defer_cleanup=True
        supervisor.close()
        if retained:
            if retained_snapshots != [supervisor]:raise AssertionError('custody not retained')
            backup=supervisor.legacy_root[0]
            container.stop(timeout=2)
            supervisor.finish_retained()
            receipt=json.loads((location/'snapshot-scope.json').read_text())
            if (receipt.get('legacy_root_cleanup') !=
                    'task-stopped-original-entry-container-preservation-required' or
                    not supervisor.legacy_root_preservation_required):
                raise AssertionError('stopped task cleanup was not disclosed')
            journal.preserve(client)
            stream,_=container.get_archive('/run/'+backup)
            with tarfile.open(fileobj=io.BytesIO(b''.join(stream))) as captured:
                member=captured.getmember(backup)
                if entry == 'file':
                    if not member.isfile() or captured.extractfile(member).read() != b'fixture-before':
                        raise AssertionError('preserved original file differs')
                elif not member.issym() or member.linkname != '/run/mount/other':
                    raise AssertionError('preserved original symlink differs')
        supervisor=None
        if legacy and replay and entry == 'file' and not retained:
            if checked(['cat','/run/adduser']) != b'fixture-before':raise AssertionError('file not restored')
        if legacy and replay and entry == 'symlink' and not retained:
            if checked(['readlink','/run/adduser']).strip() != b'/run/mount/other':raise AssertionError('symlink not restored')
        return location/'snapshot-streams.tar'
    finally:
        if supervisor is not None:
            try:supervisor.abort()
            except Exception:pass
        workspace.close();journal.close()


def nested_mount_rejections():
    identity='asb-'+uuid.uuid4().hex
    container=client.containers.create(client.images.get(os.environ['ASB_SNAPSHOT_IMAGE']),
        name=identity,command=['/bin/sh','-c','exec sleep 300'],detach=True,network_mode='none',
        volumes={str(directory):{'bind':'/asb-fixture','mode':'rw'}},cap_add=['SYS_ADMIN'],
        security_opt=['apparmor=unconfined'])
    try:
        container.start()
        def checked(command):
            result=container.exec_run(command,user='0')
            if result.exit_code:raise RuntimeError('fixture mount command failed: '+repr(result.output[-1000:]))
        for which in ('source','destination'):
            code=('import pathlib,subprocess,sys; '
                  'sys.path.insert(0,"/asb-fixture/modules"); '
                  'from asb_snapshot_entry import transfer_entry; '
                  'base=pathlib.Path("/asb-fixture/mount-rejection"); '
                  'selected=base/sys.argv[1]/"adduser"; selected.mkdir(); '
                  'subprocess.run(["mount","--bind",str(base/"mount-source"),str(selected)],check=True); '
                  '\ntry:\n'
                  ' try: transfer_entry(base/"source",base/"destination","adduser",["rsync"])\n'
                  ' except ValueError as error:\n'
                  '  assert "nested filesystem" in str(error),str(error)\n'
                  ' else: raise AssertionError("nested mount was accepted")\n'
                  ' assert (selected/"sentinel").read_text()=="mounted evidence"\n'
                  'finally:\n'
                  ' subprocess.run(["umount",str(selected)],check=True); selected.rmdir()\n')
            checked(['python3','-c',code,which])
        print('source_and_destination_mount_rejections=passed',flush=True)
    finally:
        container.remove(force=True)


try:
    # Stage only the fixture helper, not the host runtime or unrelated data.
    (directory/'modules').mkdir()
    shutil.copyfile(Path(os.environ['ASB_SNAPSHOT_MODULES'])/'asb_snapshot_entry.py',
                    directory/'modules'/'asb_snapshot_entry.py')
    for name in ('source','destination','mount-source'):
        (directory/'mount-rejection'/name).mkdir(parents=True,exist_ok=True)
    (directory/'mount-rejection'/'mount-source'/'sentinel').write_text('mounted evidence')
    nested_mount_rejections()
    tape=attempt(False)
    attempt(True,tape)
    print('typed_record_and_replay=passed',flush=True)
    legacy_tape=attempt(False,legacy=True)
    attempt(True,legacy_tape,legacy=True,entry='file')
    attempt(True,legacy_tape,legacy=True,entry='symlink')
    attempt(True,legacy_tape,legacy=True,entry='file',retained=True)
    attempt(True,legacy_tape,legacy=True,entry='symlink',retained=True)
    print('legacy_record_and_file_symlink_replay=passed',flush=True)
finally:
    client.close()
