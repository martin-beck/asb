"""Opt-in real-Docker test of retained snapshot custody through evaluation."""
import json
import os
from pathlib import Path
import tempfile
import time
import uuid

import docker

ROOT=Path(__file__).resolve().parents[5]
import sys
sys.path.insert(0,str(ROOT/'crates/asb-cli/assets/benchmarks'))
from asb_execution import ManagedDockerWorkspace
from asb_guest import stage_auxiliary_tools
from asb_resources import ResourceJournal
from asb_snapshot_control import IsolatedSnapshot

if os.environ.get('ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED') != '1':
    raise SystemExit('set ASB_EXPERIMENTAL_SNAPSHOT_ISOLATED=1 for this isolated Docker fixture')
scratch=Path(os.environ['ASB_SNAPSHOT_TEST_SCRATCH']).resolve(strict=True)
tools={'btrfs':'/usr/bin/btrfs','mkfs.btrfs':'/usr/sbin/mkfs.btrfs',
       'rsync':'/usr/bin/rsync','python3':'/usr/bin/python3.12'}
client=docker.from_env(timeout=60)
directory=Path(tempfile.mkdtemp(prefix='retained-custody-',dir=scratch))
directory.chmod(0o700)
storage=directory/'storage';storage.mkdir(mode=0o700)
attempt='asb-'+uuid.uuid4().hex
journal=ResourceJournal(client,directory,attempt)
workspace=ManagedDockerWorkspace(client,client.images.get(os.environ['ASB_SNAPSHOT_IMAGE']),
                                 attempt,'/testbed',snapshot=True,snapshot_storage=storage,journal=journal)
supervisor=None
try:
    workspace.__enter__()
    container=workspace.container
    def checked(command):
        result=container.exec_run(command,user='0')
        if result.exit_code:raise RuntimeError('fixture setup failed')
        return result.output
    checked(['mkdir','-p','/opt/asb-private','/opt/asb-project','/opt/asb-runtime','/testbed'])
    retained=[]
    task=type('Task',(),{'workspace':workspace,'client':client,'journal':journal,
                        'artifacts':directory,'attempt':attempt,'checked':staticmethod(checked),
                        'defer_snapshot_cleanup':staticmethod(retained.append)})()
    paths=stage_auxiliary_tools(task,tools,(0,0))
    if os.environ.get('ASB_SNAPSHOT_TEST_APPARMOR') == '1':
        # This is the same Node client used by the Pi adapter, not merely the
        # unconfined Python health probe performed by the custody controller.
        node=os.environ['ASB_SNAPSHOT_TEST_NODE']
        node_source=(ROOT/'crates/asb-cli/assets/scripts/native-snapshot-boundary.mjs').read_bytes()
        import io
        import tarfile
        with tempfile.TemporaryFile(dir=directory) as archive:
            with tarfile.open(fileobj=archive,mode='w') as stream:
                for name,data in [('native-snapshot-boundary.mjs',node_source),
                                  ('node',Path(node).read_bytes())]:
                    entry=tarfile.TarInfo(name);entry.size=len(data);entry.mode=0o755 if name=='node' else 0o644
                    stream.addfile(entry,io.BytesIO(data))
            archive.seek(0)
            if not container.put_archive('/opt/asb-private',archive):raise RuntimeError('fixture upload failed')
    supervisor=IsolatedSnapshot(task,paths,(0,0),['docker'],time.monotonic()+300)
    supervisor.defer_cleanup=True
    if os.environ.get('ASB_SNAPSHOT_TEST_APPARMOR') == '1':
        # Transition before exec matches the measured principal, while keeping
        # the controller outside the agent's profile.
        launcher=('import os; f=open("/proc/self/attr/apparmor/current","w");'
                  'f.write("changeprofile asb-observe-complain");f.close();'
                  'os.execv("/opt/asb-private/node",["/opt/asb-private/node","--input-type=module","-e",'
                  '"import {snapshotBoundary} from \'/opt/asb-private/native-snapshot-boundary.mjs\'; "'
                  '"await snapshotBoundary(\'/opt/asb-private/snapshot.sock\',\'record\',\'begin\',0,\'pi\'); "'
                  '"await snapshotBoundary(\'/opt/asb-private/snapshot.sock\',\'record\',\'end\',0,\'pi\');"])')
        checked(['python3','-c',launcher])
    marker=('import socket,pathlib; '
            's=socket.socket(socket.AF_UNIX);s.connect("/opt/asb-private/snapshot.sock");'
            's.sendall(b"tool-begin:fixture\\n");assert s.makefile("rb").readline().strip().isdigit();s.close();'
            'pathlib.Path("/testbed/result").write_text("graded");'
            's=socket.socket(socket.AF_UNIX);s.connect("/opt/asb-private/snapshot.sock");'
            's.sendall(b"tool-end:fixture\\n");assert s.makefile("rb").readline().strip().isdigit();s.close()')
    checked(['python3','-c',marker])
    checked(['/bin/sh','-c','cd /testbed && sleep 600 >/dev/null 2>&1 &'])
    supervisor.close()
    assert retained == [supervisor]
    assert (directory/'snapshot-streams.tar').is_file()
    assert json.loads((directory/'snapshot-scope.json').read_text())['status'] == 'snapshot-settled-cleanup-pending'
    assert checked(['cat','/testbed/result']) == b'graded'
    try:supervisor.finish_retained()
    except Exception as error:
        if 'still running' not in str(error):raise
    else:raise AssertionError('custody unexpectedly settled before grading')
    container.stop(timeout=2)
    supervisor.finish_retained()
    assert json.loads((directory/'snapshot-scope.json').read_text())['status'] == 'settled'
    print('retained_cwd_grade_and_custody_cleanup=passed evidence='+str(directory),flush=True)
finally:
    if supervisor is not None and supervisor.process is not None:
        if workspace.container is not None:
            try:workspace.container.stop(timeout=2)
            except Exception:pass
        try:supervisor.abort()
        except Exception:pass
    workspace.close()
    journal.close()
    client.close()
