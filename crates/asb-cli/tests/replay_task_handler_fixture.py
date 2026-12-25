"""Test-only actual SnapshotReplay handlers with a synthetic apply operation."""
import ctypes
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'assets/benchmarks'))
from asb_snapshot_service import MarkerServer, SnapshotReplay

library_fd=os.open(sys.argv[1],os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
library=ctypes.CDLL('/proc/self/fd/'+str(library_fd))
identity=os.fstat(library_fd)
marker=library.asb_replay_apply_marker
marker.argtypes=(ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64)
path=sys.argv[2]
child=None
cancelled=threading.Event()
waiting=threading.Event()
control=threading.Condition()
permits=0
done=threading.Event()


def control_reader():
    global permits
    for command in sys.stdin:
        with control:
            if command == 'CONTINUE\n':permits += 1
            elif command == 'DONE\n':done.set();control.notify_all();return
            elif command == 'CANCEL\n':cancelled.set()
            else:cancelled.set()
            control.notify_all()
            if cancelled.is_set():return
    with control:
        cancelled.set();control.notify_all()


class Witness:
    def observe(self,phase,alias,sequence,outcome=None):
        marker(42,sequence,1 if phase=='begin' else 2)
        print(json.dumps({'tid':threading.get_native_id(),'sequence':sequence,'phase':phase}),flush=True)
        global permits
        with control:
            if not control.wait_for(lambda:permits or cancelled.is_set(),timeout=3):
                cancelled.set()
            if cancelled.is_set():raise RuntimeError('fixture control stopped')
            permits -= 1


def apply(sequence):
    global child
    if sequence==2:
        child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(2)'])


service=SnapshotReplay([('pi-4',2),('pi-1',3)],apply,witness=Witness())
original_wait=service.changed.wait
def observed_wait(timeout=None):
    waiting.set()
    return original_wait(timeout)
service.changed.wait=observed_wait
server=MarkerServer(path,service)
server_thread=threading.Thread(target=server.serve_forever);server_thread.start()
print(json.dumps({'ready':True,'device':identity.st_dev,'inode':identity.st_ino}),flush=True)
clients=[]


def request(alias):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(4);client.connect(path);client.sendall(('tool-end:'+alias+'\n').encode())
        return client.makefile('rb').readline()


try:
    if sys.stdin.readline() != 'START\n':raise RuntimeError('fixture did not start')
    controller=threading.Thread(target=control_reader,daemon=True);controller.start()
    results={}
    def run(alias):results[alias]=request(alias)
    later=threading.Thread(target=run,args=('pi-1',));later.start();clients.append(later)
    if not waiting.wait(3):raise RuntimeError('later request did not enter replay wait')
    first=threading.Thread(target=run,args=('pi-4',));first.start();clients.append(first)
    for client in clients:client.join(timeout=5)
    if any(client.is_alive() for client in clients) or results != {'pi-4':b'2\n','pi-1':b'3\n'}:
        raise RuntimeError('fixture requests did not settle')
    service.finish()
    print(json.dumps({'late_child_alive':child is not None and child.poll() is None,'pid':child.pid}),flush=True)
    if child.wait(timeout=4)!=0:raise RuntimeError('fixture child failed')
    print('CHILD_EXITED',flush=True)
    if not done.wait(3):raise RuntimeError('fixture observer did not settle')
finally:
    with control:
        cancelled.set();control.notify_all()
    server.interrupt_clients();service.invalidate();server.shutdown();server.server_close();server_thread.join(timeout=2)
    for client in clients:client.join(timeout=2)
    if child is not None and child.poll() is None:
        child.terminate()
        try:child.wait(timeout=2)
        except subprocess.TimeoutExpired:child.kill();child.wait(timeout=2)
    Path(path).unlink(missing_ok=True)
    os.close(library_fd)
