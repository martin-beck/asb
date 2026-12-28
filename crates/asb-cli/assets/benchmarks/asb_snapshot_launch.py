"""Private pre-exec rendezvous for an optional snapshot-sync witness.

This child never reports command arguments. A missing observer releases the
original executable; this protocol is not a security or attribution boundary.
"""
import array
import os
import socket
import sys


def main(argv):
    descriptor = int(argv[1])
    channel = socket.socket(fileno=descriptor)
    try:
        channel.settimeout(2)
        challenge = channel.recv(16)
        if len(challenge) == 16:
            try:
                pidfd = os.pidfd_open(os.getpid())
                try:
                    channel.sendmsg([b'ASL1' + challenge],
                                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                      array.array('i', [pidfd]))])
                    channel.recv(2)
                finally:
                    os.close(pidfd)
            except (AttributeError, OSError):
                pass
    except (OSError, ValueError):
        pass
    finally:
        channel.close()
    try:
        os.execvpe(argv[2], argv[2:], os.environ)
    except OSError:
        os._exit(127)


if __name__ == '__main__':
    main(sys.argv)
