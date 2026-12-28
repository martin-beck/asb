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
    error_descriptor = int(argv[2])
    os.set_inheritable(error_descriptor, False)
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
        os.execvpe(argv[3], argv[3:], os.environ)
    except OSError as error:
        try:os.write(error_descriptor, str(error.errno or 0).encode('ascii'))
        except OSError:pass
        os._exit(127)


if __name__ == '__main__':
    main(sys.argv)
