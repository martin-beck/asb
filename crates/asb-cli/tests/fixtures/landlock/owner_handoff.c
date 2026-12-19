/* Opt-in kernel fixture: attach the supplied helper before releasing the child. */
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static void byte_write(int fd) { assert(write(fd, "x", 1) == 1); }
static void byte_read(int fd) { char value; assert(read(fd, &value, 1) == 1); }

int main(void)
{
    int pipefd[2], ready[2], proceed[2];
    assert(pipe(pipefd) == 0 && pipe(ready) == 0 && pipe(proceed) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(signal(SIGIO, SIG_IGN) != SIG_ERR);
        assert(raise(SIGSTOP) == 0);
        assert(fcntl(pipefd[0], F_SETOWN, getpid()) == 0);
        assert(fcntl(pipefd[0], F_SETFL, O_ASYNC | O_NONBLOCK) == 0);
        byte_write(ready[1]);
        byte_read(proceed[0]);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status));
    /* The driver waits for this stopped child and attaches the collector. */
    assert(write(STDOUT_FILENO, &child, sizeof(child)) == sizeof(child));
    byte_read(STDIN_FILENO);
    assert(kill(child, SIGCONT) == 0);
    byte_read(ready[0]);
    /* First delivery uses the admitted owner; second follows an outside setter. */
    assert(signal(SIGIO, SIG_IGN) != SIG_ERR);
    byte_write(pipefd[1]);
    assert(fcntl(pipefd[0], F_SETOWN, getpid()) == 0);
    byte_write(pipefd[1]);
    byte_write(proceed[1]);
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    return 0;
}
