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
        sigset_t blocked, pending;
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGIO);
        assert(sigprocmask(SIG_BLOCK, &blocked, NULL) == 0);
        /* This registration predates collector attachment. */
        assert(fcntl(pipefd[0], F_SETOWN, getpid()) == 0);
        assert(fcntl(pipefd[0], F_SETFL, O_ASYNC | O_NONBLOCK) == 0);
        assert(raise(SIGSTOP) == 0);
        assert(sigpending(&pending) == 0 && sigismember(&pending, SIGIO) == 1);
        int received;
        assert(sigwait(&blocked, &received) == 0 && received == SIGIO);
        assert(signal(SIGIO, SIG_IGN) != SIG_ERR);
        assert(sigprocmask(SIG_UNBLOCK, &blocked, NULL) == 0);
        byte_read(pipefd[0]);
        /* Register again after attachment, making the owner observable. */
        assert(fcntl(pipefd[0], F_SETOWN, getpid()) == 0);
        byte_write(ready[1]);
        byte_read(proceed[0]);
        /* The setter is admitted, but the selected owner is another process. */
        assert(fcntl(pipefd[0], F_SETOWN, getppid()) == 0);
        byte_write(ready[1]);
        byte_read(proceed[0]);
        /* A process group may contain both the setter and another recipient. */
        struct f_owner_ex group = { .type = F_OWNER_PGRP, .pid = getpgrp() };
        assert(fcntl(pipefd[0], F_SETOWN_EX, &group) == 0);
        byte_write(ready[1]);
        byte_read(proceed[0]);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status));
    /* The driver waits for this stopped child and attaches the collector. */
    assert(write(STDOUT_FILENO, &child, sizeof(child)) == sizeof(child));
    byte_read(STDIN_FILENO);
    /* A real signal from the pre-attachment owner must remain untracked. */
    byte_write(pipefd[1]);
    assert(kill(child, SIGCONT) == 0);
    byte_read(ready[0]);
    /* Only the observed admitted registration may produce an owner event. */
    assert(signal(SIGIO, SIG_IGN) != SIG_ERR);
    byte_write(pipefd[1]);
    byte_read(pipefd[0]);
    byte_write(proceed[1]);
    byte_read(ready[0]);
    assert(fcntl(pipefd[0], F_GETOWN) == getpid());
    byte_write(pipefd[1]);
    byte_read(pipefd[0]);
    byte_write(proceed[1]);
    byte_read(ready[0]);
    struct f_owner_ex group;
    assert(fcntl(pipefd[0], F_GETOWN_EX, &group) == 0);
    assert(group.type == F_OWNER_PGRP && group.pid == getpgrp());
    byte_write(pipefd[1]);
    byte_read(pipefd[0]);
    assert(fcntl(pipefd[0], F_SETOWN, 0) == 0);
    assert(fcntl(pipefd[0], F_GETOWN) == 0);
    byte_write(pipefd[1]);
    byte_read(pipefd[0]);
    assert(fcntl(pipefd[0], F_SETOWN, getpid()) == 0);
    byte_write(pipefd[1]);
    byte_write(proceed[1]);
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
    return 0;
}
