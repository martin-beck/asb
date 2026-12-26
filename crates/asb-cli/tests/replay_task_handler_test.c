/* Test-only PID-scoped observer for actual SnapshotReplay socket handlers. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct marker { uint64_t attempt_hi, attempt_lo, ordinal, operation, phase, generation, leader_generation, monotonic_ns; uint32_t pid, tid; };
struct lifetime { uint64_t generation,operation; };
struct lifecycle { uint64_t kind,parent_generation,generation,operation,monotonic_ns;uint32_t parent_tid,tid; };
static struct marker event,first_begin,first_end;
static struct lifecycle forked,exited,handler_exit;
static unsigned seen,forks,exits,handler_exits,unexpected;
static int receive(void *context, void *data, size_t size) {
    (void)context;
    if(size==sizeof(event)){memcpy(&event,data,size);seen++;return 0;}
    if(size==sizeof(struct lifecycle)){
        struct lifecycle *item=data;
        /* This controlled fixture admits just the first handler and its one
           child. Never discard unknown operations or lifecycle identities. */
        if(item->kind==1 && item->operation==2){forked=*item;forks++;}
        else if(item->kind==2 && item->operation==2){exited=*item;exits++;}
        else if(item->kind==2 && item->operation==0){handler_exit=*item;handler_exits++;}
        else unexpected++;
        return 0;
    }
    unexpected++;
    return -1;
}
static uint64_t ticks(uint32_t pid) {
    char path[80],data[4096];snprintf(path,sizeof(path),"/proc/%u/stat",pid);
    FILE *f=fopen(path,"r");if(!f)return 0;
    if(!fgets(data,sizeof(data),f)){fclose(f);return 0;}fclose(f);
    char *tail=strrchr(data,')'),*save=NULL;if(!tail || tail[1]!=' ')return 0;
    char *field=strtok_r(tail+2," ",&save);
    for(int i=3;field && i<22;i++)field=strtok_r(NULL," ",&save);
    return field ? strtoull(field,NULL,10) : 0;
}
static int line(int fd,char *out,size_t cap) {
    size_t n=0;struct pollfd p={.fd=fd,.events=POLLIN};
    while(n+1<cap) {
        if(poll(&p,1,3000)!=1 || read(fd,out+n,1)!=1)return -1;
        if(out[n++]=='\n'){out[n]=0;return 0;}
    }return -1;
}
static int socket_identity(const char *path,struct stat *value) {
    if(lstat(path,value))return -1;
    if(!S_ISSOCK(value->st_mode)){errno=EINVAL;return -1;}
    return 0;
}
int main(int argc,char **argv) {
    if(argc!=5)return 2;
    signal(SIGPIPE,SIG_IGN);
    if(prctl(PR_SET_CHILD_SUBREAPER,1))return 3;
    int input[2],output[2],result=0,marker_fd=-1,outsider_pipe[2]={-1,-1};pid_t child=-1,outsider=-1;
    struct stat socket_before;int socket_owned=0,group_gone=0;
    struct bpf_object *obj=NULL;struct bpf_link *link=NULL,*fork_link=NULL,*exit_link=NULL;struct ring_buffer *ring=NULL;
    if(pipe(input)||pipe(output))return 3;
    child=fork();if(child<0)return 4;
    if(!child){if(setpgid(0,0))_exit(126);dup2(input[0],0);dup2(output[1],1);close(input[0]);close(input[1]);close(output[0]);close(output[1]);
        execlp("python3","python3","-B",argv[3],argv[2],argv[4],NULL);_exit(127);}
    close(input[0]);close(output[1]);
    if(setpgid(child,child) && errno!=EACCES){result=4;goto cleanup;}
    char text[512];unsigned long long dev,ino;
    if(line(output[0],text,sizeof(text)) || sscanf(text,"{\"ready\": true, \"device\": %llu, \"inode\": %llu}",&dev,&ino)!=2){result=5;goto cleanup;}
    if(socket_identity(argv[4],&socket_before)){result=5;goto cleanup;}
    socket_owned=1;
    marker_fd=open(argv[2],O_RDONLY|O_CLOEXEC|O_NOFOLLOW);struct stat st;
    if(marker_fd<0 || fstat(marker_fd,&st) || (unsigned long long)st.st_dev!=dev || (unsigned long long)st.st_ino!=ino){result=6;goto cleanup;}
    char fdpath[64];snprintf(fdpath,sizeof(fdpath),"/proc/self/fd/%d",marker_fd);
    obj=bpf_object__open_file(argv[1],NULL);if(!obj || libbpf_get_error(obj)){obj=NULL;result=7;goto cleanup;}
    if(bpf_object__load(obj)){result=8;goto cleanup;}
    /* Root generation comes from the first observed handler event below;
       root admission by ticks is deliberately not represented as qualified. */
    LIBBPF_OPTS(bpf_uprobe_opts,opts,.func_name="asb_replay_apply_marker");
    link=bpf_program__attach_uprobe_opts(bpf_object__find_program_by_name(obj,"replay_marker"),child,fdpath,0,&opts);
    if(!link || libbpf_get_error(link)){link=NULL;result=9;goto cleanup;}
    fork_link=bpf_program__attach(bpf_object__find_program_by_name(obj,"replay_fork"));
    exit_link=bpf_program__attach(bpf_object__find_program_by_name(obj,"replay_exit"));
    if(!fork_link || libbpf_get_error(fork_link) || !exit_link || libbpf_get_error(exit_link)){
        if(libbpf_get_error(fork_link))fork_link=NULL;
        if(libbpf_get_error(exit_link))exit_link=NULL;
        result=9;goto cleanup;
    }
    ring=ring_buffer__new(bpf_object__find_map_fd_by_name(obj,"events"),receive,NULL,NULL);
    if(!ring || write(input[1],"START\n",6)!=6){result=10;goto cleanup;}
    if(getenv("ASB_TEST_CANCEL")){result=19;goto cleanup;}
    for(unsigned i=0;i<4;i++) {
        unsigned tid,seq;char phase[16];
        if(line(output[0],text,sizeof(text)) || sscanf(text,"{\"tid\": %u, \"sequence\": %u, \"phase\": \"%15[^\"]\"}",&tid,&seq,phase)!=3){result=11;goto cleanup;}
        uint64_t task_ticks=ticks(tid),leader_ticks=ticks(child);long hz=sysconf(_SC_CLK_TCK);
        if(ring_buffer__poll(ring,1000)<0 || seen!=i+1 || event.pid!=(uint32_t)child || event.tid!=tid ||
           event.attempt_hi!=42 || event.attempt_lo!=43 || event.ordinal!=(i<2?4U:1U) ||
           event.operation!=(i<2?2U:3U) || event.phase!=(i%2?2U:1U) ||
           seq!=event.operation || strcmp(phase,i%2?"end":"begin") || hz<=0 || !task_ticks || !leader_ticks ||
           event.generation/(1000000000ULL/(uint64_t)hz)!=task_ticks ||
           event.leader_generation/(1000000000ULL/(uint64_t)hz)!=leader_ticks){result=12;goto cleanup;}
        printf("sequence=%u phase=%s tid=%u generation=%llu leader_generation=%llu\n",seq,phase,tid,
               (unsigned long long)event.generation,(unsigned long long)event.leader_generation);
        if(i==0){
            first_begin=event;
            struct lifetime seed={.generation=event.generation,.operation=2};
            if(bpf_map_update_elem(bpf_object__find_map_fd_by_name(obj,"tasks"),&event.tid,&seed,BPF_NOEXIST)){result=21;goto cleanup;}
        }
        if(i==1)first_end=event;
        if(getenv("ASB_TEST_CANCEL_BLOCKED")){result=20;goto cleanup;}
        if(write(input[1],"CONTINUE\n",9)!=9){result=13;goto cleanup;}
    }
    if(pipe(outsider_pipe)){result=26;goto cleanup;}
    outsider=fork();
    if(outsider<0){result=26;goto cleanup;}
    if(!outsider){char release;close(outsider_pipe[1]);
        _exit(read(outsider_pipe[0],&release,1)==1 && release=='X' ? 0 : 1);}
    close(outsider_pipe[0]);outsider_pipe[0]=-1;
    /* Check while the unrelated child is alive, before exit can remove it. */
    struct lifetime outsider_lifetime;
    uint32_t outsider_tid=(uint32_t)outsider;
    errno=0;
    if(bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(obj,"tasks"),&outsider_tid,&outsider_lifetime)==0 || errno!=ENOENT){result=27;goto cleanup;}
    if(write(outsider_pipe[1],"X",1)!=1){result=26;goto cleanup;}
    close(outsider_pipe[1]);outsider_pipe[1]=-1;
    int outsider_status;pid_t outsider_wait=0;
    for(int i=0;i<100 && !outsider_wait;i++){outsider_wait=waitpid(outsider,&outsider_status,WNOHANG);if(!outsider_wait)usleep(10000);}
    if(outsider_wait!=outsider || !WIFEXITED(outsider_status)||WEXITSTATUS(outsider_status)){result=26;goto cleanup;}
    outsider=-1;
    unsigned late_pid;
    if(line(output[0],text,sizeof(text)) || sscanf(text,"{\"late_child_alive\": true, \"pid\": %u}",&late_pid)!=1){result=14;goto cleanup;}
    if(ring_buffer__poll(ring,1000)<0 || unexpected || forks!=1 || exits || handler_exits!=1 ||
       forked.tid!=late_pid || forked.tid==outsider_tid || !forked.generation || forked.operation!=2 ||
       forked.parent_tid!=first_begin.tid || forked.parent_generation!=first_begin.generation ||
       first_end.tid!=first_begin.tid || first_end.generation!=first_begin.generation ||
       handler_exit.tid!=first_begin.tid || handler_exit.generation!=first_begin.generation ||
       handler_exit.tid==outsider_tid || handler_exit.parent_tid || handler_exit.parent_generation ||
       handler_exit.monotonic_ns<=first_end.monotonic_ns ||
       forked.monotonic_ns<first_begin.monotonic_ns || forked.monotonic_ns>first_end.monotonic_ns){
        fprintf(stderr,"fork mismatch: unexpected=%u forks=%u exits=%u handler_exits=%u child=%u/%u outsider=%u generation=%llu operation=%llu parent=%u/%u generation=%llu/%llu begin=%llu fork=%llu end=%llu\n",
                unexpected,forks,exits,handler_exits,forked.tid,late_pid,outsider_tid,(unsigned long long)forked.generation,
                (unsigned long long)forked.operation,forked.parent_tid,first_begin.tid,
                (unsigned long long)forked.parent_generation,(unsigned long long)first_begin.generation,
                (unsigned long long)first_begin.monotonic_ns,(unsigned long long)forked.monotonic_ns,
                (unsigned long long)first_end.monotonic_ns);
        result=22;goto cleanup;}
    if(line(output[0],text,sizeof(text)) || strcmp(text,"CHILD_EXITED\n")){result=23;goto cleanup;}
    if(ring_buffer__poll(ring,1000)<0 || unexpected || forks!=1 || exits!=1 || handler_exits!=1 ||
       exited.tid!=late_pid || exited.tid==outsider_tid || exited.generation!=forked.generation ||
       exited.operation!=2 || exited.parent_tid || exited.parent_generation ||
       exited.monotonic_ns<=first_end.monotonic_ns || exited.monotonic_ns<forked.monotonic_ns){result=24;goto cleanup;}
    /* Stop new fork and exit observations before the final map/ring check.
       This is a bounded fixture check, not proof of callback quiescence. */
    if(bpf_link__destroy(fork_link)){fork_link=NULL;result=29;goto cleanup;}
    fork_link=NULL;
    if(bpf_link__destroy(exit_link)){exit_link=NULL;result=29;goto cleanup;}
    exit_link=NULL;
    if(ring_buffer__poll(ring,0)<0 || unexpected || forks!=1 || exits!=1 || handler_exits!=1){result=29;goto cleanup;}
    uint32_t key;
    if(bpf_map_get_next_key(bpf_object__find_map_fd_by_name(obj,"tasks"),NULL,&key)==0 || errno!=ENOENT ||
       forked.parent_tid==outsider_tid || handler_exit.tid==outsider_tid || exited.tid==outsider_tid){result=28;goto cleanup;}
    if(write(input[1],"DONE\n",5)!=5){result=25;goto cleanup;}
    uint32_t zero=0;uint64_t drops=0;
    if(bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(obj,"drops"),&zero,&drops)||drops){result=15;goto cleanup;}
    puts("actual handlers matched; late child fork and exit generation matched; lineage not causal");
cleanup:
    if(outsider_pipe[0]>=0)close(outsider_pipe[0]);
    if(outsider_pipe[1]>=0)close(outsider_pipe[1]);
    if(outsider>0){int status;pid_t waited=waitpid(outsider,&status,WNOHANG);
        if(!waited){kill(outsider,SIGKILL);for(int i=0;i<100 && !waited;i++){waited=waitpid(outsider,&status,WNOHANG);if(!waited)usleep(10000);}}
        if(waited!=outsider && !(waited<0 && errno==ECHILD)){fprintf(stderr,"outsider cleanup unconfirmed\n");if(!result)result=26;}}
    if(result && write(input[1],"CANCEL\n",7)<0 && errno!=EPIPE)
        fprintf(stderr,"cancellation delivery unconfirmed\n");
    if(ring)ring_buffer__free(ring);
    if(exit_link)bpf_link__destroy(exit_link);
    if(fork_link)bpf_link__destroy(fork_link);
    if(link)bpf_link__destroy(link);
    if(obj)bpf_object__close(obj);
    if(marker_fd>=0)close(marker_fd);
    close(input[1]);close(output[0]);
    if(child>0){int status;pid_t waited=0;for(int i=0;i<200 && !waited;i++){waited=waitpid(child,&status,WNOHANG);if(!waited)usleep(10000);}
        if(waited!=child){kill(-child,SIGKILL);waited=0;
            for(int i=0;i<100 && !waited;i++){waited=waitpid(child,&status,WNOHANG);if(!waited)usleep(10000);}
            if(waited!=child)fprintf(stderr,"handler cleanup unconfirmed\n");
            if(!result)result=16;}
        else if((!WIFEXITED(status)||WEXITSTATUS(status))&&!result)result=17;
        if(kill(-child,0)==0 || errno!=ESRCH){
            kill(-child,SIGKILL);
            for(int i=0;i<100;i++){while(waitpid(-child,&status,WNOHANG)>0){}if(kill(-child,0)<0 && errno==ESRCH)break;usleep(10000);}
            if(kill(-child,0)==0 || errno!=ESRCH){fprintf(stderr,"owned process group cleanup unconfirmed\n");if(!result)result=18;}
        }}
    if(child>0 && kill(-child,0)<0 && errno==ESRCH)group_gone=1;
    if(socket_owned && group_gone){
        struct stat socket_after;
        if(!socket_identity(argv[4],&socket_after)){
            if(socket_before.st_dev!=socket_after.st_dev || socket_before.st_ino!=socket_after.st_ino || unlink(argv[4])){
                fprintf(stderr,"fixture socket cleanup unconfirmed\n");if(!result)result=30;
            }
        }else if(errno!=ENOENT){fprintf(stderr,"fixture socket cleanup unconfirmed\n");if(!result)result=30;}
    }
    return result;
}
