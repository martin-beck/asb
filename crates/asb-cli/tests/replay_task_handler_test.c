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

struct marker { uint64_t attempt, operation, phase, generation, leader_generation, monotonic_ns; uint32_t pid, tid; };
struct lifetime { uint64_t generation,operation; };
struct lifecycle { uint64_t kind,parent_generation,generation,operation,monotonic_ns;uint32_t parent_tid,tid; };
static struct marker event;
static struct lifecycle forked,exited;
static unsigned seen,forks,exits;
static int receive(void *context, void *data, size_t size) {
    (void)context;
    if(size==sizeof(event)){memcpy(&event,data,size);seen++;return 0;}
    if(size==sizeof(struct lifecycle)){
        struct lifecycle *item=data;
        if(item->kind==1 && item->operation==2){forked=*item;forks++;}
        if(item->kind==2 && item->operation==2){exited=*item;exits++;}
        return 0;
    }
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
int main(int argc,char **argv) {
    if(argc!=5)return 2;
    signal(SIGPIPE,SIG_IGN);
    if(prctl(PR_SET_CHILD_SUBREAPER,1))return 3;
    int input[2],output[2],result=0,marker_fd=-1;pid_t child=-1;
    struct bpf_object *obj=NULL;struct bpf_link *link=NULL,*fork_link=NULL,*exit_link=NULL;struct ring_buffer *ring=NULL;
    if(pipe(input)||pipe(output))return 3;
    child=fork();if(child<0)return 4;
    if(!child){if(setpgid(0,0))_exit(126);dup2(input[0],0);dup2(output[1],1);close(input[0]);close(input[1]);close(output[0]);close(output[1]);
        execlp("python3","python3","-B",argv[3],argv[2],argv[4],NULL);_exit(127);}
    close(input[0]);close(output[1]);
    if(setpgid(child,child) && errno!=EACCES){result=4;goto cleanup;}
    char text[512];unsigned long long dev,ino;
    if(line(output[0],text,sizeof(text)) || sscanf(text,"{\"ready\": true, \"device\": %llu, \"inode\": %llu}",&dev,&ino)!=2){result=5;goto cleanup;}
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
           event.attempt!=42 || event.operation!=(i<2?2U:3U) || event.phase!=(i%2?2U:1U) ||
           seq!=event.operation || strcmp(phase,i%2?"end":"begin") || hz<=0 || !task_ticks || !leader_ticks ||
           event.generation/(1000000000ULL/(uint64_t)hz)!=task_ticks ||
           event.leader_generation/(1000000000ULL/(uint64_t)hz)!=leader_ticks){result=12;goto cleanup;}
        printf("sequence=%u phase=%s tid=%u generation=%llu leader_generation=%llu\n",seq,phase,tid,
               (unsigned long long)event.generation,(unsigned long long)event.leader_generation);
        if(i==0){
            struct lifetime seed={.generation=event.generation,.operation=2};
            if(bpf_map_update_elem(bpf_object__find_map_fd_by_name(obj,"tasks"),&event.tid,&seed,BPF_NOEXIST)){result=21;goto cleanup;}
        }
        if(getenv("ASB_TEST_CANCEL_BLOCKED")){result=20;goto cleanup;}
        if(write(input[1],"CONTINUE\n",9)!=9){result=13;goto cleanup;}
    }
    pid_t outsider=fork();
    if(outsider<0){result=26;goto cleanup;}
    if(!outsider)_exit(0);
    int outsider_status;pid_t outsider_wait=0;
    for(int i=0;i<100 && !outsider_wait;i++){outsider_wait=waitpid(outsider,&outsider_status,WNOHANG);if(!outsider_wait)usleep(10000);}
    if(outsider_wait!=outsider){
        kill(outsider,SIGKILL);outsider_wait=0;
        for(int i=0;i<100 && !outsider_wait;i++){outsider_wait=waitpid(outsider,&outsider_status,WNOHANG);if(!outsider_wait)usleep(10000);}
        if(outsider_wait!=outsider)fprintf(stderr,"outsider cleanup unconfirmed\n");
        result=26;goto cleanup;
    }
    if(!WIFEXITED(outsider_status)||WEXITSTATUS(outsider_status)){result=26;goto cleanup;}
    unsigned late_pid;
    if(line(output[0],text,sizeof(text)) || sscanf(text,"{\"late_child_alive\": true, \"pid\": %u}",&late_pid)!=1){result=14;goto cleanup;}
    if(ring_buffer__poll(ring,1000)<0 || forks!=1 || forked.tid!=late_pid || !forked.generation || forked.operation!=2){result=22;goto cleanup;}
    if(line(output[0],text,sizeof(text)) || strcmp(text,"CHILD_EXITED\n")){result=23;goto cleanup;}
    if(ring_buffer__poll(ring,1000)<0 || exits!=1 || exited.tid!=late_pid || exited.generation!=forked.generation){result=24;goto cleanup;}
    if(write(input[1],"DONE\n",5)!=5){result=25;goto cleanup;}
    uint32_t zero=0;uint64_t drops=0;
    if(bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(obj,"drops"),&zero,&drops)||drops){result=15;goto cleanup;}
    puts("actual handlers matched; late child fork and exit generation matched; lineage not causal");
cleanup:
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
    return result;
}
