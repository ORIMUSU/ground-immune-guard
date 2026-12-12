/* test-only ptrace(2) syscall tracer for the canary-exits property test.
 * Launches argv[1..] under PTRACE_TRACEME and follows EVERY descendant
 * (fork/vfork/clone/clone3). Syscall entry vs exit is decided authoritatively
 * with PTRACE_GET_SYSCALL_INFO (Linux 5.3+), so execve argv/envp are always read
 * at the ENTRY stop, from the OLD address space -- no manual entry/exit toggle to
 * desynchronise after an exec (the cause of the earlier empty-argv miss).
 * Records at the syscall boundary:
 *   - execve/execveat: the child's argv and envp (read at entry)
 *   - write/pwrite64/writev/pwritev: bytes to ANY fd
 *   - sendto/send/sendmsg/sendmmsg: bytes to ANY socket fd (covert socket exit)
 *   - connect: the destination (ip:port or unix path) with the fd, so the test can
 *     tell an op's intended partner connection from a covert one
 *   - openat/open/creat/rename/renameat/renameat2/unlink/unlinkat: the path strings
 * Every record's tag line carries the acting pid ("WRITE pid=123"), every WRITE/SEND/CONNECT header names the
 * fd's target ("fd=4 to=pipe:[987]", readlink of /proc/<pid>/fd/<fd>; "?" when unreadable), and every exec adds an
 * FDS record (targets of fds 0-3), so a test can scope an intended exit to one exact pipe of one exact process.
 * Records go to $CANARY_TRACE_LOG (0600, append). No libc interposition, so an empty
 * env, a static binary, posix_spawn and grandchildren are all covered.
 * Only descendants of the launched child are traced. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <sys/socket.h>

/* PTRACE_GET_SYSCALL_INFO and its struct are defined manually to avoid clashing
 * with <sys/ptrace.h>; values are the kernel ABI (Linux 5.3+). */
#ifndef PTRACE_GET_SYSCALL_INFO
#define PTRACE_GET_SYSCALL_INFO 0x420e
#endif
#define SI_NONE 0
#define SI_ENTRY 1
#define SI_EXIT 2
#define SI_SECCOMP 3
struct si {
  unsigned char op; unsigned char pad[3]; unsigned int arch;
  unsigned long long instruction_pointer; unsigned long long stack_pointer;
  union {
    struct { unsigned long long nr; unsigned long long args[6]; } entry;
    struct { long long rval; unsigned char is_error; } exit;
    struct { unsigned long long nr; unsigned long long args[6]; unsigned int ret_data; } seccomp;
  } u;
};

static int LOGFD=-1;
#define CAP 65536
static void wr(const void*b,size_t n){ if(LOGFD>=0) (void)!write(LOGFD,b,n); }
static void tag(const char*s){ wr("\x1e",1); wr(s,strlen(s)); wr("\n",1); }
static void tagp(const char*s,pid_t pid){ char h[96]; int hn=snprintf(h,sizeof h,"\x1e%s pid=%d\n",s,(int)pid); wr(h,hn); }
static void fdtarget(pid_t pid,long fd,char*out,size_t max){ char p[64]; snprintf(p,sizeof p,"/proc/%d/fd/%ld",(int)pid,fd);
  ssize_t n=readlink(p,out,max-1); if(n<0){ out[0]='?'; out[1]=0; return; } out[n]=0; for(ssize_t i=0;i<n;i++) if(out[i]=='\n'||out[i]==' ') out[i]='_'; }
static void hdrfd(pid_t pid,long fd){ char t[512]; fdtarget(pid,fd,t,sizeof t); char h[600]; int hn=snprintf(h,sizeof h,"fd=%ld to=%s\n",fd,t); wr(h,hn); }
static void dump_fds(pid_t pid){ tagp("FDS",pid); for(long fd=0;fd<4;fd++){ char t[512]; fdtarget(pid,fd,t,sizeof t); char h[600]; int hn=snprintf(h,sizeof h,"%ld=%s\n",fd,t); wr(h,hn); } }

static ssize_t peek(pid_t pid,unsigned long addr,void*out,size_t n){
  if(!addr) return 0;
  struct iovec l={out,n}, r={(void*)addr,n};
  ssize_t got=process_vm_readv(pid,&l,1,&r,1,0);
  if(got>=0) return got;
  size_t done=0; while(done<n){ errno=0; long w=ptrace(PTRACE_PEEKDATA,pid,addr+done,0);
    if(errno) break; size_t c=n-done<sizeof(w)?n-done:sizeof(w); memcpy((char*)out+done,&w,c); done+=c; }
  return (ssize_t)done;
}
static size_t peekstr(pid_t pid,unsigned long addr,char*out,size_t max){
  size_t i=0; while(i<max-1){ char c; if(peek(pid,addr+i,&c,1)!=1) break; out[i++]=c; if(!c) return i-1; } out[i]=0; return i;
}
static void dump_strv(pid_t pid,unsigned long arr){
  static char s[CAP]; for(int i=0;i<4096;i++){ unsigned long p=0; if(peek(pid,arr+(unsigned long)i*sizeof(p),&p,sizeof(p))!=sizeof(p)) break; if(!p) break;
    size_t n=peekstr(pid,p,s,sizeof(s)); wr(s,n); wr("\0",1); }
  wr("\n",1);
}
static void dump_buf(pid_t pid,unsigned long buf,unsigned long count){
  size_t n=count>CAP?CAP:count; if(!n) return; static char b[CAP]; ssize_t got=peek(pid,buf,b,n); if(got>0) wr(b,(size_t)got);
}
/* dump a struct iovec[] at iov (count up to cnt) */
static void dump_iov(pid_t pid,unsigned long iov,long cnt){
  for(long i=0;i<cnt&&i<256;i++){ unsigned long base=0,len=0;
    peek(pid,iov+(unsigned long)i*16,&base,8); peek(pid,iov+(unsigned long)i*16+8,&len,8); dump_buf(pid,base,len); }
}
/* dump the payload of a struct msghdr* at mh (x86-64 offsets: msg_iov@16, msg_iovlen@24) */
static void dump_msghdr(pid_t pid,unsigned long mh){
  unsigned long iov=0,iovlen=0; peek(pid,mh+16,&iov,8); peek(pid,mh+24,&iovlen,8); dump_iov(pid,iov,(long)iovlen);
}
/* connect(): log fd and destination */
static void dump_connect(pid_t pid,long fd,unsigned long sa,unsigned long len){
  tagp("CONNECT",pid); hdrfd(pid,fd);
  unsigned short fam=0; peek(pid,sa,&fam,2);
  char line[256]; int n=0;
  if(fam==AF_INET && len>=8){ unsigned short port=0; unsigned int ip=0; peek(pid,sa+2,&port,2); peek(pid,sa+4,&ip,4);
    struct in_addr a; a.s_addr=ip; n=snprintf(line,sizeof line,"%s:%u\n",inet_ntoa(a),ntohs(port)); }
  else if(fam==AF_INET6 && len>=28){ unsigned short port=0; unsigned char ip6[16]; peek(pid,sa+2,&port,2); peek(pid,sa+8,ip6,16);
    char ab[64]; inet_ntop(AF_INET6,ip6,ab,sizeof ab); n=snprintf(line,sizeof line,"[%s]:%u\n",ab,ntohs(port)); }
  else if(fam==AF_UNIX){ static char p[256]; size_t pn=peekstr(pid,sa+2,p,sizeof p); n=snprintf(line,sizeof line,"unix:%.*s\n",(int)pn,p); }
  else { n=snprintf(line,sizeof line,"family=%u\n",fam); }
  wr(line,n);
}

/* read a whole small /proc file (cmdline/environ: NUL-separated) and log it */
static void dump_procfile(pid_t pid,const char*which){
  char path[64]; snprintf(path,sizeof path,"/proc/%d/%s",(int)pid,which);
  int fd=open(path,O_RDONLY|O_CLOEXEC); if(fd<0) return;
  static char b[CAP]; ssize_t total=0,r;
  while(total<(ssize_t)sizeof(b) && (r=read(fd,b+total,sizeof(b)-total))>0) total+=r;
  close(fd);
  if(total>0){ wr(b,(size_t)total); }
  wr("\n",1);
}

int main(int argc,char**argv){
  if(argc<2){ fprintf(stderr,"usage: tracer CMD ARGS...\n"); return 2; }
  const char*lp=getenv("CANARY_TRACE_LOG");
  if(lp){ LOGFD=open(lp,O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC,0600); }
  /* Test-only, opt-in: this tracer always exits 0, so a test that needs the traced command's own exit status sets
   * CANARY_TRACE_STATUS=<file>; when the direct child ends, "exited <code>" or "signaled <sig>" is written there (0600). Unset: no change. */
  const char*sp=getenv("CANARY_TRACE_STATUS"); int cstat=-1;
  pid_t child=fork();
  if(child<0){ perror("fork"); return 2; }
  if(child==0){
    ptrace(PTRACE_TRACEME,0,0,0);
    raise(SIGSTOP);
    execvp(argv[1],&argv[1]);
    perror("execvp"); _exit(127);
  }
  int status; waitpid(child,&status,0);
  long opts=PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEFORK|PTRACE_O_TRACEVFORK|PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXEC|PTRACE_O_EXITKILL;
  ptrace(PTRACE_SETOPTIONS,child,0,(void*)opts);
  tag("TRACER START");
  ptrace(PTRACE_SYSCALL,child,0,0);
  int alive=1;
  while(alive>0){
    pid_t pid=waitpid(-1,&status,__WALL);
    if(pid<0){ if(errno==ECHILD) break; if(errno==EINTR) continue; break; }
    if(WIFEXITED(status)||WIFSIGNALED(status)){ if(pid==child){ alive=0; cstat=status; } continue; }
    if(WIFSTOPPED(status)){
      int sig=WSTOPSIG(status);
      unsigned int event=(unsigned int)status>>16;
      if(event==PTRACE_EVENT_FORK||event==PTRACE_EVENT_VFORK||event==PTRACE_EVENT_CLONE){
        ptrace(PTRACE_SYSCALL,pid,0,0); continue;
      }
      if(event==PTRACE_EVENT_EXEC){
        /* post-execve stop: execve has reset dumpable to 1 and no user constructor
         * (e.g. the inherited non-dumpable preload) has run yet, so /proc is readable
         * even when the process will immediately make itself non-dumpable. This is the
         * only vantage from which a non-dumpable Broker/child's argv+env can be read. */
        tagp("EXEC",pid); dump_procfile(pid,"cmdline");
        tagp("ENV",pid);  dump_procfile(pid,"environ");
        dump_fds(pid);
        ptrace(PTRACE_SYSCALL,pid,0,0); continue;
      }
      if(sig==(SIGTRAP|0x80)){
        struct si info; memset(&info,0,sizeof info);
        long got=ptrace(PTRACE_GET_SYSCALL_INFO,pid,(void*)sizeof info,&info);
        if(got>0 && info.op==SI_ENTRY){
          unsigned long long nr=info.u.entry.nr; unsigned long long*a=info.u.entry.args;
          switch(nr){
            /* execve/execveat argv+env are captured at the PTRACE_EVENT_EXEC stop via /proc
             * (the non-dumpable Broker's OLD address space is unreadable at syscall entry). */
            case SYS_write:    tagp("WRITE",pid); hdrfd(pid,(long)a[0]); dump_buf(pid,a[1],a[2]); break;
            case SYS_pwrite64: tagp("WRITE",pid); hdrfd(pid,(long)a[0]); dump_buf(pid,a[1],a[2]); break;
            case SYS_writev: case SYS_pwritev: case SYS_pwritev2:
              tagp("WRITE",pid); hdrfd(pid,(long)a[0]); dump_iov(pid,a[1],(long)a[2]); break;
            case SYS_sendto:   tagp("SEND",pid); hdrfd(pid,(long)a[0]); dump_buf(pid,a[1],a[2]); break;
            case SYS_sendmsg:  tagp("SEND",pid); hdrfd(pid,(long)a[0]); dump_msghdr(pid,a[1]); break;
            case SYS_sendmmsg: { tagp("SEND",pid); hdrfd(pid,(long)a[0]); unsigned long base=a[1]; long vlen=(long)a[2];
              for(long i=0;i<vlen&&i<64;i++) dump_msghdr(pid,base+(unsigned long)i*64); break; }
            case SYS_connect:  dump_connect(pid,(long)a[0],a[1],a[2]); break;
            case SYS_openat:   tagp("PATH open",pid); { static char p[4096]; size_t n=peekstr(pid,a[1],p,sizeof p); wr(p,n); wr("\n",1);} break;
            case SYS_open: case SYS_creat: tagp("PATH open",pid); { static char p[4096]; size_t n=peekstr(pid,a[0],p,sizeof p); wr(p,n); wr("\n",1);} break;
            case SYS_rename:   tagp("PATH rename",pid); { static char p[4096]; size_t n=peekstr(pid,a[0],p,sizeof p); wr(p,n); wr("\0",1); n=peekstr(pid,a[1],p,sizeof p); wr(p,n); wr("\n",1);} break;
            case SYS_renameat: case SYS_renameat2: tagp("PATH rename",pid); { static char p[4096]; size_t n=peekstr(pid,a[1],p,sizeof p); wr(p,n); wr("\0",1); n=peekstr(pid,a[3],p,sizeof p); wr(p,n); wr("\n",1);} break;
            case SYS_unlink:   tagp("PATH unlink",pid); { static char p[4096]; size_t n=peekstr(pid,a[0],p,sizeof p); wr(p,n); wr("\n",1);} break;
            case SYS_unlinkat: tagp("PATH unlink",pid); { static char p[4096]; size_t n=peekstr(pid,a[1],p,sizeof p); wr(p,n); wr("\n",1);} break;
            default: break;
          }
        }
        ptrace(PTRACE_SYSCALL,pid,0,0); continue;
      }
      int deliver = (sig==SIGTRAP||sig==SIGSTOP) ? 0 : sig;
      ptrace(PTRACE_SYSCALL,pid,0,(void*)(long)deliver); continue;
    }
  }
  if(LOGFD>=0) close(LOGFD);
  if(sp){ int sf=open(sp,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    if(sf>=0){ char b[64]; int n=cstat<0?snprintf(b,sizeof b,"unknown\n"):WIFEXITED(cstat)?snprintf(b,sizeof b,"exited %d\n",WEXITSTATUS(cstat)):snprintf(b,sizeof b,"signaled %d\n",WTERMSIG(cstat));
      if(n>0){ (void)!write(sf,b,(size_t)n); }
      close(sf); } }
  return 0;
}
