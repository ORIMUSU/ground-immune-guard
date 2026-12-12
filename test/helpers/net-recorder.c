/* S4 ④(a) C4 test-only: a stand-in for src/set-nondumpable.c (same no-core / non-dumpable effect) that records, into $NET_REC_LOG
 * (0600, append), one LOAD line per process it is loaded into, every connect() (address family; for AF_INET/AF_INET6 the address),
 * and the argv + environment of every execve/execvp/execvpe. On exec it also passes itself on (LD_PRELOAD=$NET_REC_SO and
 * NET_REC_LOG are added to the child's environment if missing), so git and its helpers, started with an explicit clean env, are
 * covered too. Never built into the product. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <netinet/in.h>
extern char **environ;
static void put(int fd,const char *s){if(s)(void)!write(fd,s,strlen(s));}
/* the log path and the .so path are read once at load: a spawn with an explicit env (libuv sets environ before exec) still logs */
static char LOGP[4096],SOP[4096];
static int logfd(void){return LOGP[0]?open(LOGP,O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC,0600):-1;}
static void line(const char *a,const char *b){int fd=logfd();if(fd<0)return;char pid[32];snprintf(pid,sizeof pid,"%d ",(int)getpid());put(fd,pid);put(fd,a);put(fd," ");put(fd,b);put(fd,"\n");close(fd);}
static void items(int fd,char *const v[]){if(v)for(int i=0;v[i];i++){put(fd,v[i]);(void)!write(fd,"\x1f",1);}}
static void rec(char *const a[],char *const e[]){int fd=logfd();if(fd<0)return;char pid[32];snprintf(pid,sizeof pid,"%d EXEC ",(int)getpid());put(fd,pid);items(fd,a);put(fd,"\x1e");items(fd,e);put(fd,"\n");close(fd);}
__attribute__((constructor)) static void init(void){const char *l0=getenv("NET_REC_LOG"),*s0=getenv("NET_REC_SO");if(l0)snprintf(LOGP,sizeof LOGP,"%s",l0);if(s0)snprintf(SOP,sizeof SOP,"%s",s0);struct rlimit r={0,0};setrlimit(RLIMIT_CORE,&r);prctl(PR_SET_DUMPABLE,0,0,0,0);
  char buf[512];int c=open("/proc/self/cmdline",O_RDONLY|O_CLOEXEC);ssize_t n=c>=0?read(c,buf,sizeof buf-1):0;if(c>=0)close(c);if(n<0)n=0;buf[n]=0;line("LOAD",buf);}
int connect(int s,const struct sockaddr *a,socklen_t l){
  char d[96]="?";if(a){if(a->sa_family==AF_UNIX)strcpy(d,"AF_UNIX");
    else if(a->sa_family==AF_INET){char ip[INET_ADDRSTRLEN]="";inet_ntop(AF_INET,&((const struct sockaddr_in*)a)->sin_addr,ip,sizeof ip);snprintf(d,sizeof d,"AF_INET %s:%d",ip,ntohs(((const struct sockaddr_in*)a)->sin_port));}
    else if(a->sa_family==AF_INET6){char ip[INET6_ADDRSTRLEN]="";inet_ntop(AF_INET6,&((const struct sockaddr_in6*)a)->sin6_addr,ip,sizeof ip);snprintf(d,sizeof d,"AF_INET6 [%s]:%d",ip,ntohs(((const struct sockaddr_in6*)a)->sin6_port));}
    else snprintf(d,sizeof d,"AF_%d",a->sa_family);}
  line("CONNECT",d);int(*real)(int,const struct sockaddr*,socklen_t)=(int(*)(int,const struct sockaddr*,socklen_t))dlsym(RTLD_NEXT,"connect");return real(s,a,l);}
static char *NE[4096];static char PRE[4200],LOG[4200];
static char *const *withme(char *const e[]){const char *so=SOP,*lg=LOGP;if(!so[0]||!lg[0])return e;int n=0,hasP=0,hasL=0;
  for(;e&&e[n]&&n<4090;n++){NE[n]=e[n];if(!strncmp(e[n],"LD_PRELOAD=",11))hasP=1;if(!strncmp(e[n],"NET_REC_LOG=",12))hasL=1;}
  if(!hasP){snprintf(PRE,sizeof PRE,"LD_PRELOAD=%s",so);NE[n++]=PRE;}if(!hasL){snprintf(LOG,sizeof LOG,"NET_REC_LOG=%s",lg);NE[n++]=LOG;}
  if(!hasP||!hasL){static char SO[4200];snprintf(SO,sizeof SO,"NET_REC_SO=%s",so);NE[n++]=SO;}NE[n]=0;return NE;}
int execve(const char *p,char *const a[],char *const e[]){rec(a,e);char *const *e2=withme(e);int(*real)(const char*,char*const[],char*const[])=(int(*)(const char*,char*const[],char*const[]))dlsym(RTLD_NEXT,"execve");return real(p,a,e2);}
int execvpe(const char *p,char *const a[],char *const e[]){rec(a,e);char *const *e2=withme(e);int(*real)(const char*,char*const[],char*const[])=(int(*)(const char*,char*const[],char*const[]))dlsym(RTLD_NEXT,"execvpe");return real(p,a,e2);}
int execvp(const char *p,char *const a[]){rec(a,environ);char *const *e2=withme(environ);int(*real)(const char*,char*const[],char*const[])=(int(*)(const char*,char*const[],char*const[]))dlsym(RTLD_NEXT,"execvpe");return real(p,a,e2);}
