/* test-only: a stand-in for src/set-nondumpable.c that ALSO records, into $CANARY_EXEC_LOG (0600, append), the
 * argv and environment of the process at load (the Broker after its re-exec, and every child that inherits LD_PRELOAD) and the
 * argv and environment handed to every execve/execvp (any child the Broker starts, whatever API started it, explicit env or not).
 * Children that inherit the preload are non-dumpable, so /proc/<pid>/environ is NOT readable for them: this records at the source.
 * Same no-core / non-dumpable effect as set-nondumpable.c (the Broker checks it). Never built into the product. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
extern char **environ;
static void put(int fd,const char *s){if(s)(void)!write(fd,s,strlen(s));}
static void items(int fd,const char *tag,char *const v[]){put(fd,tag);put(fd,"\n");if(v)for(int i=0;v[i];i++){put(fd,v[i]);(void)!write(fd,"\0",1);}put(fd,"\n");}
static int logfd(void){const char *l=getenv("CANARY_EXEC_LOG");return l?open(l,O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC,0600):-1;}
static void rec(const char *tag,char *const argv[],char *const envp[]){int fd=logfd();if(fd<0)return;put(fd,"\x1eREC ");items(fd,tag,argv);items(fd,"ENV",envp);close(fd);}
__attribute__((constructor)) static void init(void){
  struct rlimit r={0,0};setrlimit(RLIMIT_CORE,&r);prctl(PR_SET_DUMPABLE,0,0,0,0);
  int fd=logfd();if(fd<0)return;char buf[65536];int c=open("/proc/self/cmdline",O_RDONLY|O_CLOEXEC);ssize_t n=c>=0?read(c,buf,sizeof buf):0;if(c>=0)close(c);
  put(fd,"\x1eREC START\n");if(n>0)(void)!write(fd,buf,(size_t)n);put(fd,"\n");items(fd,"ENV",environ);close(fd);}
int execve(const char *p,char *const a[],char *const e[]){rec("EXEC",a,e);int(*real)(const char*,char*const[],char*const[])=(int(*)(const char*,char*const[],char*const[]))dlsym(RTLD_NEXT,"execve");return real(p,a,e);}
int execvp(const char *p,char *const a[]){rec("EXEC",a,environ);int(*real)(const char*,char*const[])=(int(*)(const char*,char*const[]))dlsym(RTLD_NEXT,"execvp");return real(p,a);}
int execvpe(const char *p,char *const a[],char *const e[]){rec("EXEC",a,e);int(*real)(const char*,char*const[],char*const[])=(int(*)(const char*,char*const[],char*const[]))dlsym(RTLD_NEXT,"execvpe");return real(p,a,e);}
