/* r49 peercred helper (ATLAS 11/29 19:27): print the SO_PEERCRED uid of the socket inherited as fd 3.
 * Stand-alone executable (like src/set-nondumpable.c): no Node native addon, no npm package, no privilege.
 * The Broker passes the ACCEPTED connection's fd as fd 3; getsockopt(SO_PEERCRED) returns the peer's
 * credentials captured by the kernel at connect() time (race-free, not spoofable short of CAP_SETUID).
 * Output: "<pid> <uid> <gid>\n"; exit 0 on success, non-zero otherwise. */
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/socket.h>
int main(void){
  struct ucred cr; socklen_t len=sizeof(cr);
  if(getsockopt(3,SOL_SOCKET,SO_PEERCRED,&cr,&len)!=0)return 2;
  if(len!=sizeof(cr))return 3;
  printf("%d %d %d\n",(int)cr.pid,(int)cr.uid,(int)cr.gid);
  return 0;
}
