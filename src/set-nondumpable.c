/* r33 (DEC-GUARD-0056): constructor + exported symbol. Loaded into the Broker process
 * (LD_PRELOAD or explicit load) so PR_SET_DUMPABLE=0 is set in THIS process. */
#define _GNU_SOURCE
#include <sys/prctl.h>
#include <sys/resource.h>
#ifndef PR_SET_DUMPABLE
#define PR_SET_DUMPABLE 4
#endif
int set_nondumpable(void){return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);}
/* r44: also no core file at all (soft and hard RLIMIT_CORE 0), set before PR_SET_DUMPABLE */
int set_nocore(void){struct rlimit z={0,0};return setrlimit(RLIMIT_CORE,&z);}
__attribute__((constructor)) static void init(void){set_nocore();set_nondumpable();}
