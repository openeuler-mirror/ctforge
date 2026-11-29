#include <sys/prctl.h>
#include <stdio.h>
#include <errno.h>

int main(void)
{
	if (prctl(PR_SET_DUMPABLE, 1) == -1) {
		perror("prctl PR_SET_DUMPABLE=1 failed");
		return 1;
	}
	printf("PR_SET_DUMPABLE=1 succeeded\n");
	return 0;
}
