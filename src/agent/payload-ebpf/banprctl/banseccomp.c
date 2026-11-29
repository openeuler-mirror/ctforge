#include <sys/prctl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <errno.h>

int main(void)
{
	// Just attempt to set seccomp mode 1 (strict) — will be blocked
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) == -1) {
		perror("prctl PR_SET_SECCOMP failed");
		return 1;
	}
	printf("PR_SET_SECCOMP succeeded\n");
	return 0;
}
