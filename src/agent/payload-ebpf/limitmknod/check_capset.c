#include <sys/capability.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	cap_t caps = cap_init();

	cap_value_t cap_list[] = { CAP_SYS_ADMIN };

	cap_set_flag(caps, CAP_EFFECTIVE, 1, cap_list, CAP_SET);
	cap_set_flag(caps, CAP_PERMITTED, 1, cap_list, CAP_SET);

	if (cap_set_proc(caps) == 0)
		printf("SUCCESS: CAP_SYS_ADMIN acquired!\n");
	else
		perror("cap_set_proc failed");

	cap_free(caps);
	return 0;
}
