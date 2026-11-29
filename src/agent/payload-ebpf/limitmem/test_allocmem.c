#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>

void print_usage(const char *program_name)
{
	printf("Usage: %s [OPTIONS]\n", program_name);
	printf("Options:\n");
	printf("  -s SIZE     Size of memory to allocate in MB (default: 100)\n");
	printf("  -c COUNT    Number of allocations to perform (default: 1)\n");
	printf("  -h          Show help info\n");
	printf("\nExample: %s -s 200 -c 5\n", program_name);
}

int main(int argc, char *argv[])
{
	size_t size_mb = 100; // Default 100MB
	int count = 1; // Default 1 allocation
	int opt;

	// Parse command line options
	while ((opt = getopt(argc, argv, "s:c:h")) != -1) {
		switch (opt) {
		case 's':
			size_mb = (size_t)atol(optarg);
			if (size_mb <= 0) {
				fprintf(stderr,
					"Error: Size must be positive\n");
				return 1;
			}
			break;
		case 'c':
			count = atoi(optarg);
			if (count <= 0) {
				fprintf(stderr,
					"Error: Count must be positive\n");
				return 1;
			}
			break;
		case 'h':
			print_usage(argv[0]);
			return 0;
		default:
			print_usage(argv[0]);
			return 1;
		}
	}

	// Convert MB to bytes
	size_t size_bytes = size_mb * 1024 * 1024;

	printf("Attempting to allocate %zu MB in %d chunks\n", size_mb, count);
	printf("Total requested: %zu MB\n", size_mb * count);

	// Check current memory limits
	struct rlimit rl;

	if (getrlimit(RLIMIT_AS, &rl) == 0) {
		if (rl.rlim_cur != RLIM_INFINITY) {
			printf("Current memory limit (RLIMIT_AS): %lu bytes (%.2f MB)\n",
			       rl.rlim_cur,
			       (double)rl.rlim_cur / (1024 * 1024));
		} else {
			printf("Current memory limit (RLIMIT_AS): unlimited\n");
		}
	}

	// Attempt allocations
	void **pointers = malloc(count * sizeof(void *));

	if (!pointers) {
		perror("Failed to allocate pointer array");
		return 1;
	}

	int successful_allocs = 0;

	for (int i = 0; i < count; i++) {
		printf("Allocation %d: Attempting %zu MB...\n", i + 1, size_mb);

		pointers[i] = malloc(size_bytes);
		if (pointers[i] == NULL) {
			printf("Allocation %d: FAILED - Memory allocation failed\n",
			       i + 1);
			printf("This may be due to system limits or eBPF memory restrictions\n");
			break;
		}
		memset(pointers[i], 0, size_bytes);
		printf("Allocation %d: SUCCESS - %zu MB allocated at %p\n",
		       i + 1, size_mb, pointers[i]);
		successful_allocs++;

		// Print current RSS
		FILE *status_file = fopen("/proc/self/status", "r");

		if (status_file) {
			char line[256];

			while (fgets(line, sizeof(line), status_file)) {
				if (strncmp(line, "VmRSS:", 6) == 0) {
					printf("Current RSS: %s", line + 6);
					break;
				}
			}
			fclose(status_file);
		}

		sleep(1); // Brief pause between allocations
	}

	printf("\nSummary:\n");
	printf("Requested: %d allocations of %zu MB each = %zu MB total\n",
	       count, size_mb, size_mb * count);
	printf("Successful: %d allocations\n", successful_allocs);
	printf("Total allocated: %zu MB\n", size_mb * successful_allocs);

	if (successful_allocs < count) {
		printf("Some allocations were blocked - this could be due to:\n");
		printf("  - System memory limits\n");
		printf("  - eBPF memory allocation restrictions\n");
		printf("  - Other system resource constraints\n");
	}

	// Keep allocated memory for a few seconds so we can observe the effect
	printf("\nKeeping allocated memory for 10 seconds...\n");
	sleep(10);

	// Clean up
	for (int i = 0; i < successful_allocs; i++) {
		if (pointers[i])
			free(pointers[i]);
	}
	free(pointers);

	printf("Memory freed. Test completed.\n");
	return 0;
}
