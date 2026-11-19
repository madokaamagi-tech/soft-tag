#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <asm/hwcap.h>

#ifndef HWCAP2_MTE
#define HWCAP2_MTE (1UL << 18)
#endif

#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif

#ifndef SEGV_MTESERR
#define SEGV_MTESERR 9
#endif

#define GRANULE_SIZE	16
#define TAG_COUNT	16

struct tag_history {
	uint16_t history[2];
};

static int issue_tag(struct tag_history *state, unsigned int index)
{
	unsigned int tag;
	if (index >= 2)
		return -1;

	for (tag = 1; tag < TAG_COUNT; tag++) {
		uint16_t bit = (uint16_t)(1u << tag);

		if ((state->history[index] & bit) == 0) {
			state->history[index] |= bit;
			return (int)tag;
		}
	}

	return -1;
}

static unsigned char *tag_pointer(unsigned char *address, unsigned int tag)
{
	uintptr_t value = (uintptr_t)address;

	value &= ~(UINT64_C(0xff) << 56);
	value |= (uintptr_t)tag << 56;

	return (unsigned char *)value;
}

static void set_memory_tag(unsigned char *tagged_address)
{
	__asm__ volatile (
		"stg %0, [%0]"
		:
		: "r"(tagged_address)
		: "memory"
	);
}

static int signal_fd;
static void on_fault(int signal_number, siginfo_t *info, void *context)
{
	int code = info->si_code;

	(void)signal_number;
	(void)context;

	if (write(signal_fd, &code, sizeof(code)) != sizeof(code))
		_exit(4);

	_exit(0);
}

static int expect_mte_fault(volatile unsigned char *address, const char *description)
{
	int fds[2];
	int status = 0;
	int code = 0;
	ssize_t received;
	pid_t child;

	if (pipe(fds) != 0) {
		perror("pipe");
		return -1;
	}

	child = fork();

	if (child < 0) {
		perror("fork");
		close(fds[0]);
		close(fds[1]);
		return -1;
	}

	if (child == 0) {
		struct sigaction action = {0};
		close(fds[0]);
		signal_fd = fds[1];

		action.sa_sigaction = on_fault;
		action.sa_flags = SA_SIGINFO;
		sigemptyset(&action.sa_mask);

		if (sigaction(SIGSEGV, &action, NULL) != 0)
			_exit(2);

		(void)*address;
		_exit(3);
	}

	close(fds[1]);

	do {
		received = read(fds[0], &code, sizeof(code));
	} while (received < 0 && errno == EINTR);

	close(fds[0]);

	while(waitpid(child, &status, 0) < 0) {
		if (errno != EINTR) {
			perror("waitpid");
			return -1;
		}
	}

	if (received != (ssize_t)sizeof(code) ||
	    !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0 ||
	    code != SEGV_MTESERR) {
		fprintf(stderr, "FAIL: %s: received=%zd, code=%d status=%d\n",
				description, received, code, status);
		return -1;
	}

	printf("PASS: %s: SEGV_MTESERR=%d\n", description, code);
	return 0;
}

int main(void)
{
	struct tag_history state = {0};
	long page_size;
	unsigned char *page;
	unsigned char *old_a;
	unsigned char *new_a;
	unsigned char *live_b;
	int old_tag;
	int new_tag;

	setvbuf(stdout, NULL, _IONBF, 0);

	if (!(getauxval(AT_HWCAP2) & HWCAP2_MTE)) {
		fprintf(stderr, "MTE is not available\n");
		return 77;
	}

	if (prctl(PR_SET_TAGGED_ADDR_CTRL,
		  PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC,
		  0, 0, 0) != 0) {
		perror("prctl");
		return EXIT_FAILURE;
	}

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size < 2 * GRANULE_SIZE) {
		fprintf(stderr, "invalid page size\n");
		return EXIT_FAILURE;
	}

	page = mmap(NULL, (size_t)page_size, 
		    PROT_READ | PROT_WRITE | PROT_MTE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (page == MAP_FAILED) {
		perror("mmap");
		return EXIT_FAILURE;
	}

	old_tag = issue_tag(&state, 0);
	if (old_tag < 0) {
		fprintf(stderr, "failed to issue first tag\n");
		return EXIT_FAILURE;
	}

	old_a = tag_pointer(page, (unsigned int)old_tag);
	set_memory_tag(old_a);
	*old_a = 0x41;

	live_b = tag_pointer(page + GRANULE_SIZE, 3);
	set_memory_tag(live_b);
	*live_b = 0x42;

	if (*old_a != 0x41 || *live_b != 0x42) {
		fprintf(stderr, "initial access failed\n");
		return EXIT_FAILURE;
	}

	printf("PASS: A and B are accessible; A tag=%d, B tag=3\n", old_tag);

	set_memory_tag(tag_pointer(page, 0));

	if (expect_mte_fault(old_a, "old A after free") != 0)
		return EXIT_FAILURE;
	if (*live_b != 0x42) {
		fprintf(stderr, "live B changed after A was freed\n");
		return EXIT_FAILURE;
	}

	puts("PASS: B remains accessible after A is freed");

	new_tag = issue_tag(&state, 0);

	if (new_tag < 0 || new_tag == old_tag) {
		fprintf(stderr, "failed to issue a fresh tag\n");
		return EXIT_FAILURE;
	}

	new_a = tag_pointer(page, (unsigned int)new_tag);
	set_memory_tag(new_a);
	*new_a = 0x43;

	if (*new_a != 0x43 || *live_b != 0x42) {
		fprintf(stderr, "new A or live B access failed\n");
		return EXIT_FAILURE;
	}

	printf("PASS: new A and live B are accessible; new A tag=%d\n", new_tag);

	if (expect_mte_fault(old_a, "old A after reallocation") != 0)
		return EXIT_FAILURE;

	puts("All MTE history checks passed.");
	return EXIT_SUCCESS;
}

