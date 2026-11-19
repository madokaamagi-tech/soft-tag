#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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

static int expect_fault(volatile unsigned char *address,
				int expected_code, const char *description)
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
	    code != expected_code) {
		fprintf(stderr, "FAIL: %s: received=%zd, code=%d expected=%d status=%d\n",
				description, received, code, expected_code, status);
		return -1;
	}

	printf("PASS: %s: si_code=%d\n", description, code);
	return 0;
}

int main(void)
{
	struct tag_history state = {0};
	long page_size;
	int fd;
	int first_tag;
	int tag;
	unsigned int i;
	unsigned char *old_page;
	unsigned char *new_page;
	unsigned char *first_a;
	unsigned char *current_a;
	unsigned char *live_b;
	unsigned char *new_a;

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

	fd = memfd_create("mte-generation-probe", MFD_CLOEXEC);
	if (fd < 0) {
		perror("memfd_create");
		return EXIT_FAILURE;
	}

	if (ftruncate(fd, page_size) != 0)  {
		perror("ftruncate");
		return EXIT_FAILURE;
	}

	old_page = mmap(NULL, (size_t)page_size, 
			PROT_READ | PROT_WRITE | PROT_MTE, MAP_SHARED, fd, 0);
	if (old_page == MAP_FAILED) {
		perror("mmap old alias");
		return EXIT_FAILURE;
	}

	first_tag = issue_tag(&state, 0);
	if (first_tag < 0) {
		fprintf(stderr, "failed to issue first tag\n");
		return EXIT_FAILURE;
	}

	first_a = tag_pointer(old_page, (unsigned int)first_tag);
	current_a = first_a;
	set_memory_tag(current_a);
	*current_a = 0x41;

	live_b = tag_pointer(old_page + GRANULE_SIZE, 3);
	set_memory_tag(live_b);
	*live_b = 0x42;

	if (*current_a != 0x41 || *live_b != 0x42) {
		fprintf(stderr, "initial A or B access failed\n");
		return EXIT_FAILURE;
	}

	printf("PASS: old generation A and B are accessible; "
	       "first A tag=%d\n", first_tag);

	for (i = 0; i < 14; i++) {
		set_memory_tag(tag_pointer(old_page, 0));

		tag = issue_tag(&state, 0);
		if (tag < 0) {
			fprintf(stderr, "tag exhausted too early\n");
			return EXIT_FAILURE;
		}

		current_a = tag_pointer(old_page, (unsigned int)tag);
		set_memory_tag(current_a);
		*current_a = (unsigned char)tag;
	}

	set_memory_tag(tag_pointer(old_page, 0));

	if (issue_tag(&state, 0) != -1) {
		fprintf(stderr, "exhausted tag was unexpectedly reissued\n");
		return EXIT_FAILURE;
	}

	if (*live_b != 0x42) {
		fprintf(stderr, "live B changed during tag exhaustion\n");
		return EXIT_FAILURE;
	}

	puts("PASS: A tags exhausted while B remains accessible");


	if (expect_fault(first_a, SEGV_MTESERR, "old A before generation change") != 0)
		return EXIT_FAILURE;

	set_memory_tag(tag_pointer(old_page + GRANULE_SIZE, 0));
	*tag_pointer(old_page, 0) = 0x5a;

	if (mprotect(old_page, (size_t)page_size, PROT_NONE) != 0) {
		perror("mprotect old alias");
		return EXIT_FAILURE;
	}

	new_page = mmap(NULL, (size_t)page_size,
				PROT_READ | PROT_WRITE | PROT_MTE, MAP_SHARED, fd, 0);
	if (new_page == MAP_FAILED) {
		perror("mmap new alias");
		return EXIT_FAILURE;
	}

	if (new_page == old_page) {
		fprintf(stderr, "new alias unexpectedly equals old alias\n");
		return EXIT_FAILURE;
	}

	if (*tag_pointer(new_page, 0) != 0x5a) {
		fprintf(stderr, "new alias did not see backing data\n");
		return EXIT_FAILURE;
	}

	puts("PASS: new alias sees data from the same backing");

	memset(&state, 0, sizeof(state));

	tag = issue_tag(&state, 0);
	if (tag != first_tag) {
		fprintf(stderr, "expected to reuse first tag in new generation\n");
		return EXIT_FAILURE;
	}

	new_a = tag_pointer(new_page, (unsigned int)tag);
	set_memory_tag(new_a);
	*new_a = 0x61;

	if (*new_a != 0x61) {
		fprintf(stderr, "new generation A access failed\n");
		return EXIT_FAILURE;
	}

	printf("PASS: new generation A is accessible with reused tag=%d\n", tag);

	if (expect_fault(first_a, SEGV_ACCERR, "old A after generation change") != 0)
		return EXIT_FAILURE;

	puts("All MTE generation checks passed.");

	close(fd);
	return EXIT_SUCCESS;
}

