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

struct probe_allocator {
	int fd;
	size_t page_size;
	unsigned char *page;
	struct tag_history history;
	unsigned char *live[2];
	unsigned int live_count;
	int broken;
};

static int probe_allocator_init(struct probe_allocator *allocator, size_t page_size)
{
	memset(allocator, 0, sizeof(*allocator));
	allocator->fd = -1;
	allocator->page_size = page_size;
	allocator->fd = memfd_create("allocator-probe", MFD_CLOEXEC);
	if (allocator->fd < 0)
		return -1;
	if (ftruncate(allocator->fd, (off_t)page_size) != 0) {
		close(allocator->fd);
		allocator->fd = -1;
		return -1;
	}

	allocator->page = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_MTE,
				MAP_SHARED, allocator->fd, 0);
	if (allocator->page == MAP_FAILED) {
		allocator->page = NULL;
		close(allocator->fd);
		allocator->fd = -1;
		return -1;
	}

	return 0;
}

static int probe_activate_generation(struct probe_allocator *allocator)
{
	unsigned char *new_page;
	if (allocator->broken) {
		errno = EIO;
		return -1;
	}

	if (allocator->page != NULL)
		return 0;

	new_page = mmap(NULL, allocator->page_size, PROT_READ | PROT_WRITE | PROT_MTE,
				MAP_SHARED, allocator->fd, 0);
	if (new_page == MAP_FAILED) {
		return -1;
	}
	allocator->page = new_page;
	memset(&allocator->history, 0, sizeof(allocator->history));
	
	return 0;
}

static unsigned char *probe_alloc(struct probe_allocator *allocator)
{
	unsigned int index;
	int tag;
	unsigned char *pointer;

	if (probe_activate_generation(allocator) != 0)
		return NULL;

	for (index = 0; index < 2; index++) {
		if (allocator->live[index] != NULL)
			continue;

		tag = issue_tag(&allocator->history, index);
		if (tag < 0)
			continue;

		pointer = tag_pointer(allocator->page + index * GRANULE_SIZE, (unsigned int)tag);
		set_memory_tag(pointer);

		memset(pointer, 0, GRANULE_SIZE);

		allocator->live[index] = pointer;
		allocator->live_count++;

		return pointer;
	}

	errno = ENOSPC;
	return NULL;
}

static int probe_free(struct probe_allocator *allocator, unsigned char *pointer)
{
	unsigned int index;
	if (allocator->broken) {
		errno = EIO;
		return -1;
	}

	for (index = 0; index < 2; index++) {
		if (allocator->live[index] == pointer && pointer != NULL)
			break;
	}

	if (index == 2) {
		errno = EINVAL;
		return -1;
	}

	set_memory_tag(tag_pointer(allocator->page + index * GRANULE_SIZE, 0));

	allocator->live[index] = NULL;
	allocator->live_count--;

	if (allocator->live_count == 0) {
		if (mprotect(allocator->page, allocator->page_size, PROT_NONE) != 0) {
			allocator->broken = 1;
			return -1;
		}
		allocator->page = NULL;
	}
	return 0;
}

int main(void)
{
	struct probe_allocator allocator;
	long page_size;
	unsigned int i;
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

	if (probe_allocator_init(&allocator, (size_t)page_size) != 0) {
		perror("probe_allocator_init");
		return EXIT_FAILURE;
	}

	first_a = probe_alloc(&allocator);
	live_b = probe_alloc(&allocator);

	if (first_a == NULL || live_b == NULL) {
		perror("initial probe_alloc");
		return EXIT_FAILURE;
	}
	*first_a = 0x41;
	*live_b = 0x42;

	if (*first_a != 0x41 || *live_b != 0x42) {
		fprintf(stderr, "initial access failed\n");
		return EXIT_FAILURE;
	}
	puts("PASS: allocator returned accessible A and B");

	current_a = first_a;

	for (i = 0; i < 14; i++) {
		if (probe_free(&allocator, current_a) != 0) {
			perror("probe_free A");
			return EXIT_FAILURE;
		}

		current_a = probe_alloc(&allocator);
		if (current_a == NULL) {
			perror("probe_alloc A");
			return EXIT_FAILURE;
		}

		*current_a = (unsigned char)i;
	}

	if (probe_free(&allocator, current_a) != 0) {
		perror("probe_free final A");
		return EXIT_FAILURE;
	}
	
	errno = 0;
	if (probe_alloc(&allocator) != NULL || errno != ENOSPC) {
		fprintf(stderr, "expected allocation to fail with ENOSPC\n");
		return EXIT_FAILURE;
	}

	if (*live_b != 0x42) {
	        fprintf(stderr, "live B changed\n");
		return EXIT_FAILURE;
	}

	puts("PASS: exhausted A is unavailable while B remains live");

	if (expect_fault(first_a, SEGV_MTESERR, "old A while B remains live") != 0)
		return EXIT_FAILURE;

	if (probe_free(&allocator, live_b) != 0) {
		perror("probe_free B");
	        return EXIT_FAILURE;
	}
	
	new_a = probe_alloc(&allocator);
	if (new_a == NULL) {
		perror("probe_alloc new generation");
		return EXIT_FAILURE;
	}

	if (((uintptr_t)new_a >> 56 & 0xf) != ((uintptr_t)first_a >> 56 & 0xf)) {
		fprintf(stderr, "expected the object tag to be reused\n");
		return EXIT_FAILURE;
	}

	*new_a = 0x61;
	if (*new_a != 0x61) {
		fprintf(stderr, "new A access failed\n");
		return EXIT_FAILURE;
	}

	puts("PASS: allocator reused the object tag in a new generation");

	if (expect_fault(first_a, SEGV_ACCERR, "old A after allocator generation change") != 0)
		return EXIT_FAILURE;

	if (probe_free(&allocator, new_a) != 0) {
		perror("probe_free new A");
		return EXIT_FAILURE;
	}
	close(allocator.fd);
	puts("All allocator checks passed.");
	return EXIT_SUCCESS;
}

