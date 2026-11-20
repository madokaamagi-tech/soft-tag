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

static int expect_write_fault(volatile unsigned char *address, int expected_code, const char *description)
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
		*address = 0xff;
		_exit(3);
	}
	close(fds[1]);

	do {
		received = read(fds[0], &code, sizeof(code));
	} while (received < 0 && errno == EINTR);

	close(fds[0]);

	while (waitpid(child, &status, 0) < 0) {
		if (errno != EINTR) {
			perror("waitpid");
			return -1;
		}
	}

	if (received != (ssize_t)sizeof(code) ||
	    !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0 ||
            code != expected_code) {
            fprintf(stderr, "FAIL: %s: received=%zd code=%d expected=%d status=%d\n",
			    description, received, code, expected_code, status);
	    return -1;
	}

	printf("PASS: %s: si_code=%d\n", description, code);
	return 0;
}
struct probe_allocator {
	int fd;
	size_t page_size;
	size_t granules;
	unsigned char *page;
	uint16_t *history;
	unsigned char *occupied;
	unsigned char *live_tags;
	unsigned char **live;
	size_t *lengths;
	size_t live_count;
	int broken;
};

static int probe_allocator_init(struct probe_allocator *allocator, size_t page_size)
{
	int saved_errno;

	memset(allocator, 0, sizeof(*allocator));
	allocator->fd = -1;
	
	if (page_size == 0 || page_size % GRANULE_SIZE != 0) {
		errno = EINVAL;
		return -1;
	}

	allocator->page_size = page_size;
	allocator->granules = page_size / GRANULE_SIZE;
	allocator->history = calloc(allocator->granules, sizeof(*allocator->history));
	allocator->occupied = calloc(allocator->granules, sizeof(*allocator->occupied));
	allocator->live_tags = calloc(allocator->granules, sizeof(*allocator->live_tags));
	allocator->live = calloc(allocator->granules, sizeof(*allocator->live));
	allocator->lengths = calloc(allocator->granules, sizeof(*allocator->lengths));
	if (allocator->history == NULL ||
	    allocator->occupied == NULL ||
	    allocator->live_tags == NULL ||
	    allocator->live == NULL ||
	    allocator->lengths == NULL) {
		errno = ENOMEM;
		goto failed;
	}

	allocator->fd = memfd_create("allocator-neighbor-probe", MFD_CLOEXEC);
	if (allocator->fd < 0)
		goto failed;

	if (ftruncate(allocator->fd, (off_t)page_size) != 0) 
		goto failed;
	
	allocator->page = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_MTE,
				MAP_SHARED, allocator->fd, 0);
	if (allocator->page == MAP_FAILED) {
		allocator->page = NULL;
		goto failed;
	}

	return 0;
failed:
	saved_errno = errno;

	if (allocator->fd >= 0)
	close(allocator->fd);

	free(allocator->history);
	free(allocator->occupied);
	free(allocator->live_tags);
	free(allocator->live);
	free(allocator->lengths);

	errno = saved_errno;
	return -1;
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
	memset(allocator->history, 0, allocator->granules * sizeof(* allocator->history));
	
	return 0;
}

static unsigned char *probe_alloc(struct probe_allocator *allocator, size_t size)
{
	size_t needed;
	size_t first;
	size_t i;
	unsigned int tag;
	uint16_t used;
	unsigned char *pointer;

	if (size == 0 || size > allocator->page_size) {
		errno = EINVAL;
		return NULL;
	}

	needed = size / GRANULE_SIZE;
	if (size % GRANULE_SIZE != 0)
		needed++;

	if (probe_activate_generation(allocator) != 0)
		return NULL;

	for (first = 0; first <= allocator->granules - needed; first++) {
		used = 0;

		for (i = 0; i < needed; i++) {
			if (allocator->occupied[first + i])
				break;
			used |= allocator->history[first + i];
		}

		if (i != needed)
			continue;

		if (first > 0 && allocator->occupied[first - 1]) {
			unsigned int neighbor_tag = allocator->live_tags[first - 1];

			if (neighbor_tag > 0 && neighbor_tag < TAG_COUNT)
				used |= (uint16_t)(1u << neighbor_tag);
		}
		if (first + needed < allocator->granules && allocator->occupied[first + needed]) {
			unsigned int neighbor_tag = allocator->live_tags[first + needed];

			if (neighbor_tag > 0 && neighbor_tag < TAG_COUNT)
				used |= (uint16_t)(1u << neighbor_tag);
		}

		for (tag = 1; tag < TAG_COUNT; tag++) {
			if ((used & (uint16_t)(1u << tag)) == 0)
			break;
		}
		if (tag == TAG_COUNT)
			continue;

		for (i = 0; i < needed; i++) {
			size_t index = first + i;
			unsigned char *granule;

			allocator->occupied[index] = 1;
			allocator->history[index] |= (uint16_t)(1u << tag);
			allocator->live_tags[index] = (unsigned char) tag;

			granule = allocator->page + index * GRANULE_SIZE;
			set_memory_tag(tag_pointer(granule, tag));
		}

		pointer = tag_pointer(allocator->page + first * GRANULE_SIZE, tag);
		memset(pointer, 0, needed * GRANULE_SIZE);
		allocator->live[first] = pointer;
		allocator->lengths[first] = needed;
		allocator->live_count++;

		return pointer;
	}

	errno = ENOSPC;
	return NULL;
}

static int probe_free(struct probe_allocator *allocator, unsigned char *pointer)
{
	size_t first;
	size_t needed;
	size_t i;

	if (allocator->broken) {
		errno = EIO;
		return -1;
	}

	for (first = 0; first < allocator->granules; first++) {
		if (pointer != NULL && allocator->live[first] == pointer)
			break;
	}

	if (first == allocator->granules) {
		errno = EINVAL;
		return -1;
	}

	needed = allocator->lengths[first];

	for (i = 0; i < needed; i++) {
		size_t index = first + i;
		unsigned char *granule;
		granule = allocator->page + index * GRANULE_SIZE;
		set_memory_tag(tag_pointer(granule, 0));
		allocator->occupied[index] = 0;
		allocator->live_tags[index] = 0;
	}
	allocator->live[first] = NULL;
	allocator->lengths[first] = 0;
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

    unsigned char *old_a;
    unsigned char *small;
    unsigned char *new_a;
    unsigned char *live_b;
    unsigned char *new_generation;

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
    if (page_size < 3 * GRANULE_SIZE) {
        fprintf(stderr, "invalid page size\n");
        return EXIT_FAILURE;
    }

    if (probe_allocator_init(&allocator, (size_t)page_size) != 0) {
        perror("probe_allocator_init");
        return EXIT_FAILURE;
    }

    old_a = probe_alloc(&allocator, 32);
    live_b = probe_alloc(&allocator, 16);

    if (old_a == NULL || live_b == NULL) {
        perror("initial probe_alloc");
        return EXIT_FAILURE;
    }

    old_a[0] = 0x41;
    old_a[31] = 0x42;
    live_b[0] = 0x43;

    if (old_a[0] != 0x41 || old_a[31] != 0x42 ||
        live_b[0] != 0x43) {
        fprintf(stderr, "initial access failed\n");
        return EXIT_FAILURE;
    }

    if ((((uintptr_t)old_a >> 56) & 0xf) == (((uintptr_t)live_b >> 56) & 0xf)) {
	    fprintf(stderr, "adjacent A and B received the same tag\n");
	    return EXIT_FAILURE;
    }

    printf("PASS: adjacent A and B have different tags; A=%lu B=%lu\n", 
		    (unsigned long)(((uintptr_t)old_a >> 56) & 0xf),
		    (unsigned long)(((uintptr_t)live_b >> 56) & 0xf));

    puts("PASS: 32-byte A and 16-byte B are accessible");

    if (expect_write_fault(old_a + 32, SEGV_MTESERR, "linear overflow from A into B") != 0)
	    return EXIT_FAILURE;

    if (live_b[0] != 0x43) {
	    fprintf(stderr, "B was modified by the rejected overflow\n");
	    return EXIT_FAILURE;
    }

	puts("PASS: B was not modified by the rejected overflow");

    if (probe_free(&allocator, old_a) != 0) {
        perror("probe_free old A");
        return EXIT_FAILURE;
    }

    small = probe_alloc(&allocator, 16);
    if (small == NULL) {
        perror("probe_alloc small");
        return EXIT_FAILURE;
    }

    if (((uintptr_t)old_a & ~(UINT64_C(0xff) << 56)) !=
        ((uintptr_t)small & ~(UINT64_C(0xff) << 56))) {
        fprintf(stderr, "small object did not reuse A's first granule\n");
        return EXIT_FAILURE;
    }

    if (((uintptr_t)old_a >> 56 & 0xf) ==
        ((uintptr_t)small >> 56 & 0xf)) {
        fprintf(stderr, "small object reused old A's tag\n");
        return EXIT_FAILURE;
    }

    small[0] = 0x51;
    if (small[0] != 0x51 || live_b[0] != 0x43) {
        fprintf(stderr, "small object or B access failed\n");
        return EXIT_FAILURE;
    }

    puts("PASS: A's first granule was reused with a different tag");

    if (expect_fault(old_a, SEGV_MTESERR,
                     "old A after partial reuse") != 0)
        return EXIT_FAILURE;

    if (probe_free(&allocator, small) != 0) {
        perror("probe_free small");
        return EXIT_FAILURE;
    }

    new_a = probe_alloc(&allocator, 32);
    if (new_a == NULL) {
        perror("probe_alloc new A");
        return EXIT_FAILURE;
    }

    if (((uintptr_t)new_a & ~(UINT64_C(0xff) << 56)) !=
        ((uintptr_t)old_a & ~(UINT64_C(0xff) << 56))) {
        fprintf(stderr, "new A did not reuse the expected range\n");
        return EXIT_FAILURE;
    }

    if (((uintptr_t)new_a >> 56 & 0xf) ==
            ((uintptr_t)old_a >> 56 & 0xf) ||
        ((uintptr_t)new_a >> 56 & 0xf) ==
            ((uintptr_t)small >> 56 & 0xf)) {
        fprintf(stderr, "new A reused a tag from its range history\n");
        return EXIT_FAILURE;
    }

    new_a[0] = 0x61;
    new_a[31] = 0x62;

    if (new_a[0] != 0x61 || new_a[31] != 0x62 ||
        live_b[0] != 0x43) {
        fprintf(stderr, "new A or B access failed\n");
        return EXIT_FAILURE;
    }

    puts("PASS: 32-byte range reused a tag absent from both granules");

    if (expect_fault(old_a, SEGV_MTESERR,
                     "old A after 32-byte reallocation") != 0)
        return EXIT_FAILURE;

    if (probe_free(&allocator, new_a) != 0 ||
        probe_free(&allocator, live_b) != 0) {
        perror("probe_free before generation change");
        return EXIT_FAILURE;
    }

    new_generation = probe_alloc(&allocator, 32);
    if (new_generation == NULL) {
        perror("probe_alloc new generation");
        return EXIT_FAILURE;
    }

    if (((uintptr_t)new_generation >> 56 & 0xf) !=
        ((uintptr_t)old_a >> 56 & 0xf)) {
        fprintf(stderr, "expected tag reuse in the new generation\n");
        return EXIT_FAILURE;
    }

    new_generation[0] = 0x71;
    new_generation[31] = 0x72;

    if (new_generation[0] != 0x71 || new_generation[31] != 0x72) {
        fprintf(stderr, "new generation access failed\n");
        return EXIT_FAILURE;
    }

    puts("PASS: new generation reused the original object tag");

    if (expect_fault(old_a, SEGV_ACCERR,
                     "old A after generation change") != 0)
        return EXIT_FAILURE;

    if (probe_free(&allocator, new_generation) != 0) {
        perror("probe_free new generation");
        return EXIT_FAILURE;
    }

    close(allocator.fd);

    free(allocator.history);
    free(allocator.occupied);
    free(allocator.live_tags);
    free(allocator.live);
    free(allocator.lengths);

    puts("All allocator range checks passed.");
    return EXIT_SUCCESS;
}
