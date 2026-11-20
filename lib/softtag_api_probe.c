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
	size_t *requested_sizes;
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
	allocator->requested_sizes = calloc(allocator->granules,
					     sizeof(*allocator->requested_sizes));

	if (allocator->history == NULL ||
	    allocator->occupied == NULL ||
	    allocator->live_tags == NULL ||
	    allocator->live == NULL ||
	    allocator->lengths == NULL ||
	    allocator->requested_sizes == NULL) {
		errno = ENOMEM;
		goto failed;
	}

	allocator->fd = memfd_create("softtag-api-probe", MFD_CLOEXEC);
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
	free(allocator->requested_sizes);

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
	memset(allocator->history, 0,
	       allocator->granules * sizeof(*allocator->history));
	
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
		allocator->requested_sizes[first] = size;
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
	allocator->requested_sizes[first] = 0;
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

struct softtag_api {
	struct probe_allocator core;
	int initialized;
};

static int softtag_heap_init(struct softtag_api *api, size_t page_size)
{
	memset(api, 0, sizeof(*api));

	if (probe_allocator_init(&api->core, page_size) != 0)
		return -1;

	api->initialized = 1;
	return 0;
}

static int softtag_heap_destroy(struct softtag_api *api)
{
	int saved_errno;

	if (!api->initialized) {
		errno = EINVAL;
		return -1;
	}

	if (api->core.live_count != 0) {
		errno = EBUSY;
		return -1;
	}

	if (api->core.page != NULL) {
		if (mprotect(api->core.page, api->core.page_size, PROT_NONE) != 0)
			return -1;

		api->core.page = NULL;
	}

	saved_errno = 0;

	if (api->core.fd >= 0) {
		close(api->core.fd);
		api->core.fd = -1;
	}

	free(api->core.history);
	free(api->core.occupied);
	free(api->core.live_tags);
	free(api->core.live);
	free(api->core.lengths);
	free(api->core.requested_sizes);

	memset(&api->core, 0, sizeof(api->core));
	api->core.fd  = -1;
	api->initialized = 0;

	errno = saved_errno;
	return 0;
}

static void *softtag_malloc(struct softtag_api *api, size_t size)
{
	if (!api->initialized) {
		errno = EINVAL;
		return NULL;
	}

	return probe_alloc(&api->core, size);
}

static void *softtag_calloc(struct softtag_api *api, size_t count, size_t size)
{
	size_t total;
	void *pointer;

	if (count != 0 && size > SIZE_MAX / count) {
		errno = EOVERFLOW;
		return NULL;
	}

	total = count * size;
	
	if (total == 0) {
		errno = EINVAL;
		return NULL;
	}

	pointer = softtag_malloc(api, total);
	if (pointer == NULL)
		return NULL;

	memset(pointer, 0, total);
	return pointer;
}

static int softtag_free(struct softtag_api *api, void *pointer)
{
	if (pointer == NULL)
		return 0;
	if (!api->initialized) {
		errno = EINVAL;
		return -1;
	}
	
	return probe_free(&api->core, (unsigned char *)pointer);
}

static void *softtag_realloc(struct softtag_api *api,
				     void *old_pointer, size_t new_size)
{
	size_t index;
	size_t old_size;
	size_t copy_size;
	unsigned char *new_pointer;
	int saved_errno;

	if (old_pointer == NULL)
		return softtag_malloc(api, new_size);

	if (new_size == 0) {
		if (softtag_free(api, old_pointer) != 0)
			return NULL;

		return NULL;
	}

	if (!api->initialized) {
		errno = EINVAL;
		return NULL;
	}

	for (index = 0; index < api->core.granules; index++) {
		if (api->core.live[index] == old_pointer)
			break;
	}

	if (index == api->core.granules) {
		errno = EINVAL;
		return NULL;
	}

	old_size = api->core.requested_sizes[index];

	new_pointer = softtag_malloc(api, new_size);
	if (new_pointer == NULL)
		return NULL;

	copy_size = old_size < new_size ? old_size : new_size;
	memcpy(new_pointer, old_pointer, copy_size);

	if (softtag_free(api, old_pointer) != 0) {
		saved_errno = errno;
		(void)softtag_free(api, new_pointer);
		errno = saved_errno;
		return NULL;
	}

	return new_pointer;
}

int main(void)
{
    struct softtag_api api;
    long page_size;
    unsigned char *a;
    unsigned char *b;
    unsigned char *grown;
    unsigned char *shrunk;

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

    if (softtag_heap_init(&api, (size_t)page_size) != 0) {
        perror("softtag_heap_init");
        return EXIT_FAILURE;
    }

	a = softtag_malloc(&api, 24);
	b = softtag_calloc(&api, 1, 16);

    if (a == NULL || b == NULL) {
        perror("initial allocation");
        return EXIT_FAILURE;
    }

	for (unsigned int i = 0; i < 24; i++)
		a[i] = (unsigned char)(0x30 + i);

	b[0] = 0x7b;

	
	puts("PASS: initial malloc/calloc objects are accessible");

	if (softtag_free(&api, b) != 0) {
		perror("softtag_free(b)");
		return EXIT_FAILURE;
	}

	grown = softtag_realloc(&api, a, 48);
	if (grown == NULL) {
		perror("softtag_realloc grow");
		return EXIT_FAILURE;
	}

	for (unsigned int i = 0; i < 24; i++) {
		if (grown[i] != (unsigned char)(0x30 + i)) {
			fprintf(stderr, "realloc grow did not preserve byte %u\n", i);
			return EXIT_FAILURE;
		}
	}

	puts("PASS: realloc growth preserved the old payload");
	
	if (expect_fault(a, SEGV_MTESERR, "old a after realloc growth") != 0)
		return EXIT_FAILURE;

	shrunk = softtag_realloc(&api, grown, 8);
	if (shrunk == NULL) {
		perror("softtag_realloc shrink");
		return EXIT_FAILURE;
	}

	for (unsigned int i = 0; i < 8; i++) {
		if (shrunk[i] != (unsigned char)(0x30 + i)) {
			fprintf(stderr, "realloc shrink did not preserve byte %u\n", i);
			return EXIT_FAILURE;
		}
	}

	puts("PASS: realloc shrink preserved the required prefix");

	if (expect_fault(grown, SEGV_MTESERR, "old grown pointer after realloc shrink") != 0)
		return EXIT_FAILURE;

	if (softtag_realloc(&api, shrunk, 0) != NULL) {
		fprintf(stderr, "realloc(ptr, 0) unexpectedly returned a pointer\n");
		return EXIT_FAILURE;
	}
	
	puts("PASS: realloc(ptr, 0) frees the object");

    if (softtag_heap_destroy(&api) != 0) {
        perror("softtag_heap_destroy");
        return EXIT_FAILURE;
    }

    puts("All softtag realloc checks passed.");
    return EXIT_SUCCESS;
}
