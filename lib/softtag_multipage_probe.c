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
#define SOFTTAG_PAGE_SLOTS	4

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

struct softtag_page {
	struct probe_allocator core;
	int initialized;
};

struct softtag_api {
	size_t page_size;
	struct softtag_page pages[SOFTTAG_PAGE_SLOTS];
	int initialized;
};

static int softtag_page_cleanup(struct softtag_page *page)
{
	struct probe_allocator *allocator = &page->core;

	if (!page->initialized)
		return 0;

	if (allocator->live_count != 0) {
		errno = EBUSY;
		return -1;
	}

	if (allocator->page != NULL) {
		if (mprotect(allocator->page, allocator->page_size, PROT_NONE) != 0)
			return -1;
		allocator->page = NULL;
	}

	if (allocator->fd >= 0) {
		close(allocator->fd);
		allocator->fd = -1;
	}

	free(allocator->history);
	free(allocator->occupied);
	free(allocator->live_tags);
	free(allocator->live);
	free(allocator->lengths);
	free(allocator->requested_sizes);

	memset(allocator, 0, sizeof(*allocator));
	allocator->fd = -1;
	page->initialized = 0;

	return 0;
}

static int softtag_find_object(struct softtag_api *api, void *pointer, 
				  struct probe_allocator **owner, size_t *owner_index)
{
	unsigned int page_index;
	size_t index;

	for (page_index = 0; page_index < SOFTTAG_PAGE_SLOTS; page_index++) {
		struct softtag_page *page = &api->pages[page_index];

		if (!page->initialized)
			continue;

		for (index = 0; index < page->core.granules; index++) {
			if (page->core.live[index] == pointer) {
				*owner = &page->core;
				*owner_index = index;
				return 0;
			}
		}
	}
	errno = EINVAL;
	return -1;
}

static int softtag_heap_init(struct softtag_api *api, size_t page_size)
{
	unsigned int i;

	if (page_size == 0 || page_size % GRANULE_SIZE != 0) {
		errno = EINVAL;
		return -1;
	}

	memset(api, 0, sizeof(*api));
	api->page_size = page_size;

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) 
		api->pages[i].core.fd = -1;
	
	api->initialized = 1;
	return 0;
}

static int softtag_heap_destroy(struct softtag_api *api)
{
	unsigned int i;

	if (!api->initialized) {
		errno = EINVAL;
		return -1;
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		if (!api->pages[i].initialized)
			continue;

		if (api->pages[i].core.live_count != 0) {
			errno = EBUSY;
			return -1;
		}
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		if (softtag_page_cleanup(&api->pages[i]) != 0)
			return -1;
	}

	api->initialized = 0;
	return 0;
}

static void *softtag_malloc(struct softtag_api *api, size_t size)
{
	unsigned int i;
	int last_errno = ENOSPC;

	if (!api->initialized) {
		errno = EINVAL;
		return NULL;
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &api->pages[i];
		void *pointer;

		if (!page->initialized)
			continue;

		errno = 0;
		pointer = probe_alloc(&page->core, size);

		if (pointer != NULL)
			return pointer;
		if (errno != ENOSPC) {
			last_errno = errno;
			break;
		}

		last_errno = ENOSPC;
	}
	
	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &api->pages[i];

		if (page->initialized)
			continue;
		if (probe_allocator_init(&page->core, api->page_size) != 0)
			return NULL;

		page->initialized = 1;

		{
			void *pointer = probe_alloc(&page->core, size);

			if (pointer == NULL) {
				int saved_errno = errno;

				(void)softtag_page_cleanup(page);
				errno = saved_errno;
			}

			return pointer;
		}
	}

	errno = last_errno;
	return NULL;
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
	struct probe_allocator *owner;
	size_t owner_index;

	(void)owner_index;

	if (pointer == NULL)
		return 0;
	if (!api->initialized) {
		errno = EINVAL;
		return -1;
	}

	if (softtag_find_object(api, pointer, &owner, &owner_index) != 0)
		return -1;
	
	return probe_free(owner, (unsigned char *)pointer);
}

static void *softtag_realloc(struct softtag_api *api,
				     void *old_pointer, size_t new_size)
{
	struct probe_allocator *owner;
	size_t owner_index;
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

	if (softtag_find_object(api, old_pointer, &owner, &owner_index) != 0)
		return NULL;

	old_size = owner->requested_sizes[owner_index];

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
    uintptr_t page_mask;

    unsigned char *large;
    unsigned char *small;
	unsigned char *resized;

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
    if (page_size <= 0 ||
        page_size % GRANULE_SIZE != 0) {
        fprintf(stderr, "invalid page size\n");
        return EXIT_FAILURE;
    }

    if (softtag_heap_init(&api, (size_t)page_size) != 0) {
        perror("softtag_heap_init");
        return EXIT_FAILURE;
    }

    large = softtag_malloc(&api, (size_t)page_size);
    if (large == NULL) {
        perror("softtag_malloc large");
        return EXIT_FAILURE;
    }

    large[0] = 0x41;
    large[page_size - 1] = 0x42;

	small = softtag_calloc(&api, 1, 16);
    if (small == NULL) {
		perror("softtag_calloc small");
        return EXIT_FAILURE;
    }

    small[0] = 0x51;

	resized = softtag_realloc(&api, small, 32);
	if (resized == NULL) {
		perror("softtag_realloc small");
		return EXIT_FAILURE;
	}

	if (resized[0] != 0x51) {
		fprintf(stderr, "realloc did not preserve small object\n");
		return EXIT_FAILURE;
	}

	if (expect_fault(small,
			 SEGV_MTESERR,
			 "small pointer after realloc") != 0)
		return EXIT_FAILURE;

	small = resized;

    page_mask = ~((uintptr_t)page_size - 1);

    if (((uintptr_t)large &
         ~(UINT64_C(0xff) << 56) &
         page_mask) ==
        ((uintptr_t)small &
         ~(UINT64_C(0xff) << 56) &
         page_mask)) {
        fprintf(stderr,
                "large and small unexpectedly use the same page\n");
        return EXIT_FAILURE;
    }

	if (large[0] != 0x41 ||
	    large[page_size - 1] != 0x42 ||
	    small[0] != 0x51) {
        fprintf(stderr,
                "multi-page access failed\n");
        return EXIT_FAILURE;
    }

    puts("PASS: allocator created a second page");

    if (softtag_free(&api, large) != 0) {
        perror("softtag_free large");
        return EXIT_FAILURE;
    }

    if (expect_fault(large,
                     SEGV_ACCERR,
                     "large pointer after free") != 0)
        return EXIT_FAILURE;

    if (small[0] != 0x51) {
        fprintf(stderr,
                "freeing the first page changed the second page\n");
        return EXIT_FAILURE;
    }

    puts("PASS: pages have independent object state");

    if (softtag_free(&api, small) != 0) {
        perror("softtag_free small");
        return EXIT_FAILURE;
    }

    if (softtag_heap_destroy(&api) != 0) {
        perror("softtag_heap_destroy");
        return EXIT_FAILURE;
    }

    puts("All multi-page checks passed.");
    return EXIT_SUCCESS;
}
