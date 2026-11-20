#define _GNU_SOURCE

#include <errno.h>
#include <pthread.h>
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
#define WORKER_COUNT	2
#define WORKER_ROUNDS	64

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
	pthread_mutex_t mutex;
	size_t page_size;
	struct softtag_page pages[SOFTTAG_PAGE_SLOTS];
	int initialized;
};

static int locked_page_cleanup(struct softtag_page *page)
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

static int locked_find_object(struct softtag_api *api, void *pointer, 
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
	int error;

	if (page_size == 0 || page_size % GRANULE_SIZE != 0) {
		errno = EINVAL;
		return -1;
	}

	memset(api, 0, sizeof(*api));
	
	error = pthread_mutex_init(&api->mutex, NULL);
	if (error != 0) {
		errno = error;
		return -1;
	}

	api->page_size = page_size;

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) 
		api->pages[i].core.fd = -1;
	
	api->initialized = 1;
	return 0;
}

static int locked_heap_destory(struct softtag_api *api)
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
		if (locked_page_cleanup(&api->pages[i]) != 0)
			return -1;
	}

	api->initialized = 0;
	return 0;
}

static void *locked_softtag_malloc(struct softtag_api *api, size_t size)
{
	unsigned int i;

	if (!api->initialized) {
		errno = EINVAL;
		return NULL;
	}

	if (size == 0 || size > api->page_size) {
		errno = EINVAL;
		return NULL;
	}

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &api->pages[i];
		void *pointer;

		if (!page->initialized)
			continue;

		pointer = probe_alloc(&page->core, size);

		if (pointer != NULL)
			return pointer;
		if (errno != ENOSPC)
			return NULL;
	}
	
	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &api->pages[i];

		if (page->initialized)
			continue;
		if (probe_allocator_init(&page->core, api->page_size) != 0)
			return NULL;

		page->initialized = 1;

		return probe_alloc(&page->core, size);
	}

	errno = ENOSPC;
	return NULL;
}

static void *locked_softtag_calloc(struct softtag_api *api, size_t count, size_t size)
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

	pointer = locked_softtag_malloc(api, total);
	if (pointer == NULL)
		return NULL;

	memset(pointer, 0, total);
	return pointer;
}

static int locked_softtag_free(struct softtag_api *api, void *pointer)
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

	if (locked_find_object(api, pointer, &owner, &owner_index) != 0)
		return -1;
	
	return probe_free(owner, (unsigned char *)pointer);
}

static void *locked_softtag_realloc(struct softtag_api *api,
				     void *old_pointer, size_t new_size)
{
	struct probe_allocator *owner;
	size_t owner_index;
	size_t old_size;
	size_t copy_size;
	unsigned char *new_pointer;

	if (!api->initialized) {
		errno = EINVAL;
		return NULL;
	}

	if (old_pointer == NULL)
		return locked_softtag_malloc(api, new_size);

	if (new_size == 0) {
		if (locked_softtag_free(api, old_pointer) != 0)
			return NULL;

		return NULL;
	}

	if (locked_find_object(api, old_pointer, &owner, &owner_index) != 0)
		return NULL;

	old_size = owner->requested_sizes[owner_index];

	new_pointer = locked_softtag_malloc(api, new_size);
	if (new_pointer == NULL)
		return NULL;

	copy_size = old_size < new_size ? old_size : new_size;
	memcpy(new_pointer, old_pointer, copy_size);

	if (locked_softtag_free(api, old_pointer) != 0) {
		perror("fatal: realloc could not release old object");
		abort();
	}

	return new_pointer;
}

static void softtag_lock(struct softtag_api *api)
{
	int error;

	error = pthread_mutex_lock(&api->mutex);
	if (error != 0) {
		fprintf(stderr, "pthread_mutex_lock: %s\n", strerror(error));
		abort();
	}
}

static void softtag_unlock(struct softtag_api *api)
{
	int error;

	error = pthread_mutex_unlock(&api->mutex);
	if (error != 0) {
		fprintf(stderr, "pthread_mutex_unlock: %s\n", strerror(error));
		abort();
	}
}

static void *softtag_malloc(struct softtag_api *api, size_t size)
{
	void *pointer;
	int saved_errno;

	softtag_lock(api);
	pointer = locked_softtag_malloc(api, size);
	saved_errno = errno;
	softtag_unlock(api);

	errno = saved_errno;
	return pointer;
}

static void *softtag_calloc(struct softtag_api *api,
				    size_t count, size_t size)
{
	void *pointer;
	int saved_errno;

	softtag_lock(api);
	pointer = locked_softtag_calloc(api, count, size);
	saved_errno = errno;
	softtag_unlock(api);

	errno = saved_errno;
	return pointer;
}

static void *softtag_realloc(struct softtag_api *api,
				     void *old_pointer, size_t new_size)
{
	void *pointer;
	int saved_errno;

	softtag_lock(api);
	pointer = locked_softtag_realloc(api, old_pointer, new_size);
	saved_errno = errno;
	softtag_unlock(api);

	errno = saved_errno;
	return pointer;
}

static int softtag_free(struct softtag_api *api, void *pointer)
{
	int result;
	int saved_errno;

	softtag_lock(api);
	result = locked_softtag_free(api, pointer);
	saved_errno = errno;
	softtag_unlock(api);

	errno = saved_errno;
	return result;
}

static int softtag_heap_destroy(struct softtag_api *api)
{
	int result;
	int saved_errno;
	int error;

	softtag_lock(api);
	result = locked_heap_destory(api);
	saved_errno = errno;
	softtag_unlock(api);

	if (result == 0) {
		error = pthread_mutex_destroy(&api->mutex);
		if (error != 0) {
			errno = error;
			return -1;
		}
	}

	errno = saved_errno;
	return result;
}

struct worker_context {
	struct softtag_api *api;
	pthread_barrier_t *barrier;
	unsigned int id;
	unsigned char *initial_pointer;
};

static int enable_thread_mte(void)
{
	return prctl(PR_SET_TAGGED_ADDR_CTRL, 
			PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC, 0, 0, 0);
}

static void check_pthread(int error, const char *operation)
{
	if (error != 0) {
		fprintf(stderr, "%s: %s\n", operation, strerror(error));
		exit(EXIT_FAILURE);
	}
}

static void wait_barrier(pthread_barrier_t *barrier)
{
	int error;

	error = pthread_barrier_wait(barrier);
	if (error != 0 && error != PTHREAD_BARRIER_SERIAL_THREAD)
		check_pthread(error, "pthread_barrier_wait");
}

static void *worker_main(void *argument)
{
	struct worker_context *context = argument;
	unsigned char *pointer;
	unsigned char *resized;
	unsigned int round;
	size_t i;

	if (enable_thread_mte() != 0) {
		perror("worker MTE setup");
		exit(EXIT_FAILURE);
	}

	pointer = softtag_calloc(context->api, 1, 32);
	if (pointer == NULL) {
		perror("worker initial calloc");
		exit(EXIT_FAILURE);
	}

	for (i = 0; i < 32; i++) {
		if (pointer[i] != 0) {
			fprintf(stderr, "worker calloc was not zeroed\n");
			exit(EXIT_FAILURE);
		}
	}
	context->initial_pointer = pointer;

	wait_barrier(context->barrier);
	wait_barrier(context->barrier);

	for (round = 0; round < WORKER_ROUNDS; round++) {
		unsigned char value;

		if (round != 0) {
			pointer = softtag_calloc(context->api, 1, 32);
			if (pointer == NULL) {
				perror("worker calloc");
				exit(EXIT_FAILURE);
			}
		}

		value = (unsigned char)(context->id * 80 + round);

		for (i = 0; i < 32; i++)
			pointer[i] = value;

		resized = softtag_realloc(context->api, pointer, 48);
		if (resized == NULL) {
			perror("worker realloc");
			exit(EXIT_FAILURE);
		}

		for (i = 0; i < 32; i++) {
			if (resized[i] != value) {
				fprintf(stderr, "worker %u: payload changed\n", context->id);
				exit(EXIT_FAILURE);
			}
		}
		
		for (i = 32; i < 48; i++) 
			resized[i] = value;

		if (softtag_free(context->api, resized) != 0) {
			perror("worker free");
			exit(EXIT_FAILURE);
		}
	}

	return NULL;
}

int main(void)
{
	struct softtag_api api;
	pthread_t threads[WORKER_COUNT];
	struct worker_context contexts[WORKER_COUNT];
	pthread_barrier_t barrier;
	struct probe_allocator *anchor_owner;
	struct probe_allocator *worker_owner;
	size_t object_index;
	long page_size;
	unsigned int i;
	unsigned char *anchor;

	setvbuf(stdout, NULL, _IONBF, 0);

	if (!(getauxval(AT_HWCAP2) & HWCAP2_MTE)) {
		fprintf(stderr, "MTE is not available\n");
		return 77;
	}

	if (enable_thread_mte() != 0) {
		perror("main MTE setup");
		return EXIT_FAILURE;
	}

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0 || page_size % GRANULE_SIZE != 0) {
		fprintf(stderr, "invalid page size\n");
		return EXIT_FAILURE;
	}

	if (softtag_heap_init(&api, (size_t)page_size) != 0) {
		perror("softtag_heap_init");
		return EXIT_FAILURE;
	}

	anchor = softtag_malloc(&api, 16);
	if (anchor == NULL) {
		perror("anchor allocation");
		return EXIT_FAILURE;
	}
	anchor[0] = 0x5a;

	check_pthread(
		pthread_barrier_init(&barrier, NULL, WORKER_COUNT + 1),
		"pthread_barrier_init");

	for (i = 0; i < WORKER_COUNT; i++) {
		contexts[i].api = &api;
		contexts[i].barrier = &barrier;
		contexts[i].id = i + 1;
		contexts[i].initial_pointer = NULL;

		check_pthread(
			pthread_create(&threads[i], NULL, worker_main,
				&contexts[i]),
			"pthread_create");
	}

	wait_barrier(&barrier);

	softtag_lock(&api);

	if (locked_find_object(&api, anchor,
		&anchor_owner, &object_index) != 0) {
		fprintf(stderr, "anchor metadata missing\n");
		exit(EXIT_FAILURE);
	}

	for (i = 0; i < WORKER_COUNT; i++) {
		if (locked_find_object(&api,
			contexts[i].initial_pointer,
			&worker_owner, &object_index) != 0 ||
			worker_owner != anchor_owner) {
			fprintf(stderr, "workers did not share the same page\n");
			exit(EXIT_FAILURE);
		}
	}

	if (contexts[0].initial_pointer == contexts[1].initial_pointer) {
		fprintf(stderr, "workers received the same live pointer\n");
		exit(EXIT_FAILURE);
	}

	softtag_unlock(&api);

	puts("PASS: both workers hold distinct objects on the same page");

	wait_barrier(&barrier);

	for (i = 0; i < WORKER_COUNT; i++)
		check_pthread(pthread_join(threads[i], NULL), "pthread_join");

	check_pthread(pthread_barrier_destroy(&barrier),
		"pthread_barrier_destroy");

	puts("PASS: two workers completed malloc/calloc/realloc/free");

	if (anchor[0] != 0x5a) {
		fprintf(stderr, "workers changed the anchor object\n");
		return EXIT_FAILURE;
	}

	softtag_lock(&api);

	for (i = 0; i < SOFTTAG_PAGE_SLOTS; i++) {
		struct softtag_page *page = &api.pages[i];
		size_t expected;

		if (!page->initialized)
			continue;

		expected = &page->core == anchor_owner ? 1 : 0;
		if (page->core.live_count != expected) {
			fprintf(stderr, "unexpected live object count\n");
			exit(EXIT_FAILURE);
		}
	}

	softtag_unlock(&api);

	puts("PASS: payload and live object counts remain consistent");

	if (softtag_free(&api, anchor) != 0) {
		perror("anchor free");
		return EXIT_FAILURE;
	}

	if (expect_fault(anchor, SEGV_ACCERR,
		"anchor after last free") != 0)
		return EXIT_FAILURE;

	if (softtag_heap_destroy(&api) != 0) {
		perror("softtag_heap_destroy");
		return EXIT_FAILURE;
	}

	puts("All thread checks passed.");
	return EXIT_SUCCESS;
}
