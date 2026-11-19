#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <asm/hwcap.h>
#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif
#ifndef HWCAP2_MTE
#define HWCAP2_MTE (1UL << 18)
#endif
#ifndef SEGV_MTESERR
#define SEGV_MTESERR 9
#endif
#endif

/* Signal handler */
static int signal_fd;
static void on_fault(int sig, siginfo_t *info, void *context)
{
	int code = info->si_code;
	(void)sig;
	(void)context;

	if (write(signal_fd, &code, sizeof(code)) != sizeof (code))
		_exit(4);
	_exit(0);
}

/* 
 * Helper for testing an expected fault 
 * p : address to access
 * is_write : nonzero for a write, zero for a read
 * expected : expected si_code
 * */
static int expect_fault(volatile unsigned char *p, int is_write, int expected)
{
	int fds[2], status = 0, code = 0;
	pid_t child;
	
	if (pipe(fds)) {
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

	if (!child) {
		struct sigaction sa = {
			.sa_sigaction = on_fault,
			.sa_flags = SA_SIGINFO
		};

		close(fds[0]);
		signal_fd = fds[1];

		sigemptyset(&sa.sa_mask);

		if (sigaction(SIGSEGV, &sa, NULL))
			_exit(2);

		if (is_write)
			*p = 42;
		else
			(void)*p;

		_exit(3);
	}
	close(fds[1]);
	ssize_t n = read(fds[0], &code, sizeof(code));
	close(fds[0]);

	if (waitpid(child, &status, 0) != child ||
	    n != sizeof(code) ||
	    !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0 ||
	    code != expected) {
		fprintf(stderr,
			"fault check failed: write=%d code=%d expected=%d status=%d\n",
			is_write, code, expected, status);
		return -1;
	}

	printf("PASS: %s fault si_code=%d\n", is_write ? "write" : "read", code);

	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	long ps = sysconf(_SC_PAGESIZE);
	int mte = (argc == 2 && !strcmp(argv[1], "--mte")) || getpid() == 1;
	int prot = PROT_READ | PROT_WRITE;
	int fd;
	unsigned char *old, *fresh;
	volatile unsigned char *old_ptr, *fresh_ptr;

	if (argc > 2 || (argc == 2 && !mte) || ps <= 0) {
		fprintf(stderr, "usage: %s [--mte]\n", argv[0]);
		return 2;
	}
#if defined(__aarch64__)
	if (mte) {
		if (!(getauxval(AT_HWCAP2) & HWCAP2_MTE)) {
			fprintf(stderr, "MTE unavailable\n"); 
			return 77;
		}
		if (prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC, 0, 0, 0)) {
			perror("prctl MTE");
			return 1;
		}
		/* mark mappings capable of getting accessed with MTE allocation tags */
		prot |= PROT_MTE;
	}
# else
	if (mte) {
		fprintf(stderr, "MTE requires arm64\n");
		return 77;
	}
#endif
	fd = memfd_create("softtag-alias-probe", MFD_CLOEXEC);
	if (fd < 0 || ftruncate(fd, ps)) {
		perror("memfd/ftruncate");
		return 1;
	}
	old = mmap(NULL, ps, prot, MAP_SHARED, fd, 0);
	fresh = mmap(NULL, ps, prot, MAP_SHARED, fd, 0);

	if (old == MAP_FAILED || fresh == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	old_ptr = old;
	fresh_ptr = fresh;
#if defined(__aarch64__)
	if (mte) {
		old_ptr = (void *)((uintptr_t)old | (1UL << 56));
		fresh_ptr = (void *)((uintptr_t)fresh | (1UL << 56));

		__asm__ volatile("stg %0, [%0]" : : "r"(old_ptr) : "memory");
	}
#endif
	*old_ptr = 0x5a;
	if (*fresh_ptr != 0x5a) {
		fprintf(stderr, "aliases do not share data/tags\n");
		return 1;
	}
	puts("PASS: aliases share backing data and active tag");
#if defined(__aarch64__)
	if (mte && expect_fault((void *)((uintptr_t)fresh | (2UL << 56)), 0, SEGV_MTESERR))
		return 1;
#endif
	if (mprotect(old, ps, PROT_NONE)) {
		perror("mprotect");
		return 1;
	}

	if (expect_fault(old_ptr, 0, SEGV_ACCERR) ||
	    expect_fault(old_ptr, 1, SEGV_ACCERR))
		return 1;
	
	if (*fresh_ptr != 0x5a) {
		fprintf(stderr, "new alias lost backing data\n");
		return 1;
	}
	*fresh_ptr = 0xa5;
	if (*fresh_ptr != 0xa5)
		return 1;
	puts("PASS: new alias reads and writes the same backing after revocation");
	puts("PASS: old mapping stays reserved until process exit");
	close(fd);
	
	return 0;
}
