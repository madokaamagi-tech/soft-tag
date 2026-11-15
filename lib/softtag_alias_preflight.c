#include <linux/bitops.h>
#include <linux/completion.h>
#include <linux/cpu.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kasan.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/panic.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/softtag_alias.h>
#include <linux/softtag_alias_test.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include <asm/mte-kasan.h>


#define VALUE 0x123456780000ULL
#define WAIT (5 * HZ)

struct test_object { u64 value[4]; };
static int mode = -1;

struct trial {
	struct kmem_cache *cache;
	struct test_object *pin, *keeper, *victim, *next, *extra;
	struct softtag_alias_info keeper_info, victim_info;
	unsigned long old_alias;
	int cpu[2], result[2];
	struct completion reader_ready, freed, stress_ready, stress_go;
};

#define REQUIRE(expr) do { \
	if (!(expr)) { \
		pr_err("SOFTTAG_PREFLIGHT assertion line=%d: %s\n", __LINE__, #expr); \
		return -EIO; \
	} \
} while (0)

static int __init preflight_setup(char *arg)
{
	int value;

	if (kstrtoint(arg, 10, &value) || value < 0 || value > 8)
		return 0;

	mode = value;

	return 1;
}
__setup("softtag_alias_preflight=", preflight_setup);

static void fill(struct test_object *p)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(p->value); i++)
		WRITE_ONCE(p->value[i], VALUE + i);
}


static bool check(struct test_object *p)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(p->value); i++)
		if (READ_ONCE(p->value[i]) != VALUE + i)
			return false;
	return true;
}

static void drop(struct trial *t, struct test_object **p)
{
	if (*p) {
		kmem_cache_free(t->cache, *p);
		*p = NULL;
	}
}

static long smp_prepare(void *arg)
{
	struct trial *t = arg;
	struct softtag_alias_info pin;

	t->pin = kmem_cache_alloc(t->cache, GFP_KERNEL);
	t->keeper = kmem_cache_alloc(t->cache, GFP_KERNEL);
	t->victim = kmem_cache_alloc(t->cache, GFP_KERNEL);
	REQUIRE(t->pin && t->keeper && t->victim);
	REQUIRE(!softtag_alias_info(t->pin, &pin));
	REQUIRE(!softtag_alias_info(t->keeper, &t->keeper_info));
	REQUIRE(!softtag_alias_info(t->victim, &t->victim_info));
	REQUIRE((pin.base & PAGE_MASK) == (t->keeper_info.base & PAGE_MASK));
	REQUIRE((pin.base & PAGE_MASK) == (t->victim_info.base & PAGE_MASK));
	REQUIRE(t->keeper_info.live == 3 && t->victim_info.live == 3);
	fill(t->keeper);
	fill(t->victim);
	drop(t, &t->pin);
	return 0;
}

struct lane {
	struct work_struct work;
	struct trial *trial;
	unsigned int id;
};

/* Check that keeper remains accessible while another CPU frees victim. */
static void parallel_work(struct work_struct *work)
{
	struct lane *lane = container_of(work, struct lane, work);
	struct trial *t = lane->trial;
	unsigned long deadline;
	unsigned int i;
	int ret = 0;

	if (raw_smp_processor_id() != t->cpu[lane->id])
		ret = -EXDEV;
	if (lane->id == 0) {
		/* Read from keeper */
		if (!check(t->keeper))
			ret = -EIO;
		complete(&t->reader_ready);
		deadline = jiffies + WAIT;
		while (!completion_done(&t->freed)) {
			if (!check(t->keeper))
				ret = -EIO;
			if (time_after(jiffies, deadline)) {
				ret = -ETIMEDOUT;
				break;
			}
			cond_resched();
		}
		for (i = 0; i < 1000; i++) {
			if (!check(t->keeper))
				ret = -EIO;
			cond_resched();
		}
	} else {
		if (!wait_for_completion_timeout(&t->reader_ready, WAIT))
			ret = -ETIMEDOUT;
		if (!check(t->victim))
			ret = -EIO;
		drop(t, &t->victim);
		complete(&t->freed);
	}
	t->result[lane->id] = ret;
}

/* Check keeper while both CPUs allocate and free their own objects. */
static void stress_work(struct work_struct *work)
{
	struct lane *lane = container_of(work, struct lane, work);
	struct trial *t = lane->trial;
	struct test_object *p;
	unsigned int i;
	int ret = 0;

	complete(&t->stress_ready);
	if (!wait_for_completion_timeout(&t->stress_go, WAIT)) {
		t->result[lane->id] = -ETIMEDOUT;
		return;
	}
	for (i = 0; i < 8; i++) {
		p = kmem_cache_alloc(t->cache, GFP_KERNEL);
		if (!p) {
			ret = -ENOMEM;
			break;
		}
		fill(p);
		cond_resched();
		if (!check(p) || !check(t->keeper))
			ret = -EIO;
		kmem_cache_free(t->cache, p);
		cond_resched();
	}
	t->result[lane->id] = ret;
}

static long warm_remote(void *arg)
{
	struct trial *t = arg;
	u64 value;

	REQUIRE(check(t->keeper));
	REQUIRE(!copy_from_kernel_nofault(&value, t->keeper, sizeof(value)));
	REQUIRE(value == VALUE);
	pr_info("SOFTTAG_PREFLIGHT old alias warmed cpu=%d\n", t->cpu[1]);
	return 0;
}

static long rotate(void *arg)
{
	struct trial *t = arg;
	struct softtag_alias_info next;

	t->old_alias = (unsigned long)t->keeper;
	drop(t, &t->keeper);
	t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
	REQUIRE(t->next);
	REQUIRE(!softtag_alias_info(t->next, &next));
	REQUIRE((next.base & PAGE_MASK) == (t->keeper_info.base & PAGE_MASK));
	REQUIRE(next.generation == t->keeper_info.generation + 1);
	REQUIRE(next.live == 1);
	fill(t->next);
	return 0;
}

static long check_remote_revocation(void *arg)
{
	struct trial *t = arg;
	void *raw = (void *)t->keeper_info.base;
	void *old;
	u64 value;
	u8 tag;
	long ret;

	REQUIRE(check(t->next));
	tag = mte_get_mem_tag(raw);
	raw = (void *)arch_kasan_set_tag(raw, tag);
	old = (void *)arch_kasan_set_tag((void *)t->old_alias, tag);
	REQUIRE(!copy_from_kernel_nofault(&value, raw, sizeof(value)));
	ret = copy_from_kernel_nofault(&value, old, sizeof(value));
	REQUIRE(ret == -EFAULT);
	REQUIRE(check(t->next));
	pr_info("SOFTTAG_PREFLIGHT remote invalidation=ok cpu=%d matching-tag=%#x\n",
		t->cpu[1], tag);
	return 0;
}

static int smp_case(struct trial *t)
{
	struct lane lane[2];			/* work assigned to the two CPUs */
	struct softtag_alias_info after;	/* information of freed objects */
	struct softtag_alias_stats stats;	/* stats of the entire alias */
	void *saved;				/* saved victim pointer before free */
	unsigned int i;
	int ret;

	ret = work_on_cpu(t->cpu[0], smp_prepare, t);
	if (ret)
		return ret;
	saved = t->victim;
	init_completion(&t->reader_ready);
	init_completion(&t->freed);

	for (i = 0; i < 2; i++) {
		lane[i].trial = t;
		lane[i].id = i;
		INIT_WORK_ONSTACK(&lane[i].work, parallel_work);
		schedule_work_on(t->cpu[i], &lane[i].work);
	}
	for (i = 0; i < 2; i++) {
		flush_work(&lane[i].work);
		destroy_work_on_stack(&lane[i].work);
	}
	REQUIRE(!t->result[0] && !t->result[1]);
	REQUIRE(!softtag_alias_info(saved, &after));
	REQUIRE(after.live == 1 && after.used == t->victim_info.used);
	REQUIRE(check(t->keeper));
	pr_info("SOFTTAG_PREFLIGHT cross-cpu-free=ok history=ok parallel-keeper=ok\n");

	init_completion(&t->stress_ready);
	init_completion(&t->stress_go);

	for (i = 0; i < 2; i++) {
		INIT_WORK_ONSTACK(&lane[i].work, stress_work);
		schedule_work_on(t->cpu[i], &lane[i].work);
	}
	ret = 0;
	for (i = 0; i < 2; i++)
		if (!wait_for_completion_timeout(&t->stress_ready, WAIT))
			ret = -ETIMEDOUT;
	complete_all(&t->stress_go);
	for (i = 0; i < 2; i++) {
		flush_work(&lane[i].work);
		destroy_work_on_stack(&lane[i].work);
	}
	REQUIRE(!ret && !t->result[0] && !t->result[1]);
	softtag_alias_test_stats(&stats);
	REQUIRE(stats.live == 1 && !stats.stopped && check(t->keeper));
	pr_info("SOFTTAG_PREFLIGHT parallel alloc/free=ok live=1\n");
	ret = work_on_cpu(t->cpu[1], warm_remote, t);
	if (ret)
		return ret;
	ret = work_on_cpu(t->cpu[0], rotate, t);
	if (ret)
		return ret;
	return work_on_cpu(t->cpu[1], check_remote_revocation, t);
}

static long allocate_remote(void *arg)
{
	struct trial *t = arg;

	t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
	return 0;
}

/*
 * 0: normal operation across two CPUs
 * 1: fail on allocation to check failure handling
 * 2: fail on mapping creation to check failure handling
 * 3: fail right before returning the alias to the caller
 * 4: fail on alias activation
 * 5: fill up the object tracking table
 * 6: page limit reached
 * 7: alias generations exhausted
 * 8: mapping failure while another CPU has a live object
 */
static long failure_case(void *arg)
{
	struct trial *t = arg;
	struct softtag_alias_stats before, after;
	struct softtag_alias_info old, reused;
	enum softtag_alias_inject point;
	enum softtag_alias_reason expected;
	unsigned int i;

	if (mode == 1 || mode == 3 || mode == 5 || mode == 8) {
		t->keeper = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(t->keeper);
		fill(t->keeper);
	}
	if (mode == 5) {
		t->pin = kmem_cache_alloc(t->cache, GFP_KERNEL);
		t->victim = kmem_cache_alloc(t->cache, GFP_KERNEL);
		t->extra = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(t->pin && t->victim && t->extra);
		REQUIRE(!softtag_alias_info(t->victim, &old));
		drop(t, &t->pin);
		drop(t, &t->victim);
		t->victim = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(t->victim && !softtag_alias_info(t->victim, &reused));
		REQUIRE(reused.base == old.base);
		REQUIRE((reused.used & old.used) == old.used);
		REQUIRE(hweight16(reused.used) == hweight16(old.used) + 1);
		fill(t->victim);
		fill(t->extra);
		t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(!t->next);
		softtag_alias_test_stats(&after);
		REQUIRE(after.stopped && after.reason == SAT_OBJECT_LIMIT);
		REQUIRE(after.objects == 4 && after.live == 3);
		REQUIRE(check(t->keeper) && check(t->extra) && check(t->victim));
		pr_info("SOFTTAG_PREFLIGHT full-table-reuse=ok object-limit=ok\n");
		return 0;
	}
	if (mode == 6) {
		t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(!t->next);
		softtag_alias_test_stats(&after);
		REQUIRE(after.stopped && after.reason == SAT_PAGE_LIMIT);
		REQUIRE(!after.live && !after.pages && after.rollbacks == 1);
		return 0;
	}
	if (mode == 7) {
		for (i = 0; i < 2; i++) {
			t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
			REQUIRE(t->next);
			REQUIRE(!softtag_alias_info(t->next, &reused));
			REQUIRE(reused.generation == i);
			fill(t->next);
			REQUIRE(check(t->next));
			drop(t, &t->next);
		}
		t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(!t->next);
		softtag_alias_test_stats(&after);
		REQUIRE(after.stopped && after.reason == SAT_GENERATION_LIMIT);
		REQUIRE(after.closes == 2 && !after.live);
		return 0;
	}

	switch (mode) {
	case 1: point = SAT_INJECT_RAW; expected = SAT_RAW; break;
	case 2: point = SAT_INJECT_VMAP; expected = SAT_VMAP; break;
	case 3: point = SAT_INJECT_PUBLISH; expected = SAT_PUBLISH; break;
	case 4: point = SAT_INJECT_ACTIVATE; expected = SAT_ACTIVATE; break;
	case 8: point = SAT_INJECT_VMAP; expected = SAT_VMAP; break;
	default: return -EINVAL;
	}

	softtag_alias_test_stats(&before);
	REQUIRE(!softtag_alias_test_inject(point, mode == 2 || mode == 8 ? 3 : 0));
	if (mode == 8)
		REQUIRE(!work_on_cpu(t->cpu[1], allocate_remote, t));
	else
		t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
	REQUIRE(!t->next);

	softtag_alias_test_stats(&after);
	REQUIRE(after.reason == expected && after.failures == before.failures + 1);
	REQUIRE(after.live == before.live);
	REQUIRE(after.rollbacks == before.rollbacks + (mode == 1 ? 0 : 1));
	REQUIRE(after.raw_allocs == before.raw_allocs + (mode == 1 ? 0 : 1));
	REQUIRE(after.null_returns == before.null_returns + 1);
	if (t->keeper) {
		REQUIRE(check(t->keeper));
		REQUIRE(!softtag_alias_info(t->keeper, &reused));
		REQUIRE(reused.live == 1);
	}
	if (mode == 1) {
		REQUIRE(!after.stopped && after.raw_allocs == before.raw_allocs);
		t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(t->next);
		fill(t->next);
		REQUIRE(check(t->next) && check(t->keeper));
	} else {
		REQUIRE(after.stopped);
		t->next = kmem_cache_alloc(t->cache, GFP_KERNEL);
		REQUIRE(!t->next);
	}
	if (mode == 2 || mode == 4) {
		REQUIRE(!after.pages && !after.objects);
		REQUIRE(after.maps == (mode == 2 ? 3 : 16));
		REQUIRE(after.maps == after.unmaps);
	}
	if (mode == 8) {
		REQUIRE(after.pages == before.pages && after.objects == before.objects);
		REQUIRE(after.maps == before.maps + 3);
		REQUIRE(after.unmaps == before.unmaps + 3);
		pr_info("SOFTTAG_PREFLIGHT remote mapping rollback=ok keeper=ok\n");
	}
	return 0;
}

static int __init preflight_init(void)
{
	struct trial t = {};
	struct softtag_alias_stats stats;
	unsigned int npages = 4, nobjects = 128, ngens = 16;
	int ret;

	if (mode < 0)
		return 0;
	cpus_read_lock();
	t.cpu[0] = cpumask_first(cpu_online_mask);
	t.cpu[1] = cpumask_next(t.cpu[0], cpu_online_mask);

	if ((mode == 0 || mode == 8) && t.cpu[1] >= nr_cpu_ids) {
		pr_err("SOFTTAG_PREFLIGHT FAIL: mode %d requires two online CPUs\n", mode);
		ret = -ENODEV;
		goto unlock;
	}
	if (mode == 5)
		nobjects = 4;
	if (mode == 6)
		npages = 0;
	if (mode == 7)
		ngens = 2;
	ret = softtag_alias_test_limits(npages, nobjects, ngens);
	if (ret)
		goto unlock;
	t.cache = kmem_cache_create("softtag_preflight", 32, 16, SLAB_NO_MERGE, NULL);
	if (!t.cache) {
		ret = -ENOMEM;
		goto unlock;
	}
	ret = softtag_alias_register(t.cache);
	if (ret) {
		kmem_cache_destroy(t.cache);
		goto unlock;
	}
	ret = mode == 0 ? smp_case(&t) : work_on_cpu(t.cpu[0], failure_case, &t);
	drop(&t, &t.pin);
	drop(&t, &t.victim);
	drop(&t, &t.extra);
	drop(&t, &t.next);
	drop(&t, &t.keeper);
	softtag_alias_test_stats(&stats);
	if (stats.live)
		ret = -EIO;
	if (test_taint(TAINT_WARN)) {
		pr_err("SOFTTAG_PREFLIGHT kernel WARNING observed; refusing PASS\n");
		ret = -EUCLEAN;
	}
	pr_info("SOFTTAG_PREFLIGHT mode=%d %s ret=%d live=%u pages=%u objects=%u "
		"maps=%llu unmaps=%llu rollbacks=%llu nulls=%llu closes=%u reason=%u stopped=%u\n",
		mode, ret ? "FAIL" : "PASS", ret, stats.live, stats.pages,
		stats.objects, stats.maps, stats.unmaps, stats.rollbacks,
		stats.null_returns, stats.closes, stats.reason, stats.stopped);
unlock:
	if (ret)
		pr_err("SOFTTAG_PREFLIGHT FAIL mode=%d ret=%d\n", mode, ret);
	cpus_read_unlock();
	return ret;
}
late_initcall(preflight_init);
