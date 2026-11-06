#include <linux/err.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/page_alias.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include <asm/asm-extable.h>
#include <asm/esr.h>

#define PH_GENERATIONS (PAGE_ALIAS_COUNT + 1)
#define PH_PAIRS ((PAGE_ALIAS_COUNT * (PAGE_ALIAS_COUNT + 1)) / 2)

enum ph_result {
	PH_READ_OK, PH_TRANSLATION, PH_MTE, PH_OTHER
};

struct ph_observation {
	enum ph_result result;
	unsigned long esr;
	long error;
	u8 value;
};

struct ph_counts {
	unsigned long long exhaustion_controls, fresh_range_controls;
	unsigned long long stale_pairs, stale_probes, translation_faults;
	unsigned long long escaped, mte_faults;
	unsigned long long setup_failures, policy_failures, unexpected;
};

static bool ph_enabled;
static unsigned long ph_bytes;
static unsigned int ph_sweeps;
static unsigned long long ph_first_seed = 12345;
static struct page_alias_pool *ph_pool;
static u8 *ph_live;

static struct ph_observation ph_read(const u8 *ptr)
{
	struct ph_observation o;
	unsigned long flags, esr;
	unsigned int value;
	long error;

	preempt_disable();
	local_irq_save(flags);
	asm volatile(
		"mov %0, xzr\n"
		"mov %1, xzr\n"
		"mov %w2, wzr\n"
		"1: ldrb %w2, [%3]\n"
		"2:\n"
		_ASM_EXTABLE_TAG_EVAL(1b, 2b, %0, %1)
		: "=&r" (error), "=&r" (esr), "=&r" (value)
		: "r" (ptr)
		: "memory");
	local_irq_restore(flags);
	preempt_enable();

	o.error = error;
	o.esr = esr;
	o.value = value;
	o.result = PH_OTHER;
	if (!error && !esr)
		o.result = PH_READ_OK;
	else if (error == -EFAULT &&
		 ESR_ELx_EC(esr) == ESR_ELx_EC_DABT_CUR &&
		 !(esr & ESR_ELx_WNR)) {
		if ((esr & ESR_ELx_FSC) == ESR_ELx_FSC_FAULT_L(3))
			o.result = PH_TRANSLATION;
		else if ((esr & ESR_ELx_FSC) == ESR_ELx_FSC_MTE)
			o.result = PH_MTE;
	}
	return o;
}

static int ph_value(const u8 *ptr, u8 expected, struct ph_counts *c)
{
	struct ph_observation o = ph_read(ptr);

	if (o.result != PH_READ_OK) {
		c->setup_failures++;
		pr_err("PAGE_ALIAS_EVAL: live read failed result=%d "
		       "error=%ld ESR=%#lx\n", o.result, o.error, o.esr);
		return -EIO;
	}
	if (o.value != expected) {
		c->policy_failures++;
		pr_err("PAGE_ALIAS_EVAL: live byte=%u expected=%u\n", o.value, expected);
		return -EIO;
	}
	return 0;
}

static int ph_live_bytes(unsigned int npages, u8 marker, bool initialize, struct ph_counts *c)
{
	unsigned int page;
	unsigned long offset;
	int ret;

	for (page = 0; page < npages; page++) {
		offset = (unsigned long)page * PAGE_SIZE;
		ret = ph_value(ph_live + offset, initialize ? 0 : marker, c);
		if (ret)
			return ret;
		if (initialize)
			WRITE_ONCE(ph_live[offset], marker);
	}
	offset = ph_bytes - 1;
	if (offset % PAGE_SIZE) {
		ret = ph_value(ph_live + offset, initialize ? 0 : marker, c);
		if (ret)
			return ret;
		if (initialize)
			WRITE_ONCE(ph_live[offset], marker);
	}
	return 0;
}

static int ph_cleanup(struct ph_counts *c)
{
	int ret;

	if (!ph_pool)
		return 0;
	if (ph_live) {
		ret = page_alias_free(ph_pool, ph_live);
		if (ret)
			goto failed;
		ph_live = NULL;
	}
	ret = page_alias_pool_destroy(ph_pool);
	if (ret)
		goto failed;
	ph_pool = NULL;
	return 0;
failed:
	c->setup_failures++;
	pr_err("PAGE_ALIAS_EVAL: cleanup error=%d; ownership retained\n", ret);
	return ret;
}


static int ph_case(bool switch_range, unsigned int npages, u64 seed, struct ph_counts *c)
{
	u8 *saved[PH_GENERATIONS] = {};

	struct page *original[PAGE_ALIAS_MAX_PAGES] = {};
	struct page *mapped[PAGE_ALIAS_MAX_PAGES] = {};
	unsigned int generations = switch_range ? PH_GENERATIONS : PAGE_ALIAS_COUNT;
	unsigned int generation = 0;
	unsigned int victim, page, old_page, retry;
	int ret = 0;
	int cleanup;

	ph_pool = page_alias_pool_create_seeded_for_test(switch_range ? 2 : 1, seed);
	if (IS_ERR(ph_pool)) {
		ret = PTR_ERR(ph_pool);
		ph_pool = NULL;
		goto setup_failed;
	}

	for (generation = 0; generation < generations; generation++) {
		u8 marker = 0x40 + generation;
		void *ptr = page_alias_alloc(ph_pool, ph_bytes);

		if (IS_ERR(ptr)) {
			ret = PTR_ERR(ptr);
			goto setup_failed;
		}
		ph_live = ptr;

		for (victim = 0; victim < generation; victim++)
			if (ph_live == saved[victim])
				goto policy_failed;

		for (page = 0; page < npages; page++) {
			mapped[page] = vmalloc_to_page(ph_live + (unsigned long)page * PAGE_SIZE);
			if (!mapped[page])
				goto policy_failed;
			if (!generation)
				original[page] = mapped[page];
			else if (generation < PAGE_ALIAS_COUNT) {
				if (mapped[page] != original[page])
					goto policy_failed;
			} else {
				for (old_page = 0; old_page < npages; old_page++)
					if (mapped[page] == original[old_page])
						goto policy_failed;
			}
		}

		ret = ph_live_bytes(npages, marker, true, c);
		if (ret)
			goto out;

		if (switch_range) {
			for (victim = 0; victim < generation; victim++) {
				c->stale_pairs++;
				for (page = 0; page < npages; page++) {
					struct ph_observation o = ph_read(
						saved[victim] +
						(unsigned long)page * PAGE_SIZE);

					c->stale_probes++;
					switch (o.result) {
					case PH_TRANSLATION:
						c->translation_faults++;
						break;
					case PH_READ_OK:
						c->escaped++;
						break;
					case PH_MTE:
						c->mte_faults++;
						break;
					default:
						c->unexpected++;
					}
					if (o.result != PH_TRANSLATION) {
						pr_err("PAGE_ALIAS_EVAL: last=%u "
						       "victim=%u page=%u result=%d "
						       "value=%u error=%ld ESR=%#lx\n",
						       generation, victim, page,
						       o.result, o.value, o.error, o.esr);
						ret = -EIO;
						goto out;
					}
				}
				cond_resched();
			}
		}

		ret = ph_live_bytes(npages, marker, false, c);
		if (ret)
			goto out;
		saved[generation] = ph_live;

		ret = page_alias_free(ph_pool, ph_live);
		if (ret)
			goto setup_failed;
		ph_live = NULL;
		cond_resched();
	}

	if (switch_range) {
		c->fresh_range_controls++;
	} else {
		for (retry = 0; retry < 2; retry++) {
			void *ptr = page_alias_alloc(ph_pool, ph_bytes);

			if (!IS_ERR(ptr)) {
				ph_live = ptr;
				goto policy_failed;
			}
			if (PTR_ERR(ptr) != -ENOSPC)
				goto policy_failed;
		}
		c->exhaustion_controls++;
	}
	goto out;

setup_failed:
	c->setup_failures++;
	if (!ret)
		ret = -EIO;
	pr_err("PAGE_ALIAS_EVAL: setup/free error=%d generation=%u\n", ret, generation);
	goto out;
policy_failed:
	c->policy_failures++;
	ret = -EIO;
	pr_err("PAGE_ALIAS_EVAL: identity/exhaustion invariant failed "
	       "case=%s generation=%u\n",
	       switch_range ? "fresh-range" : "limit-one", generation);
out:
	memset(saved, 0, sizeof(saved));
	memset(original, 0, sizeof(original));
	memset(mapped, 0, sizeof(mapped));
	cleanup = ph_cleanup(c);
	return ret ? ret : cleanup;
}

static int __init ph_setup(char *arg)
{
	char *bytes_arg, *sweeps_arg, *seed_arg;
	unsigned long bytes;
	unsigned int sweeps;
	unsigned long long seed = 12345;

	if (!arg)
		return 0;

	bytes_arg = strsep(&arg, ",");
	sweeps_arg = strsep(&arg, ",");
	seed_arg = strsep(&arg, ",");

	if (arg || !bytes_arg || !sweeps_arg ||
	    kstrtoul(bytes_arg, 10, &bytes) ||
	    kstrtouint(sweeps_arg, 10, &sweeps) ||
	    (seed_arg && kstrtoull(seed_arg, 10, &seed)) ||
	    !bytes || bytes > PAGE_ALIAS_MAX_PAGES * PAGE_SIZE ||
	    !sweeps || sweeps > 100 ||
	    seed > U64_MAX - (sweeps - 1))
		return 0;

	ph_bytes = bytes;
	ph_sweeps = sweeps;
	ph_first_seed = seed;
	ph_enabled = true;

	return 1;
}
__setup("page_alias_eval=", ph_setup);

static int __init ph_init(void)
{
	struct ph_counts c = {};
	unsigned int npages, sweep, completed = 0;
	unsigned long long expected_pairs, expected_probes;
	int ret = 0;

	if (!ph_enabled)
		return 0;
	npages = DIV_ROUND_UP(ph_bytes, PAGE_SIZE);
	expected_pairs = (unsigned long long)ph_sweeps * PH_PAIRS;
	expected_probes = expected_pairs * npages;

	pr_info("PAGE_ALIAS_EVAL bytes=%lu pages=%u sweeps=%u aliases=%u "
		"rng=seeded-test first_seed=%llu\n",
		ph_bytes, npages, ph_sweeps, PAGE_ALIAS_COUNT, ph_first_seed);

	for (sweep = 0; sweep < ph_sweeps; sweep++) {
		u64 seed = ph_first_seed + sweep;

		pr_info("PAGE_ALIAS_EVAL sweep=%u seed=%llu\n", sweep, seed);
		
		ret = ph_case(false, npages, seed, &c);
		if (!ret)
			ret = ph_case(true, npages, seed, &c);
		if (ret)
			break;

		completed++;
	}

	pr_info("PAGE_ALIAS_EVAL completed_sweeps=%u/%u "
		"exhaustion_controls=%llu fresh_range_controls=%llu\n",
		completed, ph_sweeps, c.exhaustion_controls, c.fresh_range_controls);
	pr_info("PAGE_ALIAS_EVAL stale_pairs=%llu stale_probes=%llu "
		"translation_faults=%llu escaped=%llu mte_faults=%llu\n",
		c.stale_pairs, c.stale_probes, c.translation_faults,
		c.escaped, c.mte_faults);
	pr_info("PAGE_ALIAS_EVAL setup_failures=%llu "
		"policy_failures=%llu unexpected=%llu\n",
		c.setup_failures, c.policy_failures, c.unexpected);

	if (ret || completed != ph_sweeps ||
	    c.exhaustion_controls != ph_sweeps ||
	    c.fresh_range_controls != ph_sweeps ||
	    c.stale_pairs != expected_pairs || c.stale_probes != expected_probes ||
	    c.translation_faults != expected_probes ||
	    c.escaped || c.mte_faults || c.setup_failures ||
	    c.policy_failures || c.unexpected) {
		pr_err("PAGE_ALIAS_EVAL FAIL error=%d\n", ret);
		return ret ? ret : -EIO;
	}
	pr_info("PAGE_ALIAS_EVAL PASS: page history, stale blocking, "
		"exhaustion, and fresh-range replacement\n");
	return 0;
}
late_initcall(ph_init);
