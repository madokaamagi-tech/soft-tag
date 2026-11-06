// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in correctness evaluation for object_reuse_policy.c.
 * Enable with: object_reuse_eval=<bytes>,<sweeps>
 *
 * Keep an anchor object alive: otherwise freeing the victim also invalidates
 * the page alias and tests translation protection rather than object history.
 * Issue all 14 Linux live tags at one victim interval without replacement.
 * Probe old pointers both while a replacement is live and while it is freed.
 * After exhaustion, require first-fit to skip EVERY overlapping interval.
 * Then free the anchor, require translation faults, and repeat using a fresh
 * alias of the SAME physical page. This also checks when history may reset.
 *
 * No direct stale-pointer dereference is allowed outside oh_read(). It uses
 * your existing EX_TYPE_TAG_EVAL fixup, which captures ESR and resumes before
 * the ordinary KASAN panic/recovery path. No global fault handling is changed.
 */
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/irqflags.h>
#include <linux/kasan-tags.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/object_reuse.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include <asm/asm-extable.h>
#include <asm/esr.h>
#include <asm/memory.h>

#ifndef _ASM_EXTABLE_TAG_EVAL
#error "Use the same TAG_EVAL exception-table support as page_alias_eval.c"
#endif

#define OH_GRANULE 16U
#define OH_TAGS (KASAN_TAG_MAX - KASAN_TAG_MIN + 1)
#define OH_FULL ((u16)GENMASK(OH_TAGS - 1, 0))
#define OH_EPOCHS 2U

enum oh_result { OH_OK, OH_MTE, OH_TRANSLATION, OH_OTHER };
struct oh_observation {
	enum oh_result result;
	unsigned long esr;
	long error;
	u8 value;
};
struct oh_counts {
	u64 tag_cycles, exhaustion_controls, alias_switch_controls;
	u64 stale_probes, mte_faults, translation_faults, escaped;
	u64 setup_failures, policy_failures, unexpected;
};

static bool oh_enabled;
static unsigned long oh_bytes;
static unsigned int oh_sweeps;
/* Retain ownership here if cleanup fails; never forget a still-owned pointer. */
static struct object_reuse_pool *oh_pool;
static u8 *oh_anchor, *oh_victim;

static struct oh_observation oh_read(const u8 *ptr)
{
	struct oh_observation o;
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
	o.result = OH_OTHER;
	if (!error && !esr)
		o.result = OH_OK;
	else if (error == -EFAULT &&
		 ESR_ELx_EC(esr) == ESR_ELx_EC_DABT_CUR &&
		 !(esr & ESR_ELx_WNR)) {
		if ((esr & ESR_ELx_FSC) == ESR_ELx_FSC_MTE)
			o.result = OH_MTE;
		else if ((esr & ESR_ELx_FSC) == ESR_ELx_FSC_FAULT_L(3))
			o.result = OH_TRANSLATION;
	}
	return o;
}

/* Probe every covered granule, plus the final byte if it is another offset. */
static unsigned int oh_points(void)
{
	return DIV_ROUND_UP(oh_bytes, OH_GRANULE) +
		!!((oh_bytes - 1) % OH_GRANULE);
}
static unsigned long oh_offset(unsigned int point)
{
	unsigned int granules = DIV_ROUND_UP(oh_bytes, OH_GRANULE);

	return point < granules ? point * OH_GRANULE : oh_bytes - 1;
}

static int oh_live_byte(const u8 *ptr, u8 expected, struct oh_counts *c)
{
	struct oh_observation o = oh_read(ptr);

	if (o.result == OH_OK && o.value == expected)
		return 0;
	c->setup_failures++;
	pr_err("OBJECT_REUSE_EVAL live read failed result=%d value=%u "
	       "expected=%u error=%ld ESR=%#lx\n",
	       o.result, o.value, expected, o.error, o.esr);
	return -EIO;
}

static int oh_live_object(u8 *ptr, u8 marker, bool initialize,
			  struct oh_counts *c)
{
	unsigned int point;
	int ret;

	for (point = 0; point < oh_points(); point++) {
		unsigned long offset = oh_offset(point);

		ret = oh_live_byte(ptr + offset, initialize ? 0 : marker, c);
		if (ret)
			return ret;
		if (initialize)
			WRITE_ONCE(ptr[offset], marker);
	}
	return 0;
}

static int oh_stale(const u8 *ptr, enum oh_result expected,
		    struct oh_counts *c)
{
	unsigned int point;

	for (point = 0; point < oh_points(); point++) {
		struct oh_observation o = oh_read(ptr + oh_offset(point));

		c->stale_probes++;
		switch (o.result) {
		case OH_OK: c->escaped++; break;
		case OH_MTE: c->mte_faults++; break;
		case OH_TRANSLATION: c->translation_faults++; break;
		default: c->unexpected++; break;
		}
		if (o.result != expected) {
			if (o.result != OH_OK && o.result != OH_OTHER)
				c->unexpected++; /* A fault of the wrong kind also fails. */
			pr_err("OBJECT_REUSE_EVAL stale probe expected=%d result=%d "
			       "offset=%lu error=%ld ESR=%#lx\n",
			       expected, o.result, oh_offset(point), o.error, o.esr);
			return -EIO;
		}
	}
	return 0;
}

static int oh_cleanup(struct oh_counts *c)
{
	int ret;

	if (!oh_pool)
		return 0;
	if (oh_victim) {
		ret = object_reuse_free(oh_pool, oh_victim);
		if (ret)
			goto failed;
		oh_victim = NULL;
	}
	if (oh_anchor) {
		ret = object_reuse_free(oh_pool, oh_anchor);
		if (ret)
			goto failed;
		oh_anchor = NULL;
	}
	/* All probes have finished; no saved pointer will be used after this. */
	ret = object_reuse_pool_destroy(oh_pool);
	if (ret)
		goto failed;
	oh_pool = NULL;
	return 0;
failed:
	c->setup_failures++;
	pr_err("OBJECT_REUSE_EVAL cleanup failed=%d; ownership retained\n", ret);
	return ret;
}

#define OH_REQUIRE(condition) do { \
	if (!(condition)) { \
		c->policy_failures++; \
		pr_err("OBJECT_REUSE_EVAL policy check failed at line %d: %s\n", \
		       __LINE__, #condition); \
		ret = -EIO; \
		goto out; \
	} \
} while (0)

static int oh_case(struct oh_counts *c)
{
	u8 *saved[OH_EPOCHS][OH_TAGS] = {};
	struct page *physical = NULL;
	void *previous_alias = NULL;
	unsigned long rounded = ALIGN(oh_bytes, OH_GRANULE);
	unsigned int epoch, generation, old;
	int ret = 0, cleanup;

	/* One retained backing range is enough for the two page-alias lifetimes. */
	oh_pool = object_reuse_pool_create(1);
	if (IS_ERR(oh_pool)) {
		ret = PTR_ERR(oh_pool);
		oh_pool = NULL;
		goto setup_failed;
	}
	for (epoch = 0; epoch < OH_EPOCHS; epoch++) {
		u16 seen = 0;
		void *victim_base = NULL;
		void *alias;
		struct page *mapped;

		oh_anchor = object_reuse_alloc(oh_pool, OH_GRANULE);
		if (IS_ERR(oh_anchor)) {
			ret = PTR_ERR(oh_anchor);
			oh_anchor = NULL;
			goto setup_failed;
		}
		alias = __tag_reset(oh_anchor);
		OH_REQUIRE(IS_ALIGNED((unsigned long)alias, PAGE_SIZE));
		mapped = vmalloc_to_page(alias);
		OH_REQUIRE(mapped);
		if (!epoch)
			physical = mapped;
		else {
			OH_REQUIRE(alias != previous_alias && mapped == physical);
			c->alias_switch_controls++;
			/* Old pointers must STILL fail after the same PFN is active. */
			for (old = 0; old < OH_TAGS; old++) {
				ret = oh_stale(saved[epoch - 1][old], OH_TRANSLATION, c);
				if (ret)
					goto out;
			}
		}
		ret = oh_live_byte(oh_anchor, 0, c);
		if (ret)
			goto out;
		WRITE_ONCE(*oh_anchor, 0xa5);

		for (generation = 0; generation < OH_TAGS; generation++) {
			u8 full_tag, marker = 0x30 + generation;
			unsigned int tag;

			oh_victim = object_reuse_alloc(oh_pool, oh_bytes);
			if (IS_ERR(oh_victim)) {
				ret = PTR_ERR(oh_victim);
				oh_victim = NULL;
				goto setup_failed;
			}
			if (!generation)
				victim_base = __tag_reset(oh_victim);
			OH_REQUIRE(victim_base == (char *)alias + OH_GRANULE);
			OH_REQUIRE(__tag_reset(oh_victim) == victim_base);
			full_tag = __tag_get(oh_victim);
			OH_REQUIRE(full_tag >= KASAN_TAG_MIN && full_tag <= KASAN_TAG_MAX);
			tag = full_tag - KASAN_TAG_MIN;
			OH_REQUIRE(!(seen & BIT(tag)));
			seen |= BIT(tag);

			ret = oh_live_object(oh_victim, marker, true, c);
			if (ret)
				goto out;
			for (old = 0; old < generation; old++) {
				ret = oh_stale(saved[epoch][old], OH_MTE, c);
				if (ret)
					goto out;
			}
			ret = oh_live_object(oh_victim, marker, false, c);
			if (ret)
				goto out;
			saved[epoch][generation] = oh_victim;
			ret = object_reuse_free(oh_pool, oh_victim);
			if (ret)
				goto setup_failed;
			oh_victim = NULL;
			c->tag_cycles++;
			/* The anchor keeps the alias valid; these MUST be MTE faults. */
			for (old = 0; old <= generation; old++) {
				ret = oh_stale(saved[epoch][old], OH_MTE, c);
				if (ret)
					goto out;
			}
			cond_resched();
		}
		OH_REQUIRE(seen == OH_FULL); /* All 14 tags, including logical zero. */

		/*
		 * Every interval overlapping the exhausted victim is unusable.
		 * Require first-fit to move immediately past it in the SAME alias.
		 * Reusing the old interval would be a policy failure even if a
		 * finite sample happened not to observe a successful stale read.
		 */
		oh_victim = object_reuse_alloc(oh_pool, oh_bytes);
		if (IS_ERR(oh_victim)) {
			ret = PTR_ERR(oh_victim);
			oh_victim = NULL;
			goto setup_failed;
		}
		OH_REQUIRE((void *)__tag_reset(oh_victim) == (char *)victim_base + rounded);
		ret = oh_live_object(oh_victim, 0x70, true, c);
		if (ret)
			goto out;
		for (old = 0; old < OH_TAGS; old++) {
			ret = oh_stale(saved[epoch][old], OH_MTE, c);
			if (ret)
				goto out;
		}
		ret = object_reuse_free(oh_pool, oh_victim);
		if (ret)
			goto setup_failed;
		oh_victim = NULL;
		c->exhaustion_controls++;
		ret = oh_live_byte(oh_anchor, 0xa5, c);
		if (ret)
			goto out;
		pr_info("OBJECT_REUSE_EVAL epoch=%u tags_seen=%#x fixed_address_generations=%u "
			"exhaustion=PASS\n", epoch, seen, OH_TAGS);

		ret = object_reuse_free(oh_pool, oh_anchor);
		if (ret)
			goto setup_failed;
		oh_anchor = NULL;
		previous_alias = alias;
		for (old = 0; old < OH_TAGS; old++) {
			ret = oh_stale(saved[epoch][old], OH_TRANSLATION, c);
			if (ret)
				goto out;
		}
	}
	goto out;
setup_failed:
	c->setup_failures++;
	pr_err("OBJECT_REUSE_EVAL setup/free failed=%d\n", ret);
out:
	cleanup = oh_cleanup(c);
	return ret ? ret : cleanup;
}

static int __init oh_setup(char *arg)
{
	char *bytes_arg, *sweeps_arg;
	unsigned long bytes;
	unsigned int sweeps;

	if (!arg)
		return 0;
	bytes_arg = strsep(&arg, ",");
	sweeps_arg = strsep(&arg, ",");
	/* Leave room for the anchor and two disjoint victim-sized intervals. */
	if (arg || !bytes_arg || !sweeps_arg ||
	    kstrtoul(bytes_arg, 10, &bytes) ||
	    kstrtouint(sweeps_arg, 10, &sweeps) ||
	    !bytes || bytes > ((PAGE_SIZE / OH_GRANULE - 1) / 2) * OH_GRANULE ||
	    !sweeps || sweeps > 100) {
		pr_err("OBJECT_REUSE_EVAL invalid argument; use bytes,sweeps "
		       "(bytes=1..%lu sweeps=1..100)\n",
		       ((PAGE_SIZE / OH_GRANULE - 1) / 2) * OH_GRANULE);
		return 1;
	}
	oh_bytes = bytes;
	oh_sweeps = sweeps;
	oh_enabled = true;
	return 1;
}
__setup("object_reuse_eval=", oh_setup);

static int __init oh_init(void)
{
	struct oh_counts c = {};
	unsigned int sweep, completed = 0;
	u64 expected_mte, expected_translation;
	int ret = 0;

	if (!oh_enabled)
		return 0;
	/* Each epoch: N^2 stale pairs, plus N pairs after hole exhaustion. */
	expected_mte = (u64)oh_sweeps * OH_EPOCHS *
		(OH_TAGS * OH_TAGS + OH_TAGS) * oh_points();
	/* N pairs after each release, plus N while the next alias is active. */
	expected_translation = (u64)oh_sweeps *
		(2 * OH_EPOCHS - 1) * OH_TAGS * oh_points();
	pr_info("OBJECT_REUSE_EVAL bytes=%lu granules=%lu probe_points=%u "
		"sweeps=%u epochs=%u tags=0..13 rng=kernel\n",
		oh_bytes, DIV_ROUND_UP(oh_bytes, OH_GRANULE), oh_points(),
		oh_sweeps, OH_EPOCHS);
	for (sweep = 0; sweep < oh_sweeps; sweep++) {
		ret = oh_case(&c);
		if (ret)
			break;
		completed++;
		cond_resched();
	}
	pr_info("OBJECT_REUSE_EVAL completed_sweeps=%u/%u tag_cycles=%llu "
		"exhaustion_controls=%llu alias_switch_controls=%llu\n",
		completed, oh_sweeps, c.tag_cycles, c.exhaustion_controls,
		c.alias_switch_controls);
	pr_info("OBJECT_REUSE_EVAL stale_probes=%llu mte_faults=%llu/%llu "
		"translation_faults=%llu/%llu escaped=%llu\n",
		c.stale_probes, c.mte_faults, expected_mte,
		c.translation_faults, expected_translation, c.escaped);
	pr_info("OBJECT_REUSE_EVAL setup_failures=%llu policy_failures=%llu "
		"unexpected=%llu\n", c.setup_failures, c.policy_failures, c.unexpected);
	if (ret || completed != oh_sweeps ||
	    c.tag_cycles != (u64)oh_sweeps * OH_EPOCHS * OH_TAGS ||
	    c.exhaustion_controls != (u64)oh_sweeps * OH_EPOCHS ||
	    c.alias_switch_controls != (u64)oh_sweeps * (OH_EPOCHS - 1) ||
	    c.stale_probes != expected_mte + expected_translation ||
	    c.mte_faults != expected_mte || c.translation_faults != expected_translation ||
	    c.escaped || c.setup_failures || c.policy_failures || c.unexpected) {
		pr_err("OBJECT_REUSE_EVAL FAIL error=%d\n", ret);
		return ret ? ret : -EIO;
	}
	pr_info("OBJECT_REUSE_EVAL PASS: object history, stale blocking, exhaustion, "
		"and history reset after an alias switch\n");
	return 0;
}
late_initcall(oh_init);
