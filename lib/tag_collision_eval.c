#include <linux/errno.h>
#include <linux/init.h>
#include <linux/irqflags.h>
#include <linux/kasan-enabled.h>
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/vmalloc.h>

#include <asm/asm-extable.h>
#include <asm/esr.h>
#include <asm/memory.h>
#include <asm/mte-kasan.h>
#include <asm/pgtable.h>
#include <asm/set_memory.h>

#define ALIASES		16
#define LIVE_TAGS	14
#define FREED_TAG	14

enum outcome {
	ACCESS_OK, MTE_FAULT, TRANSLATION_FAULT, OTHER_FAULT
};

struct arena {
	struct page *page;
	void *raw[ALIASES];
	int active;
	u8 saved_tag;
	bool tag_saved;
};

struct counters {
	unsigned long long pairs;
	unsigned long long object_matches;
	unsigned long long page_matches;
	unsigned long long both_matches;
	unsigned long long succeeded;
	unsigned long long mte;
	unsigned long long translation;
	unsigned long long setup;
	unsigned long long unexpected;
};

static bool enabled;
static unsigned int trials, mode;
static unsigned long long seed;

/* SplitMix64, using the high 32 bits of each output. */
static u32 next_u32(u64 *state)
{
	u64 z = (*state += 0x9e3779b97f4a7c15ULL);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return (z ^ (z >> 31)) >> 32;
}

/* Rejection sampling avoids modulo bias. */
static u32 below(u64 *state, u32 n)
{
	u32 x, threshold = (u32)(-n) % n;

	do {
		x = next_u32(state);
	} while (x < threshold);
	return x % n;
}

static u8 *pointer(struct arena *a, unsigned int alias, u8 tag)
{
	return (u8 *)__tag_set(a->raw[alias], 0xf0 | tag);
}

static enum outcome probe_store(u8 *p, u8 value, unsigned long *syndrome)
{
	unsigned long flags, esr;
	long error;

	preempt_disable();
	local_irq_save(flags);
	asm volatile(
		"mov %0, xzr\n"
		"mov %1, xzr\n"
		"1: strb %w3, [%2]\n"
		"2:\n"
		_ASM_EXTABLE_TAG_EVAL(1b, 2b, %0, %1)
		: "=&r" (error), "=&r" (esr)
		: "r" (p), "r" ((unsigned int)value)
		: "memory");
	local_irq_restore(flags);
	preempt_enable();

	*syndrome = esr;
	if (!error)
		 return esr ? OTHER_FAULT : ACCESS_OK;

	if (error != -EFAULT ||
	    ESR_ELx_EC(esr) != ESR_ELx_EC_DABT_CUR ||
	    !(esr & ESR_ELx_WNR))
		 return OTHER_FAULT;

	if ((esr & ESR_ELx_FSC) == ESR_ELx_FSC_MTE)
		 return MTE_FAULT;

	if ((esr & ESR_ELx_FSC) == ESR_ELx_FSC_FAULT_L(3))
		 return TRANSLATION_FAULT;

	return OTHER_FAULT;
}

static int expect_store(u8 *p, u8 value, enum outcome expected)
{
	unsigned long esr;
	enum outcome got = probe_store(p, value, &esr);

	if (got == expected)
		return 0;

	pr_err("TAG_EVAL: control expected=%d got=%d ESR=%#lx\n",
			expected, got, esr);
	return -EIO;
}

static int valid(struct arena *a, unsigned int alias, bool enable)
{
	return set_memory_valid((unsigned long)__tag_reset(a->raw[alias]), 1, enable);
}

static int select_alias(struct arena *a, int next)
{
	int ret;

	if (a->active == next)
		return 0;

	if (a->active >= 0) {
		ret = valid(a, a->active, false);
		if (ret)
			return ret;
		a->active = -1;
	}

	if (next >= 0) {
		ret = valid(a, next, true);
		if (ret)
			return ret;
		a->active = next;
	}

	return 0;
}

static int tag_active(struct arena *a, u8 tag)
{
	void *raw = a->raw[a->active];

	mte_set_mem_tag_range(raw, MTE_GRANULE_SIZE, 0xf0 | tag, false);
	asm volatile("dsb ish" ::: "memory");

	return (mte_get_mem_tag(raw) & 0xf) == tag ? 0 : -EIO;
}

static int arena_create(struct arena *a)
{
	unsigned int i;
	int ret;

	a->page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!a->page)
		return -ENOMEM;

	for (i = 0; i < ALIASES; i++) {
		a->raw[i] = vmap(&a->page, 1, VM_MAP, pgprot_tagged(PAGE_KERNEL));
		if (!a->raw[i])
			return -ENOMEM;

		if (vmalloc_to_page(a->raw[i]) != a->page)
			return -EINVAL;
	}

	a->saved_tag = mte_get_mem_tag(a->raw[0]);
	a->tag_saved = true;

	for (i = 0; i < ALIASES; i++) {
		ret = valid(a, i, false);
		if (ret)
			return ret;
	}

	return 0;
}

static void arena_destroy(struct arena *a)
{
	unsigned int i;
	int ret;

	for (i = 0; i < ALIASES; i++) {
		if (!a->raw[i])
			continue;

		ret = valid(a, i, true);
		if (ret)
			panic("TAG_EVAL: restore alias=%u failed: %d", i, ret);
	}

	if (a->tag_saved) {
		mte_set_mem_tag_range(a->raw[0], MTE_GRANULE_SIZE, a->saved_tag, false);
		asm volatile("dsb ish" ::: "memory");
	}

	for (i = 0; i < ALIASES; i++)
		if (a->raw[i])
			vunmap(a->raw[i]);
	if (a->page)
		__free_page(a->page);
}

static int preflight(struct arena *a)
{
	if (select_alias(a, 0) || tag_active(a, 0) ||
	    expect_store(pointer(a, 0, 0), 1, ACCESS_OK) ||
	    expect_store(pointer(a, 0, 1), 2, MTE_FAULT) ||
	    expect_store(pointer(a, 0, 2), 2, MTE_FAULT) ||
	    tag_active(a, 13) ||
	    expect_store(pointer(a, 0, 13), 1, ACCESS_OK) ||
	    expect_store(pointer(a, 0, 0), 2, MTE_FAULT) ||
	    select_alias(a, 1) || tag_active(a, 0) ||
	    expect_store(pointer(a, 0, 0), 2, TRANSLATION_FAULT) ||
	    expect_store(pointer(a, 1, 0), 1, ACCESS_OK) ||
	    expect_store(pointer(a, 1, 1), 2, MTE_FAULT))
		return -EIO;

	pr_info("TAG_EVAL: preflight PASS\n");
	return 0;
}

static int evaluate(struct arena *a, bool combined)
{
	const char *name = combined ? "COMBINED" : "OBJECT_ONLY";
	struct counters c = {};
	u64 rng = seed, rate;
	unsigned int i;

	pr_info("%s trials=%u seed=%llu object_tags=0..13 aliases=%u\n",
			name, trials, seed, combined ? ALIASES : 1);

	for (i = 0; i < trials; i++) {
		u8 old_tag = below(&rng, LIVE_TAGS);
		u8 new_tag = below(&rng, LIVE_TAGS);
		unsigned int old_alias = below(&rng, ALIASES);
		unsigned int new_alias = below(&rng, ALIASES);
		unsigned long esr;
		enum outcome expected, got;
		u8 *stale, *fresh;

		if (!combined)
			old_alias = new_alias = 0;

		stale = pointer(a, old_alias, old_tag);
		fresh = pointer(a, new_alias, new_tag);

		if (select_alias(a, old_alias) ||
		    tag_active(a, old_tag) ||
		    expect_store(stale, 0x11, ACCESS_OK) ||
		    tag_active(a, FREED_TAG))
			goto setup_failed;

		if (combined && select_alias(a, -1))
			goto setup_failed;

		if (select_alias(a, new_alias) ||
		    tag_active(a, new_tag) ||
		    expect_store(fresh, 0x5a, ACCESS_OK))
			goto setup_failed;

		c.pairs++;
		c.object_matches += old_tag == new_tag;
		c.page_matches += old_alias == new_alias;
		c.both_matches += old_tag == new_tag && old_alias == new_alias;

		expected = old_alias != new_alias ? TRANSLATION_FAULT :
			old_tag != new_tag ? MTE_FAULT : ACCESS_OK;

		got = probe_store(stale, 0xa5, &esr);

		c.succeeded += got == ACCESS_OK;
		c.mte += got == MTE_FAULT;
		c.translation += got == TRANSLATION_FAULT;

		if (got != expected || READ_ONCE(*fresh) != (got == ACCESS_OK ? 0xa5 : 0x5a)) {
			c.unexpected++;
			pr_err("%s trial=%u old=(%u,%u) new=(%u,%u) "
			       "expected=%d got=%d ESR=%#lx\n",
			       name, i, old_alias, old_tag,
			       new_alias, new_tag, expected, got, esr);
			break;
		}

		if (!(i & 255))
			cond_resched();
		continue;
setup_failed:
		c.setup++;
		pr_err("%s: setup failed at trial=%u\n", name, i);
		break;
	}

	pr_info("%s sampled_pairs=%llu object_matches=%llu "
		 "page_matches=%llu both_matches=%llu\n",
		 name, c.pairs, c.object_matches,
		 c.page_matches, c.both_matches);

	pr_info("%s stale_access_succeeded=%llu mte_faults=%llu "
		"translation_faults=%llu setup_failures=%llu unexpected=%llu\n",
		name, c.succeeded, c.mte, c.translation, c.setup, c.unexpected);

	if (c.setup || c.unexpected || c.pairs != trials) {
		pr_err("%s FAIL: do not use this run as a collision measurement\n", name);
		return -EIO;
	}

	rate = div64_u64(c.succeeded * 1000000ULL, c.pairs);
	pr_info("%s sampled_collision_rate=%llu.%04llu%%\n",
			name, (unsigned long long)(rate / 10000),
			(unsigned long long)(rate % 10000));
	pr_info("%s PASS: all stale accesses validated\n", name);
	return 0;
}

static int __init tag_eval_setup(char *arg)
{
	char extra;

	if (!arg || sscanf(arg, "%u,%llu,%u%c",
		&mode, &seed, &trials, &extra) != 3 ||
		mode > 2 || !trials || trials > 1000000) {
		pr_err("TAG_EVAL: use tag_collision_eval=mode,seed,trials\n");
		return 0;
	}

	enabled = true;
	return 1;
}
__setup("tag_collision_eval=", tag_eval_setup);

static int __init tag_eval_init(void)
{
	struct arena a = { .active = -1 };
	int ret;

	if (!enabled)
		return 0;

	if (!kasan_hw_tags_enabled() ||
	    system_uses_mte_async_or_asymm_mode()) {
		pr_err("TAG_EVAL: requires kasan=on kasan.mode=sync\n");
		return -EINVAL;
	}

	ret = arena_create(&a);
	if (!ret)
		ret = preflight(&a);
	if (!ret && mode != 1)
		ret = evaluate(&a, false);
	if (!ret && mode != 0)
		ret = evaluate(&a, true);

	arena_destroy(&a);

	if (ret)
		pr_err("TAG_EVAL: FAIL: %d\n", ret);
	return ret;
}
late_initcall(tag_eval_init);
