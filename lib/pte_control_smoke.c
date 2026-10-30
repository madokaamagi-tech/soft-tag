#include <linux/err.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kasan-enabled.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include <asm/memory.h>
#include <asm/mte-kasan.h>
#include <asm/pgtable.h>
#include <asm/set_memory.h>

#define MP_MAX_PAGES  8
#define MP_MAX_BYTES  (MP_MAX_PAGES * PAGE_SIZE)
#define LIVE_TAGS     14
#define FREED_TAG     14

struct mp_object {
	struct page *pages[MP_MAX_PAGES];
	void *raw[2];
	u8 *ptr[2];
	u8 saved_tags[MP_MAX_BYTES / MTE_GRANULE_SIZE];
	size_t size;
	size_t tagged_bytes;
	size_t mapped_bytes;
	unsigned int npages;
	unsigned int active_alias;
	unsigned int used_alias_mask;
	u8 tag;
	bool tags_saved;
	bool live;
};

static bool enabled;
static unsigned long test_size, test_offset;
static unsigned int test_alias, test_mode;

static void tag_range(void *addr, size_t bytes, u8 tag)
{
	mte_set_mem_tag_range(addr, bytes, 0xf0 | tag, false);
	asm volatile("dsb ish" ::: "memory");
}

static int mp_set_valid(struct mp_object *o, unsigned int alias, bool valid)
{
	if (alias > 1 || !o->raw[alias])
		return -EINVAL;

	return set_memory_valid((unsigned long)__tag_reset(o->raw[alias]), o->npages, valid);
}

static void mp_destroy(struct mp_object *o)
{
	unsigned int a, i;
	size_t off;
	int ret;

	if (!o)
		return;

	for (a = 0; a < 2; a++) {
		if (!o->raw[a])
			continue;
		ret = mp_set_valid(o, a, true);
		if (ret)
			panic("mp: mapping restore failed: %d", ret);
	}

	if (o->tags_saved) {
		for (off = 0; off < o->mapped_bytes; off += MTE_GRANULE_SIZE) {
			mte_set_mem_tag_range((u8 *)o->raw[0] + off, MTE_GRANULE_SIZE,
						o->saved_tags[off / MTE_GRANULE_SIZE], false);
		}
		asm volatile("dsb ish" ::: "memory");
	}
	
	for (a = 0; a < 2; a++)
		if (o->raw[a])
			vunmap(o->raw[a]);

	for (i = 0; i < o->npages; i++)
		if (o->pages[i])
			__free_page(o->pages[i]);

	kfree(o);
}

static void mp_activate(struct mp_object *o, u8 tag)
{
	tag_range(o->raw[0], o->mapped_bytes, FREED_TAG);
	tag_range(o->raw[0], o->tagged_bytes, tag);

	o->tag = tag;
	o->ptr[0] = (u8 *)__tag_set(o->raw[0], 0xf0 | tag);
	o->ptr[1] = (u8 *)__tag_set(o->raw[1], 0xf0 | tag);
	o->live = true;
}

static struct mp_object *mp_alloc(size_t size)
{
	struct mp_object *o;
	unsigned int i, a;
	size_t off;
	int ret = -ENOMEM;

	if (!size || size > MP_MAX_BYTES)
		return ERR_PTR(-EINVAL);
	if (!kasan_hw_tags_enabled())
		return ERR_PTR(-ENODEV);

	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return ERR_PTR(-ENOMEM);
	o->size = size;
	o->npages = DIV_ROUND_UP(size, PAGE_SIZE);
	o->mapped_bytes = (size_t)o->npages * PAGE_SIZE;
	o->tagged_bytes = ALIGN(size, MTE_GRANULE_SIZE);

	for (i = 0; i < o->npages; i++) {
		o->pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!o->pages[i])
			goto fail;
	}

	for (a = 0; a < 2; a++) {
		o->raw[a] = vmap(o->pages, o->npages, VM_MAP, pgprot_tagged(PAGE_KERNEL));
		if (!o->raw[a])
			goto fail;

		for (i = 0; i < o->npages; i++) {
			void *va = (u8 *)o->raw[a] + i * PAGE_SIZE;

			if (vmalloc_to_page(va) != o->pages[i]) {
				ret = -EINVAL;
				goto fail;
			}
		}
	}

	if (o->raw[0] == o->raw[1]) {
		ret = -EINVAL;
		goto fail;
	}

	for (off = 0; off < o->mapped_bytes; off += MTE_GRANULE_SIZE)
		o->saved_tags[off / MTE_GRANULE_SIZE] = mte_get_mem_tag((u8 *)o->raw[0] + off);

	o->tags_saved = true;
	mp_activate(o, get_random_u32_below(LIVE_TAGS));
	return o;

fail:
	mp_destroy(o);
	return ERR_PTR(ret);
}

static int mp_free(struct mp_object *o)
{
	if (!o || !o->live)
		return -EINVAL;

	tag_range(o->raw[0], o->mapped_bytes, FREED_TAG);
	o->live = false;
	return 0;
}

static int mp_reuse(struct mp_object *o)
{
	if (!o || o->live)
		return -EINVAL;

	mp_activate(o, get_random_u32_below(LIVE_TAGS));
	return 0;
}

static int mp_check(struct mp_object *o)
{
	size_t off;

	for (off = 0; off < o->size; off++) {
		u8 value = (u8)(off ^ (off >> 8));

		WRITE_ONCE(o->ptr[0][off], value);
		if (READ_ONCE(o->ptr[1][off]) != value)
			goto bad;

		WRITE_ONCE(o->ptr[1][off], (u8)~value);
		if (READ_ONCE(o->ptr[0][off]) != (u8)~value)
			goto bad;
	}

	pr_info("mp: all %zu bytes verified through A/B\n", o->size);
	return 0;

bad:
	pr_err("mp: alias data mismatch at offset=%zu\n", off);
	return -EIO;
}

static void mp_activate_at(struct mp_object *o, unsigned int alias, u8 tag)
{
	tag_range(o->raw[alias], o->mapped_bytes, FREED_TAG);
	tag_range(o->raw[alias], o->tagged_bytes, tag);

	o->tag = tag;
	o->ptr[alias] = (u8 *)__tag_set(o->raw[alias], 0xf0 | tag);
	o->active_alias = alias;
	o->live = true;
}

static struct mp_object *mp_gen_alloc(size_t size, unsigned int initial_alias)
{
	struct mp_object *o;
	int ret;

	if (initial_alias > 1)
		return ERR_PTR(-EINVAL);

	o = mp_alloc(size);
	if (IS_ERR(o))
		return o;

	ret = mp_set_valid(o, 1 - initial_alias, false);
	if (ret) {
		mp_destroy(o);
		return ERR_PTR(ret);
	}
	o->active_alias = initial_alias;
	o->used_alias_mask = 1U << initial_alias;
	return o;
}

static int mp_gen_free(struct mp_object *o)
{
	unsigned int alias;
	int ret;

	if (!o || !o->live || !o->used_alias_mask)
		return -EINVAL;

	alias = o->active_alias;

	tag_range(o->raw[alias], o->mapped_bytes, FREED_TAG);

	ret = mp_set_valid(o, alias, false);
	if (ret)
		return ret;
	
	o->live = false;
	return 0;
}

static int mp_gen_reuse(struct mp_object *o)
{
	unsigned int next;
	int ret;
	
	if (!o || o->live || !o->used_alias_mask)
		return -EINVAL;

	next = 1 - o->active_alias;

	if (o->used_alias_mask & (1U << next))
		return -ENOSPC;

	ret = mp_set_valid(o, next, true);
	if (ret)
		return ret;

	mp_activate_at(o, next, get_random_u32_below(LIVE_TAGS));
	o->used_alias_mask |= 1U << next;
	return 0;
}

static int mp_gen_check(struct mp_object *o)
{
	u8 *p;
	size_t off;

	if (!o->live)
		return -EINVAL;

	p = o->ptr[o->active_alias];

	for (off = 0; off < o->size; off++) {
		u8 value = (u8)(off ^ (off >> 8));

		WRITE_ONCE(p[off], value);
		if (READ_ONCE(p[off]) != value) {
			pr_err("gen: readback failed at offset=%zu\n", off);
			return -EIO;
		}
	}

	pr_info("gen: alias=%c all %zu bytes verified\n", 'A' + o->active_alias, o->size);
	return 0;
}

static int __init mp_gen_test(void)
{
	struct mp_object *o;
	unsigned int old_alias;
	u8 *stale, *fresh;
	u8 old_tag;
	int ret;

	o = mp_gen_alloc(test_size, test_alias);
	if (IS_ERR(o))
		return PTR_ERR(o);

	ret = mp_gen_check(o);
	if (ret)
		goto out;

	old_alias = o->active_alias;
	old_tag = o->tag;

	stale = o->ptr[old_alias] + test_offset;

	pr_info("gen: initial alias=%c tag=%u stale=%px\n", 'A' + old_alias, old_tag, stale);

	ret = mp_gen_free(o);
	if (ret)
		goto out;

	pr_info("gen: freed; both alias ranges invalid\n");

	if (test_mode == 10) {
		pr_info("gen: stale access after free; expect translation fault\n");
		WRITE_ONCE(*stale, 99);
		pr_err("gen: ERROR: access after free returned\n");
		ret = -EIO;
		goto out;
	}

	ret = mp_gen_reuse(o);
	if (ret)
		goto out;

	mp_activate_at(o, o->active_alias, old_tag);

	fresh = o->ptr[o->active_alias] + test_offset;

	if (o->active_alias == old_alias || 
			(unsigned long)__tag_reset(fresh) == (unsigned long)__tag_reset(stale)) {
		pr_err("gen: replacement did not switch virtual aliases\n");
		ret = -EINVAL;
		goto out;
	}

	if (o->tag != old_tag || (mte_get_mem_tag(fresh) & 0xf) != old_tag) {
		pr_err("gen: same-tag control setup failed\n");
		ret = -EIO;
		goto out;
	}

	ret = mp_gen_check(o);
	if (ret)
		goto out;

	pr_info("gen: same backing reused through alias=%c\n",
		'A' + o->active_alias);
	pr_info("gen: old_tag=%u new_tag=%u old=%px new=%px\n",
		old_tag, o->tag, stale, fresh);

	if (test_mode == 8) {
		pr_info("gen: replacement control passed\n");
		ret = 0;
		goto out;
	}

	pr_info("gen: stale access after reuse; expect translation fault\n");
	WRITE_ONCE(*stale, 99);

	pr_err("gen: ERROR: stale pointer accessed replacement\n");
	ret = -EIO;

out:
	mp_destroy(o);
	return ret;
}

/*
 * 0: valid access
 * 1: wrong MTE tag
 * 2: access after logical free
 * 3: invalid PTE range, matching MTE tag
 * 4: invalid PTE range, mismatching MTE tag
 * 5: reuse with different tag -- deterministic control
 * 6: reuse with same tag      -- collision control
 * 7: reuse with normal random tag
 * 8: generation reuse	       -- verify replacement access
 * 9: generation reuse         -- probe stale pointer with matching MTE tag
 * 10: generation free         -- probe stale pointer before reuse
 */
static int __init multipage_setup(char *arg)
{
	unsigned long size, off;
	unsigned int alias, mode;
	char extra;

	if (sscanf(arg, "%lu,%u,%lu,%u%c",
			&size, &alias, &off, &mode, &extra) != 4)
		return 0;
	if (!size || size > MP_MAX_BYTES || alias > 1 || off >= size || mode > 10)
		return 0;

	test_size = size;
	test_alias = alias;
	test_offset = off;
	test_mode = mode;
	enabled = true;
	return 1;
}
__setup("pte_control_smoke=", multipage_setup);

static int __init multipage_init(void)
{
	struct mp_object *o;
	u8 *probe;
	u8 old_tag;
	bool expect_fault = false;
	int ret;

	if (!enabled)
		return 0;

	if (test_mode >= 8)
		return mp_gen_test();

	o = mp_alloc(test_size);
	if (IS_ERR(o))
		return PTR_ERR(o);

	pr_info("mp: size=%zu pages=%u tagged=%zu tag=%u A=%px B=%px\n",
			o->size, o->npages, o->tagged_bytes, o->tag, o->ptr[0], o->ptr[1]);
	ret = mp_check(o);
	if (ret)
		goto out;

	probe = o->ptr[test_alias] + test_offset;
	old_tag = o->tag;

	if (test_mode >= 5) {
		ret = mp_free(o);
		if (ret)
			goto out;
		ret = mp_reuse(o);
		if (ret)
			goto out;

		if (test_mode == 5) 
			mp_activate(o, (old_tag + 1) % LIVE_TAGS);
		else if (test_mode == 6)
			mp_activate(o, old_tag);

		if ((unsigned long)__tag_reset(probe) != 
				(unsigned long)__tag_reset(o->ptr[test_alias] + test_offset)) {
			ret = -EINVAL;
			goto out;
		}

		ret = mp_check(o);
		if (ret)
			goto out;
		
		expect_fault = old_tag != o->tag;
		pr_info("mp: reused backing; old_tag=%u new_tag=%u\n", old_tag, o->tag);
	} else if (test_mode == 2) {
		ret = mp_free(o);
		if (ret)
			goto out;
		expect_fault = true;
	} else if (test_mode == 1 || test_mode == 4) {
		u8 wrong = (o->tag + 1) % LIVE_TAGS;

		probe = (u8 *)__tag_set(probe, 0xf0 | wrong);
		expect_fault = true;
	}

	if (test_mode == 3 || test_mode == 4) {
		ret = mp_set_valid(o, test_alias, false);
		if (ret)
			goto out;
		WRITE_ONCE(o->ptr[1 - test_alias][test_offset], 55);
		if (READ_ONCE(o->ptr[1 - test_alias][test_offset]) != 55) {
			ret = -EIO;
			goto out;
		}

		pr_info("mp: invalidated %u PTEs; other alias still works\n", o->npages);
		expect_fault = true;
	}

	pr_info("mp: mode=%u alias=%c offset=%lu probe=%px expect=%s\n",
			test_mode, 'A' + test_alias, test_offset, probe, expect_fault ? "fault" : "access");

	WRITE_ONCE(*probe, 99);

	if (expect_fault) {
		pr_err("mp: ERROR: expected fault did not stop access\n");
		ret = -EIO;
		goto out;
	}

	if (READ_ONCE(o->ptr[1 - test_alias][test_offset]) != 99) {
		ret = -EIO;
		goto out;
	}

	pr_info("mp: probe succeeded as expected\n");
	if (test_mode >= 5)
		pr_info("mp: same-tag reuse allowed the stale store\n");
	ret = 0;

out:
	mp_destroy(o);
	return ret;
}
late_initcall(multipage_init);
