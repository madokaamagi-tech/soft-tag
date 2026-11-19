#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define GRANULE_COUNT	16
#define TAG_COUNT	16

struct tag_history {
	uint16_t history[GRANULE_COUNT];
};

static int issue_tag(struct tag_history *state, unsigned int first, unsigned int count)
{
	uint16_t used = 0;
	unsigned int i;
	unsigned int tag;

	if (count == 0 || first >= GRANULE_COUNT || count > GRANULE_COUNT - first)
		return -1;

	for (i = first; i < first + count; i++)
		used |= state->history[i];

	for (tag = 1; tag < TAG_COUNT; tag++) {
		if ((used & (uint16_t)(1u << tag)) == 0) {
			for (i = first; i < first + count; i++)
				state->history[i] |= (uint16_t)(1u << tag);

			return (int)tag;
		}
	}
	return -1;
}

static void require(int condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(EXIT_FAILURE);
    }

    printf("PASS: %s\n", message);
}

int main(void)
{
	struct tag_history state = {0};
	int first_tag;
	int second_tag;
	int tag;
	unsigned int i;

	first_tag = issue_tag(&state, 0, 2);
	require(first_tag == 1, "first allocation receives tag 1");

	second_tag = issue_tag(&state, 1, 2);
	require(second_tag == 2, "overlapping allocation receives a different tag");

	for (i = 0; i < 14; i++) {
		tag = issue_tag(&state, 0, 1);
		require(tag > 0, "unused tag is available");
	}

	tag = issue_tag(&state, 0, 1);
	require(tag == -1, "exhausted granule is not reused");

	puts("All tag-history checks passed.");
	return EXIT_SUCCESS;
}
