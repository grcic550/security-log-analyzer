#include <stdio.h>
#include <assert.h>

#include "event_index.h"

typedef struct {
    size_t visited_keys;
    size_t total_ids;
} ForEachState;

static void count_index_entries(
    const char *key, const size_t *event_ids,
    size_t count, void *context
){

    ForEachState *stats = context;

    assert(key != NULL);
    assert(event_ids != NULL);
    stats->visited_keys++;
    stats->total_ids += count;
}

static void test_event_index_basic(void){

    EventIndex *index = event_index_create(8);
    assert(index != NULL);

    for (size_t i = 1; i <= 10; i++){
        assert(event_index_add(
            index, "root", i
        ));
    }

    assert(event_index_add(
        index, "admin", 15
    ));

    assert(event_index_add(
        index, "admin", 16
    ));

    const size_t *ids = NULL;
    size_t count = 0;

    assert(event_index_key_count(index) == 2);
    assert(event_index_get(
        index, "root", &ids, &count  
    ));

    assert(ids != NULL);
    assert(count == 10);

    for (size_t i = 0; i < count; i++){
        assert(ids[i] == i + 1);
    }

    assert(event_index_get(
        index, "admin", &ids, &count
    ));

    assert(ids != NULL);
    assert(count == 2);
    assert(ids[0] == 15);
    assert(ids[1] == 16);

    assert(!event_index_get(
        index, "missing", &ids, &count
    ));

    assert(ids == NULL);
    assert(count == 0);

    assert(!event_index_add(
        index, "", 99
    ));

    assert(event_index_key_count(NULL) == 0);
    event_index_destroy(NULL);

    event_index_destroy(index);
}

static void test_event_index_resize_and_foreach(void){

    EventIndex *index = event_index_create(4);
    assert(index != NULL);

    for (size_t i = 0; i < 40; i++){
        char user[16];

        snprintf(user, sizeof(user), "user_%zu", i);
        assert(event_index_add(index, user, i * 2 + 1));
        assert(event_index_add(index, user, i * 2 + 2));
    }

    assert(event_index_key_count(index) == 40);

    const size_t *ids = NULL;
    size_t count = 0;

    for (size_t i = 0; i < 40; i++){
        char user[16];

        snprintf(user, sizeof(user), "user_%zu", i);
        assert(event_index_get(index, user, &ids, &count));
        assert(count == 2);
        assert(ids[0] == i * 2 + 1);
        assert(ids[1] == i * 2 + 2);
    }

    ForEachState stats = {0};
    event_index_foreach(index, count_index_entries, &stats);
    assert(stats.visited_keys == 40);
    assert(stats.total_ids == 80);

    event_index_destroy(index);
}

int main(void){

    test_event_index_basic();
    test_event_index_resize_and_foreach();

    printf("All tests pass!!\n\n");
    return 0;
}