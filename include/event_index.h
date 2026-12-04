#ifndef EVENT_INDEX_H
#define EVENT_INDEX_H

#include <stddef.h>
#include <stdbool.h>

typedef struct EventIndex EventIndex;
typedef void (*EventIndexCallback)(
    const char *key, const size_t *event_ids, 
    size_t count, void *context
);

EventIndex *event_index_create(size_t initial_bucket_count);
bool event_index_add(EventIndex *index, const char *key, size_t event_id);
bool event_index_get(
    const EventIndex *index, const char *key,
    const size_t **out_ids, size_t *out_count
);
size_t event_index_key_count(const EventIndex *index);
void event_index_foreach(const EventIndex *index, EventIndexCallback callback, void *context);
void event_index_destroy(EventIndex *index);

#endif

