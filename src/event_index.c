#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "event_index.h"
#include "siphash.h"

typedef struct IndexNode{
    char *key;
    size_t *event_ids;
    size_t count;
    size_t capacity;
    struct IndexNode *next;
} IndexNode;

struct EventIndex {
    IndexNode **buckets;
    size_t bucket_count;
    size_t key_count;

    SipHashKey hash_key;
};

static size_t hash_key(
    const char *key, size_t bucket_count, SipHashKey secret_key
){
    
    if (key == NULL){
        return 0;
    }

    return (size_t)(siphash24_str(key, secret_key) % bucket_count);
}

static bool append_event_id(
    IndexNode *node, size_t event_id
){
    if (node == NULL){
        return false;
    }

    if (node->count >= node->capacity){

        if (node->capacity > SIZE_MAX / 2){
            return false;
        }

        size_t new_capacity = node->capacity == 0 ? 8 : node->capacity * 2;

        if (new_capacity > SIZE_MAX / sizeof(size_t)){
            return false;
        }

        size_t *temp = realloc(node->event_ids, new_capacity * sizeof(*temp));

        if (temp == NULL){
            return false;
        }

        node->event_ids = temp;
        node->capacity = new_capacity;
    }

    node->event_ids[node->count++] = event_id;

    return true;
}

static IndexNode *create_index_node(const char *key, size_t event_id){

    IndexNode *node = malloc(sizeof(*node));

    if(node == NULL){
        return NULL;
    }

    node->key = malloc(strlen(key) + 1);

    if (node->key == NULL){
        free(node);
        return NULL;
    }

    strcpy(node->key, key);

    node->event_ids = malloc(4 * sizeof(*node->event_ids));

    if(node->event_ids == NULL){
        free(node->key);
        free(node);
        return NULL;
    }

    node->event_ids[0] = event_id;
    node->count = 1;
    node->capacity = 4;
    node->next = NULL;

    return node;
}

static bool event_index_resize(EventIndex *index){

    if (index->bucket_count > SIZE_MAX / 2){
        return false;
    }

    size_t new_bucket_count = index->bucket_count * 2;

    if (new_bucket_count > SIZE_MAX / sizeof(*index->buckets)){
        return false;
    }

    IndexNode **new_buckets = calloc(new_bucket_count, sizeof(*new_buckets));

    if (new_buckets == NULL){
        return false;
    }

    for (size_t i = 0; i < index->bucket_count; i++){

        IndexNode *current = index->buckets[i];

        while (current != NULL){
            IndexNode *next = current->next;

            size_t new_index = hash_key(current->key, new_bucket_count, index->hash_key);

            current->next = new_buckets[new_index];
            new_buckets[new_index] = current;

            current = next;
        }
    }

    free(index->buckets);
    index->buckets = new_buckets;
    index->bucket_count = new_bucket_count;

    return true;
}

EventIndex *event_index_create(size_t initial_bucket_count){

    if (initial_bucket_count == 0 || initial_bucket_count > SIZE_MAX / sizeof(IndexNode *)){
        return NULL;
    }

    SipHashKey key = {0};

    if (!siphash_random_key(&key)){
        return NULL;
    }

    EventIndex *index = malloc(sizeof(*index));

    if(index == NULL){
        return NULL;
    }

    index->buckets = calloc(initial_bucket_count, sizeof(*index->buckets));

    if (index->buckets == NULL){
        free(index);
        return NULL;
    }

    index->bucket_count = initial_bucket_count;
    index->key_count = 0;
    index->hash_key = key;

    return index;
}

bool event_index_add(EventIndex *index, const char *key, size_t event_id){

    if(index == NULL || key == NULL || key[0] == '\0' || event_id == 0){
        return false;
    }

    size_t hash_index = hash_key(key, index->bucket_count, index->hash_key);

    IndexNode *current = index->buckets[hash_index];

    while(current != NULL){
        if (strcmp(current->key, key) == 0){
            return append_event_id(current, event_id);
        }

        current = current->next;
    }

    if ((double)(index->key_count + 1) / (double)index->bucket_count >= 0.75){
        if(!event_index_resize(index)){
            return false;
        }
    }

    size_t bucket = hash_key(key, index->bucket_count, index->hash_key);


    IndexNode *node = create_index_node(key, event_id);
    if(node == NULL){
        return false;
    }

    node->next = index->buckets[bucket];
    index->buckets[bucket] = node;
    index->key_count++;

    return true;
}

bool event_index_get(
    const EventIndex *index, const char *key,
    const size_t **out_ids, size_t *out_count
){

    if (index == NULL || key == NULL || out_ids == NULL || out_count == NULL ||
        key[0] == '\0'
    ){
        return false;
    }

    size_t hash_index = hash_key(key, index->bucket_count, index->hash_key);

    IndexNode *current = index->buckets[hash_index];

    while(current != NULL){

        if(strcmp(current->key, key) == 0){
            *out_ids = current->event_ids;
            *out_count = current->count;

            return true;
        }

        current = current->next;
    }

    *out_ids = NULL;
    *out_count = 0;

    return false;
}

size_t event_index_key_count(const EventIndex *index){

    if (index == NULL){
        return 0;
    }

    return index->key_count;
}

void event_index_foreach(const EventIndex *index, EventIndexCallback callback, void *context){

    if (index == NULL || callback == NULL){
        return;
    }

    for (size_t i = 0; i < index->bucket_count; i++){
        IndexNode *current = index->buckets[i];

        while(current != NULL){

            callback(current->key, current->event_ids, current->count, context);
            current = current->next;
        }
    }
}

void event_index_destroy(EventIndex *index){

    if(index == NULL){
        return;
    }

    for (size_t i = 0; i < index->bucket_count; i++){
        IndexNode *current = index->buckets[i];

        while(current != NULL){
            IndexNode *next = current->next;

            free(current->key);
            free(current->event_ids);
            free(current);

            current = next;
        }
    }

    free(index->buckets);
    free(index);
}
