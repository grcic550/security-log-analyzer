#include "entity_graph.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>

static const char *const DEFAULT_STOP_USERNAMES[] = {"root", "admin"};

struct EntityGraph{
    uint32_t ip_count;
    uint32_t user_count;
    uint32_t bip_edge_count;
    uint32_t proj_edge_count;

    const char **ip_names;
    const char **user_names;

    uint32_t *u_row_ptr;
    uint32_t *u_col_idx;
    uint32_t *edge_attempts;
    size_t *first_event_id;

    uint32_t *z_row_ptr;
    uint32_t *z_col_idx;
    double *z_aa_weight;

    uint32_t *proj_row_ptr;
    uint32_t *proj_col_idx;
    double *proj_weight;
};

typedef struct {
    const char *key;
    uint32_t id;
} InternSlot;

typedef struct {
    InternSlot *slots;
    size_t capacity;
    size_t count;

    SipHashKey hash_key;
    const char **names;
    size_t names_cap;
} StringInterner;

typedef struct {
    uint32_t u;
    uint32_t z;
    size_t event_id;
} RawEdge;

typedef struct {
    RawEdge *items;
    size_t count;
    size_t capacity;
} RawEdgeList;

typedef struct {
    StringInterner *ip_interner;
    StringInterner *user_interner;
    RawEdgeList *raw_edges;
    bool failed;
} CollectContext;


static int cmp_raw_edge(const void *a, const void *b){

    const RawEdge *e1 = a;
    const RawEdge *e2 = b;

    if (e1->u < e2->u) return -1;
    if (e1->u > e2->u) return 1;
    if (e1->z < e2->z) return -1;
    if (e1->z > e2->z) return 1;
    if (e1->event_id < e2->event_id) return -1;
    if (e1->event_id > e2->event_id) return 1;

    return 0;
}

static bool raw_edge_list_push(RawEdgeList *list, RawEdge edge){

    if (list->count == list->capacity){

        if (list->capacity > SIZE_MAX / 2){
            return false;
        }

        size_t new_capacity = list->capacity == 0 ? 64 : list->capacity * 2;

        if (new_capacity > SIZE_MAX / sizeof(*list->items)
        ){
            return false;
        }
        RawEdge *new_items = realloc(list->items, new_capacity * sizeof(*list->items));
        if(new_items == NULL){
            return false;
        }

        list->items = new_items;
        list->capacity = new_capacity;
    }

    list->items[list->count++] = edge;
    return true;
}

static void interner_destroy(StringInterner *interner){

    free(interner->slots);
    free(interner->names);

    interner->capacity = 0;
    interner->count = 0;
    interner->names = NULL;
    interner->names_cap = 0;
    interner->slots = NULL;
}

static bool interner_resize_slots(StringInterner *interner){

    if(interner->capacity > SIZE_MAX / 2 ||
        (interner->capacity * 2) > SIZE_MAX / sizeof(InternSlot)
    ){
        return false;
    }

    size_t new_capacity = interner->capacity * 2;

    InternSlot *new_slots = calloc(new_capacity, sizeof(*new_slots));

    if (new_slots == NULL){
        return false;
    }

    for (size_t i = 0; i < interner->capacity; i++){
        if (interner->slots[i].key != NULL){
            uint64_t new_hash = siphash24_str(interner->slots[i].key, interner->hash_key);
            size_t idx = (size_t)new_hash & (new_capacity - 1);

            while (new_slots[idx].key != NULL){
                idx = (idx + 1) & (new_capacity - 1);
            }

            new_slots[idx].key = interner->slots[i].key;
            new_slots[idx].id = interner->slots[i].id;
        }
    }

    free(interner->slots);
    interner->slots = new_slots;
    interner->capacity = new_capacity;

    return true;
}

static bool interner_get_or_insert(
    StringInterner *interner, const char *str,
    uint32_t *out_id
){

    uint64_t hash_result = siphash24_str(str, interner->hash_key);
    size_t idx = (size_t)hash_result & (interner->capacity - 1);

    while (true){

        if(interner->slots[idx].key == NULL){
            break;
        } else if (strcmp(interner->slots[idx].key, str) == 0){
            *out_id = interner->slots[idx].id;
            return true;
        } else {
            idx = (idx + 1) & (interner->capacity - 1);
        }
    }

    if (interner->count == UINT32_MAX - 1){
        return false;
    }

    if(interner->count == interner->names_cap){
        if (interner->names_cap > SIZE_MAX / 2 ||
            (interner->names_cap * 2) > SIZE_MAX / sizeof(*interner->names)
        ){
            return false;
        }

        size_t new_cap = interner->names_cap * 2;
        const char **new_names = realloc(interner->names, new_cap * sizeof(*interner->names));

        if (new_names == NULL){
            return false;
        }

        interner->names = new_names;
        interner->names_cap = new_cap;
    }

    if ((interner->count + 1) * 10 >= interner->capacity * 7){
        if (!interner_resize_slots(interner)){
            return false;
        } else {
            idx = (size_t)hash_result & (interner->capacity - 1);
            while (interner->slots[idx].key != NULL){
                idx = (idx + 1) & (interner->capacity - 1);
            }
        }
    }

    uint32_t id = (uint32_t)interner->count;
    interner->names[id] = str;
    interner->slots[idx].key = str;
    interner->slots[idx].id = id;

    interner->count++;
    *out_id = id;

    return true;
    
}

static bool interner_init(
    StringInterner *interner, size_t initial_cap,
    SipHashKey key
){

    if (interner == NULL || initial_cap == 0 ||
        (initial_cap & (initial_cap - 1)) != 0 ||
        initial_cap > SIZE_MAX / sizeof(*interner->slots)
    ){
        return false;
    }

    memset(interner, 0, sizeof(*interner));

    interner->slots = calloc(initial_cap, sizeof(*interner->slots));

    if(interner->slots == NULL){
        interner_destroy(interner);
        return false;
    }

    interner->names = malloc(initial_cap * sizeof(*interner->names));

    if(interner->names == NULL){
        interner_destroy(interner);
        return false;
    }

    interner->capacity = initial_cap;
    interner->names_cap = initial_cap;
    interner->hash_key = key;

    return true;
}

static void collect_edge_cb(
    const LogEventView *event,
    void *user_data 
){
    CollectContext *ctx = user_data;

    if (ctx->failed){
        return;
    }

    if (event->result != AUTH_FAILURE ||
        event->ip_address == NULL || event->ip_address[0] == '\0' ||
        event->username == NULL || event->username[0] == '\0'
    ){
        return;
    }

    uint32_t u = 0;
    uint32_t z = 0;
    if (!interner_get_or_insert(ctx->ip_interner, event->ip_address, &u) ||
        !interner_get_or_insert(ctx->user_interner, event->username, &z)
    ) {
        ctx->failed = true;
        return;
    }

    RawEdge edge = {
        .u = u,
        .z = z,
        .event_id = event->event_id
    };

    if (!raw_edge_list_push(ctx->raw_edges, edge)){
        ctx->failed = true;
        return;
    }
}

uint32_t entity_graph_ip_count(const EntityGraph *graph){

    if(graph == NULL){
        return 0;
    }

    return graph->ip_count;
}

uint32_t entity_graph_user_count(const EntityGraph *graph){

    if (graph == NULL){
        return 0;
    }

    return graph->user_count;
}

uint32_t entity_graph_bip_edge_count(const EntityGraph *graph){

    if(graph == NULL){
        return 0;
    }

    return graph->bip_edge_count;
}

uint32_t entity_graph_proj_edge_count(const EntityGraph *graph){

    if(graph == NULL){
        return 0;
    }

    return graph->proj_edge_count;
}

const char *entity_graph_ip_name(
    const EntityGraph *graph, uint32_t ip_id
){

    if(graph == NULL || ip_id >= graph->ip_count ||
        graph->ip_names == NULL
    ){
        return NULL;
    }

    return graph->ip_names[ip_id];
}

const char *entity_graph_user_name(
    const EntityGraph *graph,
    uint32_t user_id
){

    if(graph == NULL || user_id >= graph->user_count ||
        graph->user_names == NULL
    ){
        return NULL;
    }

    return graph->user_names[user_id];
}

uint32_t entity_graph_user_degree(
    const EntityGraph *graph,
    uint32_t user_id
){
    if (graph == NULL || graph->z_row_ptr == NULL || 
        user_id >= graph->user_count
    ){
        return 0;
    }

    return (graph->z_row_ptr[user_id + 1] - graph->z_row_ptr[user_id]);
}

double entity_graph_user_aa_weight(
    const EntityGraph *graph,
    uint32_t user_id
){

    if(graph == NULL ||
        graph->z_aa_weight == NULL || 
        user_id >= graph->user_count
    ){
        return 0.0;
    }

    return graph->z_aa_weight[user_id];
}

bool entity_graph_get_row_by_id(
    const EntityGraph *graph, uint32_t ip_id,
    EntityGraphRowView *out_view
){

    if (graph == NULL || out_view == NULL || graph->u_row_ptr == NULL
        || ip_id >= graph->ip_count
    ){
        return false;
    }

    uint32_t start = graph->u_row_ptr[ip_id];
    uint32_t end = graph->u_row_ptr[ip_id + 1];

    uint32_t degree = end - start;

    out_view->degree = degree;

    if (degree == 0){
        out_view->user_ids = NULL;
        out_view->edge_attempts = NULL;
        out_view->first_event_ids = NULL;
    } else {
        out_view->edge_attempts = &graph->edge_attempts[start];
        out_view->first_event_ids = &graph->first_event_id[start];
        out_view->user_ids = &graph->u_col_idx[start];
    }

    return true;
}

bool entity_graph_get_proj_row_by_id(
    const EntityGraph *graph, uint32_t ip_id,
    EntityGraphProjRowView *out_view
){
    if(graph == NULL || graph->proj_row_ptr == NULL ||
        out_view == NULL || ip_id >= graph->ip_count
    ){
        return false;
    }

    uint32_t start = graph->proj_row_ptr[ip_id];
    uint32_t end = graph->proj_row_ptr[ip_id + 1];

    uint32_t degree = end - start;

    out_view->degree = degree;
    if (degree == 0){
        out_view->peer_ids = NULL;
        out_view->weights = NULL;
    } else {
        out_view->peer_ids = &graph->proj_col_idx[start];
        out_view->weights = &graph->proj_weight[start];
    }

    return true;
}

const uint32_t *entity_graph_proj_row_ptr(const EntityGraph *graph){

    if(graph == NULL){
        return NULL;
    }

    return graph->proj_row_ptr;
}

const uint32_t *entity_graph_proj_col_idx(const EntityGraph *graph){

    if (graph == NULL){
        return NULL;
    }

    return graph->proj_col_idx;
}

const double *entity_graph_proj_weight(const EntityGraph *graph){

    if (graph == NULL){
        return NULL;
    }

    return graph->proj_weight;
}

EntityGraphConfig entity_graph_config_default(void){
    EntityGraphConfig default_graph = {
        .max_username_degree = 500,
        .min_aa_weight = 0.50,
        .stop_usernames = DEFAULT_STOP_USERNAMES,
        .stop_username_count = (sizeof(DEFAULT_STOP_USERNAMES) / sizeof(DEFAULT_STOP_USERNAMES[0])),
        .use_deterministic_key = false,  
    };

    return default_graph;
}

static bool is_stop_user(
    const char *username, const EntityGraphConfig *config
){
    for (size_t i = 0;  i < config->stop_username_count; i++){
        if (config->stop_usernames[i] != NULL &&
            strcmp(username, config->stop_usernames[i]) == 0
        ){
            return true;
        }
    }

    return false;
}

typedef struct {
    uint32_t u;
    uint32_t v;
    double w;
} UpperEdge;

typedef struct {
    UpperEdge *items;
    size_t count;
    size_t capacity;
} UpperEdgeList;

static bool upper_edge_list_push(UpperEdgeList *list, UpperEdge edge){

    if(list->count == list->capacity){
        if (list->capacity > SIZE_MAX / 2){
            return false;
        }

        size_t new_capacity = list->capacity == 0 ? 64 : list->capacity * 2;

        if (new_capacity > SIZE_MAX / sizeof(*list->items)){
            return false;
        }

        UpperEdge *new_items = realloc(list->items, new_capacity * sizeof(*list->items));
        if(new_items == NULL){
            return false;
        } 
        list->items = new_items;
        list->capacity = new_capacity;
    }

    list->items[list->count++] = edge;
    return true;
}

static int cmp_u32(const void *a, const void *b){
    uint32_t e1 = *(const uint32_t *)a;
    uint32_t e2 = *(const uint32_t *)b;
    if (e1 < e2) return -1;
    if (e1 > e2) return 1;

    return 0;
}

EntityGraph *entity_graph_build(
    const LogStore *store,
    const EntityGraphConfig *config
){

    if(store == NULL || config == NULL ||
        config->max_username_degree < 2 ||
        !isfinite(config->min_aa_weight) || config->min_aa_weight <= 0.0 ||
        (config->stop_username_count > 0 && config->stop_usernames == NULL)
    ){
        return NULL;
    }

    EntityGraph *graph = NULL;
    EntityGraph *result = NULL;

    uint32_t *z_cursor = NULL;
    double *acc = NULL;
    uint32_t *dirty = NULL;
    uint32_t *proj_deg = NULL;
    uint32_t *proj_cursor = NULL;
    UpperEdgeList upper = {0};

    StringInterner ip_interner = {0};
    StringInterner user_interner = {0};
    RawEdgeList raw_edges = {0};

    graph = calloc(1, sizeof(*graph));
    if (graph == NULL){
        goto cleanup;
    }

    SipHashKey key = {0};
    if (config->use_deterministic_key){
        key = config->deterministic_key;
    } else {
        if (!siphash_random_key(&key)){
            goto cleanup;
        }
    } 

    SipHashKey user_key = key;
    user_key.k1 ^= 1ULL;

    if (!interner_init(&ip_interner, 16, key) ||
        !interner_init(&user_interner, 16, user_key)
    ){
        goto cleanup;
    }

    CollectContext ctx = {
        .raw_edges = &raw_edges,
        .ip_interner = &ip_interner,
        .user_interner = &user_interner
    };
    log_store_foreach(store, collect_edge_cb, &ctx);

    if (ctx.failed){
        goto cleanup;
    }

    if (raw_edges.count == 0){
        graph->u_row_ptr = calloc(1, sizeof(uint32_t));
        if (graph->u_row_ptr == NULL){
            goto cleanup;
        }
        graph->z_row_ptr = calloc(1, sizeof(uint32_t));
        if (graph->z_row_ptr == NULL){
            goto cleanup;
        }
        graph->proj_row_ptr = calloc(1, sizeof(uint32_t));
        if (graph->proj_row_ptr == NULL){
            goto cleanup;
        }

        result = graph;
        graph = NULL;
        goto cleanup;
    }

    graph->ip_count = (uint32_t)ip_interner.count;
    graph->ip_names = ip_interner.names;
    ip_interner.names = NULL;

    graph->user_count = (uint32_t)user_interner.count;
    graph->user_names = user_interner.names;
    user_interner.names = NULL;

    interner_destroy(&ip_interner);
    interner_destroy(&user_interner);

    qsort(raw_edges.items, raw_edges.count, sizeof(RawEdge),
    cmp_raw_edge);

    size_t unique_count = 1;
    for(size_t i = 1; i < raw_edges.count; i++){
        const RawEdge *cur = &raw_edges.items[i];
        const RawEdge *prev = &raw_edges.items[i - 1];
        if (cur->u != prev->u || cur->z != prev->z){
            unique_count++;
        }
    }

    if (unique_count > UINT32_MAX){
        goto cleanup;
    }
    graph->bip_edge_count = (uint32_t)unique_count;

    size_t u_rows = (size_t)graph->ip_count + 1;
    if (u_rows > SIZE_MAX / sizeof(*graph->u_row_ptr) ||
        unique_count > SIZE_MAX / sizeof(*graph->u_col_idx) ||
        unique_count > SIZE_MAX / sizeof(*graph->edge_attempts) ||
        unique_count > SIZE_MAX / sizeof(*graph->first_event_id)
    ){
        goto cleanup;
    }

    graph->u_row_ptr = calloc(u_rows, sizeof(*graph->u_row_ptr));
    graph->u_col_idx = malloc(unique_count * sizeof(*graph->u_col_idx));
    graph->edge_attempts = malloc(unique_count * sizeof(*graph->edge_attempts));
    graph->first_event_id = malloc(unique_count * sizeof(*graph->first_event_id));

    if(graph->u_row_ptr == NULL || graph->u_col_idx == NULL ||
        graph->edge_attempts == NULL || graph->first_event_id == NULL
    ){
        goto cleanup;
    }

    uint32_t e = 0;
    for (size_t i = 0; i < raw_edges.count; i++){
        const RawEdge *cur = &raw_edges.items[i];
        bool is_new = (i == 0) ||
                        (cur->u != raw_edges.items[i - 1].u) ||
                        (cur->z != raw_edges.items[i - 1].z);
        
        if (is_new){
            graph->u_col_idx[e] = cur->z;
            graph->edge_attempts[e] = 1;
            graph->first_event_id[e] = cur->event_id;
            graph->u_row_ptr[(size_t)cur->u + 1]++;
            e++;
        } else {
            if (graph->edge_attempts[e - 1] < UINT32_MAX){
                graph->edge_attempts[e - 1]++;
            }
        }
    }

    free(raw_edges.items);
    raw_edges.items = NULL;

    for (uint32_t u = 0; u < graph->ip_count; u++){
        graph->u_row_ptr[(size_t)u + 1] += graph->u_row_ptr[u];
    }

    size_t z_count = graph->user_count;
    size_t z_rows = z_count + 1;
    if (z_rows > SIZE_MAX / sizeof(*graph->z_row_ptr) ||
        unique_count > SIZE_MAX / sizeof(*graph->z_col_idx) ||
        z_count > SIZE_MAX / sizeof(*graph->z_aa_weight) ||
        z_count > SIZE_MAX / sizeof(*z_cursor)) {
        goto cleanup;
    }

    graph->z_row_ptr = calloc(z_rows, sizeof(*graph->z_row_ptr));
    graph->z_col_idx = malloc(unique_count * sizeof(*graph->z_col_idx));
    graph->z_aa_weight = malloc(z_count * sizeof(*graph->z_aa_weight));
    z_cursor = malloc(z_count * sizeof(*z_cursor));

    if(graph->z_row_ptr == NULL ||
        graph->z_col_idx == NULL ||
        graph->z_aa_weight == NULL ||
        z_cursor == NULL
    ) {
        goto cleanup;
    }

    for (uint32_t k = 0; k < graph->bip_edge_count; k++){
        graph->z_row_ptr[(size_t)graph->u_col_idx[k] + 1]++;
    }
    for (uint32_t z = 0; z < graph->user_count; z++){
        graph->z_row_ptr[(size_t)z + 1] += graph->z_row_ptr[z];
    }
    memcpy(z_cursor, graph->z_row_ptr, (size_t)graph->user_count * sizeof(*z_cursor));

    for (uint32_t u = 0; u < graph->ip_count; u++){
        for (uint32_t k = graph->u_row_ptr[u]; k < graph->u_row_ptr[(size_t)u + 1]; k++){
            uint32_t z = graph->u_col_idx[k];
            graph->z_col_idx[z_cursor[z]++] = u;
        }
    }
    free(z_cursor);
    z_cursor = NULL;

    for (uint32_t z = 0; z < graph->user_count; z++){
        uint32_t deg = graph->z_row_ptr[(size_t)z + 1] - graph->z_row_ptr[z];
        if (deg <= 1 || deg > config->max_username_degree ||
            is_stop_user(graph->user_names[z], config)
        ) {
            graph->z_aa_weight[z] = 0.0;
        } else {
            graph->z_aa_weight[z] = 1.0 / log((double)deg);
        }
    }

    size_t u_count = graph->ip_count;
    if (u_count > SIZE_MAX / sizeof(*acc) ||
        u_count > SIZE_MAX / sizeof(*dirty) ||
        u_count > SIZE_MAX / sizeof(*proj_deg)
    ){
        goto cleanup;
    }

    acc = calloc(u_count, sizeof(*acc));
    dirty = malloc(u_count * sizeof(*dirty));
    proj_deg = calloc(u_count, sizeof(*proj_deg));
    if (acc == NULL || dirty == NULL || proj_deg == NULL){
        goto cleanup;
    }

    for (uint32_t u = 0; u < graph->ip_count; u++){
        size_t dirty_count = 0;

        for (uint32_t k = graph->u_row_ptr[u]; k < graph->u_row_ptr[(size_t)u + 1]; k++){
            uint32_t z = graph->u_col_idx[k];
            double w = graph->z_aa_weight[z];

            if (w <= 0.0){
                continue;
            }

            uint32_t start = graph->z_row_ptr[z];
            uint32_t end = graph->z_row_ptr[(size_t)z + 1];
            for (uint32_t j = end; j > start; j--){
                uint32_t v = graph->z_col_idx[j - 1];
                if (v <= u){
                    break;
                }
                if (acc[v] == 0.0){
                    dirty[dirty_count++] = v;
                }
                acc[v] += w;
            }
        }

        if (dirty_count > 1){
            qsort(dirty, dirty_count, sizeof(*dirty), cmp_u32);
        }

        if (upper.count >= UINT32_MAX / 2){
            goto cleanup;
        }

        for (size_t i = 0; i < dirty_count; i++){
            uint32_t v = dirty[i];
            double total_w = acc[v];
            acc[v] = 0.0;

            if (total_w >= config->min_aa_weight){
                UpperEdge edge = {
                    .u = u,
                    .v = v,
                    .w = total_w
                };
                if (!upper_edge_list_push(&upper, edge)){
                    goto cleanup;
                }
                proj_deg[u]++;
                proj_deg[v]++;
            }
        }
    }

    if (upper.count > UINT32_MAX / 2){
        goto cleanup;
    }
    graph->proj_edge_count = (uint32_t)upper.count;

    if (u_rows > SIZE_MAX / sizeof(*graph->proj_row_ptr)){
        goto cleanup;
    }
    graph->proj_row_ptr = calloc(u_rows, sizeof(*graph->proj_row_ptr));
    if (graph->proj_row_ptr == NULL){
        goto cleanup;
    }

    for (uint32_t u = 0; u < graph->ip_count; u++){
        graph->proj_row_ptr[(size_t)u + 1] = graph->proj_row_ptr[u] + proj_deg[u];
    }

    if (upper.count > 0){
        size_t directed_edges = upper.count * 2;
        if (directed_edges > SIZE_MAX / sizeof(*graph->proj_col_idx) ||
            directed_edges > SIZE_MAX / sizeof(*graph->proj_weight) ||
            u_count > SIZE_MAX / sizeof(*proj_cursor)
        ){
            goto cleanup;
        }

        free(acc);
        acc = NULL;
        free(dirty);
        dirty = NULL;
        free(proj_deg);
        proj_deg = NULL;

        graph->proj_col_idx = malloc(directed_edges * sizeof(*graph->proj_col_idx));
        graph->proj_weight = malloc(directed_edges * sizeof(*graph->proj_weight));
        proj_cursor = malloc(u_count * sizeof(*proj_cursor));
        if (graph->proj_col_idx == NULL || graph->proj_weight == NULL || proj_cursor == NULL){
            goto cleanup;
        }

        memcpy(proj_cursor, graph->proj_row_ptr, u_count * sizeof(*proj_cursor));

        for (size_t i = 0; i < upper.count; i++){
            uint32_t u = upper.items[i].u;
            uint32_t v = upper.items[i].v;
            double w = upper.items[i].w;

            uint32_t pos_u = proj_cursor[u]++;
            graph->proj_col_idx[pos_u] = v;
            graph->proj_weight[pos_u] = w;

            uint32_t pos_v = proj_cursor[v]++;
            graph->proj_col_idx[pos_v] = u;
            graph->proj_weight[pos_v] = w;
        }
    }

    result = graph;
    graph = NULL;

    cleanup:
        interner_destroy(&ip_interner);
        interner_destroy(&user_interner);
        free(raw_edges.items);
        entity_graph_destroy(graph);
        free(z_cursor);

        free(acc);
        free(proj_cursor);
        free(proj_deg);
        free(dirty);
        free(upper.items);
        return result;
}

void entity_graph_destroy(EntityGraph *graph){
    if (graph == NULL){
        return;
    }

    free(graph->edge_attempts);
    free(graph->first_event_id);
    free(graph->ip_names);
    free(graph->proj_col_idx);
    free(graph->proj_row_ptr);
    free(graph->proj_weight);
    free(graph->u_col_idx);
    free(graph->u_row_ptr);
    free(graph->user_names);
    free(graph->z_aa_weight);
    free(graph->z_col_idx);
    free(graph->z_row_ptr);

    free(graph);
}

struct EntityKCore{
    uint32_t vertex_count;
    uint32_t max_core;
    uint32_t *cores;
};

void entity_kcore_destroy(EntityKCore *kcore){

    if (kcore == NULL){
        return;
    }

    free(kcore->cores);
    free(kcore);
}

uint32_t entity_kcore_vertex_count(const EntityKCore *kcore){

    if (kcore == NULL){
        return 0;
    }

    return kcore->vertex_count;
}

uint32_t entity_kcore_max_core(const EntityKCore *kcore){

    if (kcore == NULL || kcore->vertex_count == 0){
        return 0;
    }

    return kcore->max_core;
}

const uint32_t *entity_kcore_values(const EntityKCore *kcore){

    if (kcore == NULL || kcore->vertex_count == 0){
        return NULL;
    }

    return kcore->cores;
}

bool entity_kcore_get(const EntityKCore *kcore, uint32_t vertex_id, uint32_t *out_core){

    if (kcore == NULL || out_core == NULL ||
        kcore->cores == NULL || vertex_id >= kcore->vertex_count
    ){
        return false;
    }

    *out_core = kcore->cores[vertex_id];
    
    return true;
}

EntityKCore *entity_graph_kcore_compute(
    const EntityGraph *graph
){
    if (graph == NULL || graph->proj_row_ptr == NULL){
        return NULL;
    }

    return entity_graph_kcore_compute_csr(graph->ip_count, graph->proj_row_ptr, graph->proj_col_idx);
}

EntityKCore *entity_graph_kcore_compute_csr(
    uint32_t vertex_count, const uint32_t *row_ptr,
    const uint32_t *col_idx
){

    if (row_ptr == NULL || vertex_count == UINT32_MAX){
        return NULL;
    }

    if (row_ptr[0] != 0){
        return NULL;
    }

    if (vertex_count == 0){
        EntityKCore *kcore = calloc(1, sizeof(*kcore));
        return kcore;
    }

    uint32_t d_max = 0;

    for (uint32_t v = 0; v < vertex_count; v++){
        if (row_ptr[(size_t)v + 1] < row_ptr[(size_t)v]){
            return NULL;
        }

        uint32_t d = row_ptr[(size_t)v + 1] - row_ptr[(size_t)v];
        if (d >= vertex_count){
            return NULL;
        }

        if (d > d_max){
            d_max = d;
        }
    }

    uint32_t total_half_edges = row_ptr[vertex_count];
    if(total_half_edges % 2 != 0 || (total_half_edges > 0 && col_idx == NULL)){
        return NULL;
    }

    EntityKCore *result = NULL;
    EntityKCore *kcore = NULL;
    uint32_t *deg = NULL;
    uint32_t *bin = NULL;
    uint32_t *vert = NULL;
    uint32_t *pos = NULL;

    size_t n = (size_t)vertex_count;
    size_t bin_len = (size_t)d_max + 1U;

    if (n > SIZE_MAX / sizeof(uint32_t) ||
        bin_len > SIZE_MAX / sizeof(uint32_t)
    ){
        return NULL;
    }

    if (total_half_edges == 0){
        kcore = calloc(1, sizeof(*kcore));
        deg = calloc(n, sizeof(*deg));

        if (kcore == NULL || deg == NULL){
            goto cleanup;
        }
        kcore->cores = deg;
        kcore->vertex_count = vertex_count;

        result = kcore;
        kcore = NULL;
        deg = NULL;
        goto cleanup;
    }

    kcore = calloc(1, sizeof(*kcore));
    deg = calloc(n, sizeof(*deg));
    vert = malloc(n * sizeof(*vert));
    pos = malloc(n * sizeof(*pos));
    bin = calloc(bin_len, sizeof(*bin));


    if (kcore == NULL || deg == NULL || vert == NULL ||
        pos == NULL || bin == NULL
    ){
        goto cleanup;
    }

    memcpy(pos, row_ptr, n * sizeof(row_ptr[0]));

    for (uint32_t v = 0; v < n; v++){
        for (uint32_t k = row_ptr[v]; k < row_ptr[(size_t)v + 1]; k++){
            uint32_t u = col_idx[k];
            if (u >= vertex_count || u == v || 
                (k > row_ptr[v] && u <= col_idx[(size_t)k - 1])){
                    goto cleanup;
            }
            
            if (pos[u] >= row_ptr[(size_t)u + 1] || col_idx[pos[u]] != v){
                goto cleanup;
            }

            pos[u]++;
        }
    }

    for (uint32_t u = 0; u < n; u++){
        if (pos[u] != row_ptr[(size_t)u + 1]){
            goto cleanup;
        }
    }
    
    for (uint32_t v = 0; v < n; v++){
        uint32_t d = row_ptr[(size_t)v + 1] - row_ptr[v];
        deg[v] = d;
        bin[d]++;
    }

    uint32_t start = 0;
    for (uint32_t d = 0; d <= d_max; d++){
        uint32_t count = bin[d];
        bin[d] = start;
        start += count;
    }

    for (uint32_t v = 0; v < n; v++){
        uint32_t slot = bin[deg[v]];
        vert[slot] = v;
        pos[v] = slot;
        bin[deg[v]]++;
    }

    for (uint32_t d = d_max; d > 0; d--){
        bin[d] = bin[d - 1];
    }

    bin[0] = 0;

    for (uint32_t i = 0; i < n; i++){
        uint32_t v = vert[i];
        for (uint32_t k = row_ptr[v]; k < row_ptr[(size_t)v + 1]; k++){
            uint32_t u = col_idx[k];
            if (deg[u] > deg[v]){
                uint32_t du = deg[u];
                uint32_t pu = pos[u];
                uint32_t pw = bin[du];
                uint32_t w = vert[pw];

                vert[pu] = w;
                vert[pw] = u;
                pos[u] = pw;
                pos[w] = pu;
                bin[du]++;
                deg[u]--;
            }
        }
    }

    uint32_t max_core = deg[vert[n - 1]];
    kcore->vertex_count = vertex_count;
    kcore->max_core = max_core;
    kcore->cores = deg;

    deg = NULL;
    result = kcore;
    kcore = NULL;
    
    
    cleanup:
        entity_kcore_destroy(kcore);
        free(deg);
        free(vert);
        free(pos);
        free(bin);
        return result;
}

struct EntityArticulation{
    uint32_t vertex_count;
    uint32_t articulation_count;
    uint8_t *is_art;
    uint32_t *vertices;
};

void entity_articulation_destroy(EntityArticulation *articulation){

    if (articulation == NULL){
        return;
    }

    free(articulation->is_art);
    free(articulation->vertices);
    free(articulation);
}

uint32_t entity_articulation_vertex_count(
    const EntityArticulation *articulation
){

    if (articulation == NULL){
        return 0U;
    }

    return articulation->vertex_count;
}

uint32_t entity_articulation_count(
    const EntityArticulation *articulation
){

    if (articulation == NULL){
        return 0U;
    }

    return articulation->articulation_count;
}

const uint32_t *entity_articulation_vertices(
    const EntityArticulation *articulation
){

    if (articulation == NULL){
        return NULL;
    }

    return articulation->vertices;
}

const uint8_t *entity_articulation_flags(
    const EntityArticulation *articulation
){

    if(articulation == NULL){
        return NULL;
    }

    return articulation->is_art;
}

bool entity_articulation_is_cut(
    const EntityArticulation *articulation,
    uint32_t vertex_id, bool *out_is_cut
){

    if (articulation == NULL || out_is_cut == NULL ||
        articulation->is_art == NULL || vertex_id >= articulation->vertex_count
    ){
        return false;
    }

    *out_is_cut = (articulation->is_art[vertex_id] != 0U);

    return true;
}

EntityArticulation *entity_graph_articulation_compute(
    const EntityGraph *graph
){

    if (graph == NULL || graph->proj_row_ptr == NULL){
        return NULL;
    }

    return entity_graph_articulation_compute_csr(
        graph->ip_count, graph->proj_row_ptr,
        graph->proj_col_idx
    ); 
}

typedef struct TarjanFrame{
    uint32_t u;
    uint32_t parent;
    uint32_t next_csr;
    uint32_t tree_children;
} TarjanFrame;

EntityArticulation *entity_graph_articulation_compute_csr(
    uint32_t vertex_count, const uint32_t *row_ptr,
    const uint32_t *col_idx
){

    if (row_ptr == NULL || vertex_count == UINT32_MAX || row_ptr[0] != 0U){
        return NULL;
    }

    if (vertex_count == 0U){
        EntityArticulation *art = calloc(1U, sizeof(*art));
        if (art == NULL){
            return NULL;
        }
        return art; 
    }

    for (uint32_t v = 0U; v < vertex_count; v++){
        if (row_ptr[v] > row_ptr[(size_t)v + 1U]){
            return NULL;
        }

        if ((row_ptr[(size_t)v + 1U] - row_ptr[v]) >= vertex_count){
            return NULL;
        }
    }

    uint32_t total_half_edges = row_ptr[vertex_count];

    if (total_half_edges % 2 != 0){
        return NULL;
    }

    if (total_half_edges > 0U && col_idx == NULL){
        return NULL;
    }

    if (total_half_edges == 0U){
        EntityArticulation *art = calloc(1U, sizeof(*art));
        if (art == NULL){
            return NULL;
        }

        art->is_art = calloc(vertex_count, sizeof(*art->is_art));
        if(art->is_art == NULL){
            free(art);
            return NULL;
        }

        art->vertex_count = vertex_count;
        return art;
    }

    size_t n = (size_t)vertex_count;

    if (n > SIZE_MAX / sizeof(TarjanFrame)){
        return NULL;
    }

    EntityArticulation *art = calloc(1U, sizeof(*art));
    uint32_t *disc = calloc(n, sizeof(*disc));
    uint32_t *low = malloc(n * sizeof(*low));
    TarjanFrame *dfs_stack = malloc(n * sizeof(*dfs_stack));
    uint32_t *vertices = NULL;
    EntityArticulation *result = NULL;

    uint8_t *is_art = calloc(n, sizeof(*is_art));

    if (art == NULL || disc == NULL ||
        low == NULL || dfs_stack == NULL || is_art == NULL){
            goto cleanup;
    }

    memcpy(low, row_ptr, n * sizeof(row_ptr[0]));

    for (uint32_t v = 0; v < n; v++){
        for (uint32_t k = row_ptr[v]; k < row_ptr[(size_t)v + 1]; k++){
            uint32_t u = col_idx[k];
            if (u >= vertex_count || u == v || 
                (k > row_ptr[v] && u <= col_idx[(size_t)k - 1])){
                    goto cleanup;
            }
            
            if (low[u] >= row_ptr[(size_t)u + 1] || col_idx[low[u]] != v){
                goto cleanup;
            }

            low[u]++;
        }
    }

    for (uint32_t u = 0; u < n; u++){
        if (low[u] != row_ptr[(size_t)u + 1]){
            goto cleanup;
        }
    }

    uint32_t timer = 0U;
    uint32_t stack_len = 0U;

    for (uint32_t r = 0U; r < vertex_count; r++){
        if (disc[r] != 0U){
            continue;
        }

        disc[r] = low[r] = ++timer;
        dfs_stack->u = r;
        dfs_stack->parent = UINT32_MAX;
        dfs_stack->next_csr = row_ptr[r];
        dfs_stack->tree_children = 0U;

        stack_len = 1U;

        while (stack_len > 0U){
            TarjanFrame *f = &dfs_stack[stack_len - 1U];
            uint32_t end = row_ptr[(size_t)f->u + 1U];

            if (f->next_csr < end){
                uint32_t v = col_idx[f->next_csr];
                f->next_csr++;

                if (v == f->parent){
                    continue;
                }

                if (disc[v] == 0U){
                    uint32_t parent_u = f->u;
                    f->tree_children++;

                    disc[v] = low[v] = ++timer;
                    dfs_stack[stack_len].u = v;
                    dfs_stack[stack_len].parent = parent_u;
                    dfs_stack[stack_len].next_csr = row_ptr[v];
                    dfs_stack[stack_len].tree_children = 0U;

                    stack_len++;
                } else {
                    if (disc[v] < low[f->u]){
                        low[f->u] = disc[v];
                    }
                }
            }else {
                uint32_t u = f->u;
                uint32_t p = f->parent;
                uint32_t ch = f->tree_children;

                stack_len--;

                if (p == UINT32_MAX){
                    if (ch >= 2U){
                        is_art[u] = 1U;
                    }
                } else {
                    if (low[u] < low[p]){
                        low[p] = low[u];
                    }
                    if (dfs_stack[stack_len - 1U].parent != UINT32_MAX &&
                        low[u] >= disc[p]){
                        is_art[p] = 1U;
                    }
                }
            }
        }
    }

    uint32_t art_count = 0U;

    for (uint32_t k = 0U; k < n; k++){
        art_count += is_art[k];
    }

    if (art_count > 0U){
        vertices = malloc((size_t)art_count * sizeof(*vertices));
        if (vertices == NULL){
            goto cleanup;
        }

        uint32_t count = 0U;

        for (uint32_t v = 0U; v < n; v++){
            if (is_art[v] != 0U){
                vertices[count] = v;
                count++; 
            }
        }
    }

    art->articulation_count = art_count;
    art->is_art = is_art;
    art->vertex_count = (uint32_t)n;
    art->vertices = vertices;

    result = art;

    art_count = 0U;
    is_art = NULL;
    vertices = NULL;
    art = NULL;

    cleanup:
        entity_articulation_destroy(art);
        free(is_art);
        free(vertices);
        free(disc);
        free(low);
        free(dfs_stack);

        return result;
}
