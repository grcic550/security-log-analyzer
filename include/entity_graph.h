#ifndef ENTITY_GRAPH_H
#define ENTITY_GRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "siphash.h"
#include "entries.h"

/*Note!: It borrows strings from LogStore, hence it must be destroyed 
before log_store_destroy()*/


typedef struct EntityGraph EntityGraph;

typedef struct EntityGraphConfig{
    uint32_t max_username_degree;
    double min_aa_weight;
    const char *const *stop_usernames;
    size_t stop_username_count;
    bool use_deterministic_key;
    SipHashKey deterministic_key;
} EntityGraphConfig;

EntityGraphConfig entity_graph_config_default(void);
EntityGraph *entity_graph_build(const LogStore *store, const EntityGraphConfig *config);
void entity_graph_destroy(EntityGraph *graph);

uint32_t entity_graph_ip_count(const EntityGraph *graph);
uint32_t entity_graph_user_count(const EntityGraph *graph);
uint32_t entity_graph_bip_edge_count(const EntityGraph *graph);
uint32_t entity_graph_proj_edge_count(const EntityGraph *graph);

const uint32_t *entity_graph_proj_row_ptr(const EntityGraph *graph);
const uint32_t *entity_graph_proj_col_idx(const EntityGraph *graph);
const double *entity_graph_proj_weight(const EntityGraph *graph);

const char *entity_graph_ip_name(const EntityGraph *graph, uint32_t ip_id);
const char *entity_graph_user_name(const EntityGraph *graph, uint32_t user_id);
uint32_t entity_graph_user_degree(const EntityGraph *graph, uint32_t user_id);
double entity_graph_user_aa_weight(const EntityGraph *graph, uint32_t user_id);

/*Note: EntityGraphRowView and EntityGraphProjRowView and proj_* pointers borrow
memory from graph that is valid until entity_graph_destroy*/

/*Note: proj_col_idx/proj_weight may be NULL when proj_edge_count == 0*/

/*Note: stop_usernames uses linear scan and is intended for small lists*/

typedef struct EntityGraphRowView{
    const uint32_t *user_ids;
    const uint32_t *edge_attempts;
    const size_t *first_event_ids;
    uint32_t degree;
} EntityGraphRowView;

bool entity_graph_get_row_by_id(
    const EntityGraph *graph, uint32_t ip_id,
    EntityGraphRowView *out_view
);

typedef struct EntityGraphProjRowView{
    const uint32_t *peer_ids;
    const double *weights;
    uint32_t degree;
} EntityGraphProjRowView;

bool entity_graph_get_proj_row_by_id(
    const EntityGraph *graph, uint32_t ip_id,
    EntityGraphProjRowView *out_view
);

typedef struct EntityKCore EntityKCore;
typedef struct EntityArticulation EntityArticulation;

/*Note: the caller owns teh result via entity_kcore_destroy
and col_idx may be NULL only when the graph has 0 edges*/
EntityKCore *entity_graph_kcore_compute(const EntityGraph *graph);
EntityKCore *entity_graph_kcore_compute_csr(
    uint32_t vertex_count, const uint32_t *row_ptr,
    const uint32_t *col_idx
);
void entity_kcore_destroy(EntityKCore *kcore);
uint32_t entity_kcore_vertex_count(const EntityKCore *kcore);
uint32_t entity_kcore_max_core(const EntityKCore *kcore);
/*Note: entity_kcore_values borrows const uint32_t * and is valid until entity_kcore_destroy
, returns NULL on empty graphs*/
const uint32_t *entity_kcore_values(const EntityKCore *kcore);
bool entity_kcore_get(const EntityKCore *kcore, uint32_t vertex_id, uint32_t *out_core);

EntityArticulation *entity_graph_articulation_compute(const EntityGraph *graph);
/*Note: Here, the same as for EntityKCore applies, we need strictly ascending
symmetric CSR; col_idx may be NULL only when row_ptr[vertex_count] == 0*/
EntityArticulation *entity_graph_articulation_compute_csr(
    uint32_t vertex_count, const uint32_t *row_ptr,
    const uint32_t *col_idx
);

void entity_articulation_destroy(EntityArticulation *articulation);
uint32_t entity_articulation_vertex_count(const EntityArticulation *articulation);
uint32_t entity_articulation_count(const EntityArticulation *articulation);

/*Note: we borrow const uint8_t until entity_articulation_destroy is executed. it is
NULL when art == NULL or vertex_count == 0*/
const uint8_t *entity_articulation_flags(const EntityArticulation *articulation);
bool entity_articulation_is_cut(
    const EntityArticulation *articulation,
    uint32_t vertex_id, bool *out_is_cut
);

/*Note: we borrow const uint32_t * that is also valid until
entity_articulation_destroy and is NULL when art == NULL or
articulation_count == 0*/
const uint32_t *entity_articulation_vertices(const EntityArticulation *articulation);

#endif