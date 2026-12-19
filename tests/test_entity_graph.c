#include "entity_graph.h"
#include "entries.h"
#include "siphash.h"

#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * LogStore test helpers
 * ========================================================================= */
static void test_add_event(
    LogStore *store,
    const char *ip,
    const char *username,
    AuthResult result,
    time_t timestamp
) {
    bool ok = log_store_add(store, timestamp, ip, username, "test-host", result);
    assert(ok);
}

/* Used for NULL / empty usernames where LogStore itself may reject insertion */
static void test_try_add_event(
    LogStore *store,
    const char *ip,
    const char *username,
    AuthResult result,
    time_t timestamp
) {
    (void)log_store_add(store, timestamp, ip, username, "test-host", result);
}

/* =========================================================================
 * Deterministic PRNG & graph lookup utilities
 * ========================================================================= */
static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static uint32_t rng_range_u32(uint64_t *state, uint32_t lo, uint32_t hi) {
    return lo + (uint32_t)(xorshift64(state) % ((uint64_t)(hi - lo) + 1ULL));
}

static double rng_double_01(uint64_t *state) {
    return (double)(xorshift64(state) >> 11) * (1.0 / 9007199254740992.0);
}

static uint32_t find_ip_id(const EntityGraph *g, const char *ip) {
    uint32_t n = entity_graph_ip_count(g);
    for (uint32_t u = 0; u < n; u++) {
        const char *name = entity_graph_ip_name(g, u);
        if (name != NULL && strcmp(name, ip) == 0) {
            return u;
        }
    }
    return UINT32_MAX;
}

static uint32_t find_user_id(const EntityGraph *g, const char *user) {
    uint32_t n = entity_graph_user_count(g);
    for (uint32_t z = 0; z < n; z++) {
        const char *name = entity_graph_user_name(g, z);
        if (name != NULL && strcmp(name, user) == 0) {
            return z;
        }
    }
    return UINT32_MAX;
}

/* Binary search inside a single sorted projected CSR row */
static bool proj_lookup(
    const EntityGraph *g,
    uint32_t u,
    uint32_t target_v,
    double *out_weight
) {
    EntityGraphProjRowView row;
    if (!entity_graph_get_proj_row_by_id(g, u, &row) || row.degree == 0) {
        return false;
    }

    uint32_t lo = 0;
    uint32_t hi = row.degree;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (row.peer_ids[mid] == target_v) {
            if (out_weight != NULL) {
                *out_weight = row.weights[mid];
            }
            return true;
        }
        if (row.peer_ids[mid] < target_v) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return false;
}

static EntityGraphConfig make_deterministic_config(void) {
    EntityGraphConfig cfg = entity_graph_config_default();
    cfg.use_deterministic_key = true;
    cfg.deterministic_key.k0 = 0x0706050403020100ULL;
    cfg.deterministic_key.k1 = 0x0f0e0d0c0b0a0908ULL;
    return cfg;
}

/* =========================================================================
 * 1. Config defaults & invalid-argument rejection
 * ========================================================================= */
static void test_config_and_validation(void) {
    EntityGraphConfig def = entity_graph_config_default();
    assert(def.max_username_degree == 500);
    assert(fabs(def.min_aa_weight - 0.50) < 1e-12);
    assert(def.stop_username_count == 2);
    assert(def.stop_usernames != NULL);
    assert(strcmp(def.stop_usernames[0], "root") == 0);
    assert(strcmp(def.stop_usernames[1], "admin") == 0);
    assert(!def.use_deterministic_key);

    /* NULL graph safety on every public accessor */
    assert(entity_graph_ip_count(NULL) == 0);
    assert(entity_graph_user_count(NULL) == 0);
    assert(entity_graph_bip_edge_count(NULL) == 0);
    assert(entity_graph_proj_edge_count(NULL) == 0);
    assert(entity_graph_ip_name(NULL, 0) == NULL);
    assert(entity_graph_user_name(NULL, 0) == NULL);
    assert(entity_graph_user_degree(NULL, 0) == 0);
    assert(entity_graph_user_aa_weight(NULL, 0) == 0.0);
    assert(entity_graph_proj_row_ptr(NULL) == NULL);
    assert(entity_graph_proj_col_idx(NULL) == NULL);
    assert(entity_graph_proj_weight(NULL) == NULL);

    EntityGraphRowView bip_view;
    EntityGraphProjRowView proj_view;
    assert(!entity_graph_get_row_by_id(NULL, 0, &bip_view));
    assert(!entity_graph_get_proj_row_by_id(NULL, 0, &proj_view));
    entity_graph_destroy(NULL);

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(entity_graph_build(NULL, &def) == NULL);
    assert(entity_graph_build(store, NULL) == NULL);

    EntityGraphConfig bad = def;
    bad.max_username_degree = 1;
    assert(entity_graph_build(store, &bad) == NULL);

    bad = def;
    bad.min_aa_weight = 0.0;
    assert(entity_graph_build(store, &bad) == NULL);

    bad = def;
    bad.min_aa_weight = -1.0;
    assert(entity_graph_build(store, &bad) == NULL);

    bad = def;
    bad.min_aa_weight = NAN;
    assert(entity_graph_build(store, &bad) == NULL);

    bad = def;
    bad.min_aa_weight = INFINITY;
    assert(entity_graph_build(store, &bad) == NULL);

    bad = def;
    bad.stop_usernames = NULL;
    bad.stop_username_count = 1;
    assert(entity_graph_build(store, &bad) == NULL);

    log_store_destroy(store);
}

/* =========================================================================
 * 2. Empty store & filtered-out events (AUTH_SUCCESS / NULL / empty)
 * ========================================================================= */
static void test_empty_and_filtered_store(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    EntityGraphConfig cfg = make_deterministic_config();
    EntityGraph *g = entity_graph_build(store, &cfg);
    assert(g != NULL);
    assert(entity_graph_ip_count(g) == 0);
    assert(entity_graph_user_count(g) == 0);
    assert(entity_graph_bip_edge_count(g) == 0);
    assert(entity_graph_proj_edge_count(g) == 0);
    assert(entity_graph_proj_row_ptr(g) != NULL);
    assert(entity_graph_proj_row_ptr(g)[0] == 0);

    EntityGraphRowView bip_view;
    EntityGraphProjRowView proj_view;
    assert(!entity_graph_get_row_by_id(g, 0, &bip_view));
    assert(!entity_graph_get_proj_row_by_id(g, 0, &proj_view));
    entity_graph_destroy(g);

    /* Add only non-qualifying events */
    test_add_event(store, "10.0.0.1", "alice", AUTH_SUCCESS, (time_t)100);
    test_try_add_event(store, "10.0.0.2", NULL, AUTH_FAILURE, (time_t)101);
    test_try_add_event(store, "10.0.0.3", "", AUTH_FAILURE, (time_t)102);

    g = entity_graph_build(store, &cfg);
    assert(g != NULL);
    assert(entity_graph_ip_count(g) == 0);
    assert(entity_graph_user_count(g) == 0);
    assert(entity_graph_bip_edge_count(g) == 0);
    assert(entity_graph_proj_edge_count(g) == 0);
    entity_graph_destroy(g);

    log_store_destroy(store);
}

/* =========================================================================
 * 3. Stage 1 hand-worked fixture (4 IPs, 3 usernames)
 * ========================================================================= */
static void test_stage1_hand_worked(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    /* root: tried by all 4 IPs (stop-listed -> weight 0.0) */
    test_add_event(store, "10.0.0.1", "root", AUTH_FAILURE, (time_t)10);
    test_add_event(store, "10.0.0.2", "root", AUTH_FAILURE, (time_t)11);
    test_add_event(store, "10.0.0.3", "root", AUTH_FAILURE, (time_t)12);
    test_add_event(store, "10.0.0.4", "root", AUTH_FAILURE, (time_t)13);

    /* svc_deploy: tried by IP 1 and IP 2 (deg 2 -> 1/ln(2)) */
    test_add_event(store, "10.0.0.1", "svc_deploy", AUTH_FAILURE, (time_t)20);
    test_add_event(store, "10.0.0.2", "svc_deploy", AUTH_FAILURE, (time_t)21);

    /* typo_bob: tried only by IP 3 (singleton -> weight 0.0) */
    test_add_event(store, "10.0.0.3", "typo_bob", AUTH_FAILURE, (time_t)30);

    EntityGraphConfig cfg = make_deterministic_config();
    EntityGraph *g = entity_graph_build(store, &cfg);
    assert(g != NULL);

    assert(entity_graph_ip_count(g) == 4);
    assert(entity_graph_user_count(g) == 3);
    assert(entity_graph_bip_edge_count(g) == 7);
    assert(entity_graph_proj_edge_count(g) == 1);

    uint32_t z_root = find_user_id(g, "root");
    uint32_t z_svc = find_user_id(g, "svc_deploy");
    uint32_t z_bob = find_user_id(g, "typo_bob");
    assert(z_root != UINT32_MAX && z_svc != UINT32_MAX && z_bob != UINT32_MAX);

    assert(entity_graph_user_degree(g, z_root) == 4);
    assert(entity_graph_user_aa_weight(g, z_root) == 0.0);

    assert(entity_graph_user_degree(g, z_svc) == 2);
    assert(fabs(entity_graph_user_aa_weight(g, z_svc) - (1.0 / log(2.0))) <= 1e-12);

    assert(entity_graph_user_degree(g, z_bob) == 1);
    assert(entity_graph_user_aa_weight(g, z_bob) == 0.0);

    uint32_t u1 = find_ip_id(g, "10.0.0.1");
    uint32_t u2 = find_ip_id(g, "10.0.0.2");
    uint32_t u3 = find_ip_id(g, "10.0.0.3");
    uint32_t u4 = find_ip_id(g, "10.0.0.4");
    assert(u1 != UINT32_MAX && u2 != UINT32_MAX && u3 != UINT32_MAX && u4 != UINT32_MAX);

    double w12 = 0.0;
    double w21 = 0.0;
    assert(proj_lookup(g, u1, u2, &w12));
    assert(proj_lookup(g, u2, u1, &w21));
    assert(w12 == w21);
    assert(fabs(w12 - (1.0 / log(2.0))) <= 1e-12);

    EntityGraphProjRowView r3;
    EntityGraphProjRowView r4;
    assert(entity_graph_get_proj_row_by_id(g, u3, &r3) && r3.degree == 0 && r3.peer_ids == NULL);
    assert(entity_graph_get_proj_row_by_id(g, u4, &r4) && r4.degree == 0 && r4.peer_ids == NULL);

    entity_graph_destroy(g);
    log_store_destroy(store);
}

/* =========================================================================
 * 4. Stage 2 hand-worked fixture (4 IPs, 5 usernames: D_max + threshold)
 * ========================================================================= */
static void test_stage2_multi_username_and_threshold(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    /* u_hub: deg 4 > D_max(3) -> weight 0.0 */
    test_add_event(store, "10.1.0.0", "u_hub", AUTH_FAILURE, (time_t)1);
    test_add_event(store, "10.1.0.1", "u_hub", AUTH_FAILURE, (time_t)2);
    test_add_event(store, "10.1.0.2", "u_hub", AUTH_FAILURE, (time_t)3);
    test_add_event(store, "10.1.0.3", "u_hub", AUTH_FAILURE, (time_t)4);

    /* admin: stop-listed -> weight 0.0 */
    test_add_event(store, "10.1.0.0", "admin", AUTH_FAILURE, (time_t)5);
    test_add_event(store, "10.1.0.1", "admin", AUTH_FAILURE, (time_t)6);

    /* u_single: deg 1 -> weight 0.0 */
    test_add_event(store, "10.1.0.3", "u_single", AUTH_FAILURE, (time_t)7);

    /* u_tri: deg 3 -> 1/ln(3) ~= 0.9102 (< tau 1.0 alone) */
    test_add_event(store, "10.1.0.0", "u_tri", AUTH_FAILURE, (time_t)8);
    test_add_event(store, "10.1.0.1", "u_tri", AUTH_FAILURE, (time_t)9);
    test_add_event(store, "10.1.0.2", "u_tri", AUTH_FAILURE, (time_t)10);

    /* u_pair: deg 2 -> 1/ln(2) ~= 1.4427 */
    test_add_event(store, "10.1.0.0", "u_pair", AUTH_FAILURE, (time_t)11);
    test_add_event(store, "10.1.0.1", "u_pair", AUTH_FAILURE, (time_t)12);

    EntityGraphConfig cfg = make_deterministic_config();
    cfg.max_username_degree = 3;
    cfg.min_aa_weight = 1.0;

    EntityGraph *g = entity_graph_build(store, &cfg);
    assert(g != NULL);

    assert(entity_graph_ip_count(g) == 4);
    assert(entity_graph_user_count(g) == 5);
    assert(entity_graph_bip_edge_count(g) == 12);
    assert(entity_graph_proj_edge_count(g) == 1);

    uint32_t z_hub = find_user_id(g, "u_hub");
    uint32_t z_admin = find_user_id(g, "admin");
    uint32_t z_single = find_user_id(g, "u_single");
    uint32_t z_tri = find_user_id(g, "u_tri");
    uint32_t z_pair = find_user_id(g, "u_pair");
    assert(z_hub != UINT32_MAX && z_admin != UINT32_MAX && z_single != UINT32_MAX);
    assert(z_tri != UINT32_MAX && z_pair != UINT32_MAX);

    assert(entity_graph_user_aa_weight(g, z_hub) == 0.0);
    assert(entity_graph_user_aa_weight(g, z_admin) == 0.0);
    assert(entity_graph_user_aa_weight(g, z_single) == 0.0);
    assert(fabs(entity_graph_user_aa_weight(g, z_tri) - (1.0 / log(3.0))) <= 1e-12);
    assert(fabs(entity_graph_user_aa_weight(g, z_pair) - (1.0 / log(2.0))) <= 1e-12);

    uint32_t u0 = find_ip_id(g, "10.1.0.0");
    uint32_t u1 = find_ip_id(g, "10.1.0.1");
    uint32_t u2 = find_ip_id(g, "10.1.0.2");
    uint32_t u3 = find_ip_id(g, "10.1.0.3");
    assert(u0 != UINT32_MAX && u1 != UINT32_MAX && u2 != UINT32_MAX && u3 != UINT32_MAX);

    double expected = (1.0 / log(3.0)) + (1.0 / log(2.0));
    double w01 = 0.0;
    assert(proj_lookup(g, u0, u1, &w01));
    assert(fabs(w01 - expected) <= 1e-12);
    assert(!proj_lookup(g, u0, u2, NULL));
    assert(!proj_lookup(g, u1, u2, NULL));
    assert(!proj_lookup(g, u0, u3, NULL));

    entity_graph_destroy(g);
    log_store_destroy(store);
}

/* =========================================================================
 * 5. 100x duplicate suppression (svc_git) & first_event_id provenance
 * ========================================================================= */
static void test_duplicate_suppression_svc_git(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    /* Preceding AUTH_SUCCESS must not steal first_event_id */
    test_add_event(store, "192.168.1.10", "svc_git", AUTH_SUCCESS, (time_t)1000);

    for (int i = 0; i < 100; i++) {
        test_add_event(store, "192.168.1.10", "svc_git", AUTH_FAILURE, (time_t)(1001 + i));
    }
    test_add_event(store, "192.168.1.20", "svc_git", AUTH_FAILURE, (time_t)2000);

    EntityGraphConfig cfg = make_deterministic_config();
    EntityGraph *g = entity_graph_build(store, &cfg);
    assert(g != NULL);

    assert(entity_graph_ip_count(g) == 2);
    assert(entity_graph_user_count(g) == 1);
    assert(entity_graph_bip_edge_count(g) == 2);
    assert(entity_graph_proj_edge_count(g) == 1);

    uint32_t z_git = find_user_id(g, "svc_git");
    uint32_t u10 = find_ip_id(g, "192.168.1.10");
    uint32_t u20 = find_ip_id(g, "192.168.1.20");
    assert(z_git != UINT32_MAX && u10 != UINT32_MAX && u20 != UINT32_MAX);

    assert(entity_graph_user_degree(g, z_git) == 2);
    assert(fabs(entity_graph_user_aa_weight(g, z_git) - (1.0 / log(2.0))) <= 1e-12);

    EntityGraphRowView row;
    assert(entity_graph_get_row_by_id(g, u10, &row));
    assert(row.degree == 1);
    assert(row.user_ids[0] == z_git);
    assert(row.edge_attempts[0] == 100);

    LogEventView first_ev;
    assert(log_store_get_event_by_id(store, row.first_event_ids[0], &first_ev));
    assert(first_ev.result == AUTH_FAILURE);
    assert(first_ev.timestamp == (time_t)1001);

    double w_git = 0.0;
    assert(proj_lookup(g, u10, u20, &w_git));
    assert(fabs(w_git - (1.0 / log(2.0))) <= 1e-12);

    entity_graph_destroy(g);
    log_store_destroy(store);
}

/* =========================================================================
 * 6. 500-trial dense-matrix differential oracle
 * ========================================================================= */
static bool oracle_is_stop_user(const char *name, const EntityGraphConfig *cfg) {
    for (size_t i = 0; i < cfg->stop_username_count; i++) {
        if (cfg->stop_usernames[i] != NULL &&
            strcmp(name, cfg->stop_usernames[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void test_dense_matrix_oracle_500_trials(void) {
    uint64_t seed = 0xCAFEBABE12345678ULL;
    const uint32_t TRIALS = 500;

    char ip_pool[150][32];
    char user_pool[150][32];

    for (uint32_t i = 0; i < 150; i++) {
        snprintf(ip_pool[i], sizeof(ip_pool[i]), "10.0.%u.%u",
                 (unsigned)(i / 256U), (unsigned)(i % 256U));
    }
    snprintf(user_pool[0], sizeof(user_pool[0]), "root");
    snprintf(user_pool[1], sizeof(user_pool[1]), "admin");
    for (uint32_t i = 2; i < 150; i++) {
        snprintf(user_pool[i], sizeof(user_pool[i]), "user_%03u", (unsigned)i);
    }

    for (uint32_t trial = 0; trial < TRIALS; trial++) {
        uint32_t pool_u = rng_range_u32(&seed, 1, 150);
        uint32_t pool_z = rng_range_u32(&seed, 1, 150);
        uint32_t n_events = rng_range_u32(&seed, 0, 4000);

        LogStore *store = log_store_create();
        assert(store != NULL);

        size_t grid_cells = (size_t)pool_u * (size_t)pool_z;
        uint8_t *B = calloc(grid_cells, sizeof(*B));
        uint32_t *ref_attempts = calloc(grid_cells, sizeof(*ref_attempts));
        size_t *ref_first_event_id = calloc(grid_cells, sizeof(*ref_first_event_id));
        uint8_t *ip_seen = calloc(pool_u, sizeof(*ip_seen));
        uint8_t *user_seen = calloc(pool_z, sizeof(*user_seen));
        assert(B != NULL && ref_attempts != NULL && ip_seen != NULL && user_seen != NULL && ref_first_event_id != NULL);

        for (uint32_t ev = 0; ev < n_events; ev++) {
            uint32_t pi = rng_range_u32(&seed, 0, pool_u - 1);
            uint32_t pz = rng_range_u32(&seed, 0, pool_z - 1);
            uint32_t roll = rng_range_u32(&seed, 0, 99);

            const char *ip = ip_pool[pi];
            const char *usr = user_pool[pz];
            AuthResult res = AUTH_FAILURE;

            if (roll < 15) {
                res = AUTH_SUCCESS;
            } else if (roll < 20) {
                usr = NULL;
            } else if (roll < 25) {
                usr = "";
            }

            if (usr == NULL || usr[0] == '\0') {
                test_try_add_event(store, ip, usr, res, (time_t)(ev + 1));
            } else {
                test_add_event(store, ip, usr, res, (time_t)(ev + 1));
            }

            if (res == AUTH_FAILURE && usr != NULL && usr[0] != '\0') {
                size_t cell = (size_t)pi * (size_t)pool_z + (size_t)pz;
                if (B[cell] == 0){
                    ref_first_event_id[cell] = log_store_get_count(store);
                }
                B[cell] = 1;
                ref_attempts[cell]++;
                ip_seen[pi] = 1;
                user_seen[pz] = 1;
            }
        }

        EntityGraphConfig cfg = make_deterministic_config();
        cfg.max_username_degree = rng_range_u32(&seed, 2, 40);
        cfg.min_aa_weight = 0.05 + rng_double_01(&seed) * 1.45;
        cfg.deterministic_key.k0 = xorshift64(&seed);
        cfg.deterministic_key.k1 = xorshift64(&seed);

        EntityGraph *g = entity_graph_build(store, &cfg);
        assert(g != NULL);

        /* Verify vertex and simple bipartite edge counts */
        uint32_t exp_u = 0;
        uint32_t exp_z = 0;
        uint32_t exp_bip = 0;
        for (uint32_t pi = 0; pi < pool_u; pi++) exp_u += ip_seen[pi];
        for (uint32_t pz = 0; pz < pool_z; pz++) exp_z += user_seen[pz];
        for (size_t c = 0; c < grid_cells; c++) exp_bip += B[c];

        assert(entity_graph_ip_count(g) == exp_u);
        assert(entity_graph_user_count(g) == exp_z);
        assert(entity_graph_bip_edge_count(g) == exp_bip);

        if (exp_u == 0) {
            assert(entity_graph_proj_edge_count(g) == 0);
            entity_graph_destroy(g);
            log_store_destroy(store);
            free(B);
            free(ref_attempts);
            free(ip_seen);
            free(ref_first_event_id);
            free(user_seen);
            continue;
        }

        /* Map graph IDs back to generator pool indices */
        uint32_t *g_to_pool_u = malloc((size_t)exp_u * sizeof(*g_to_pool_u));
        uint32_t *g_to_pool_z = malloc((size_t)exp_z * sizeof(*g_to_pool_z));
        double *w_trunc = calloc(exp_z, sizeof(*w_trunc));
        double *w_untrunc = calloc(exp_z, sizeof(*w_untrunc));
        uint8_t *is_hub_trunc = calloc(exp_z, sizeof(*is_hub_trunc));
        assert(g_to_pool_u && g_to_pool_z && w_trunc && w_untrunc && is_hub_trunc);

        for (uint32_t u = 0; u < exp_u; u++) {
            const char *name = entity_graph_ip_name(g, u);
            bool matched = false;
            for (uint32_t pi = 0; pi < pool_u; pi++) {
                if (strcmp(name, ip_pool[pi]) == 0) {
                    g_to_pool_u[u] = pi;
                    matched = true;
                    break;
                }
            }
            assert(matched);
        }

        for (uint32_t z = 0; z < exp_z; z++) {
            const char *name = entity_graph_user_name(g, z);
            bool matched = false;
            for (uint32_t pz = 0; pz < pool_z; pz++) {
                if (strcmp(name, user_pool[pz]) == 0) {
                    g_to_pool_z[z] = pz;
                    matched = true;
                    break;
                }
            }
            assert(matched);

            uint32_t d = 0;
            for (uint32_t pi = 0; pi < pool_u; pi++) {
                d += B[(size_t)pi * (size_t)pool_z + (size_t)g_to_pool_z[z]];
            }
            assert(entity_graph_user_degree(g, z) == d);

            bool stop = oracle_is_stop_user(name, &cfg);
            if (d > 1 && !stop) {
                w_untrunc[z] = 1.0 / log((double)d);
                if (d <= cfg.max_username_degree) {
                    w_trunc[z] = w_untrunc[z];
                } else {
                    is_hub_trunc[z] = 1;
                }
            }
            assert(fabs(entity_graph_user_aa_weight(g, z) - w_trunc[z]) <= 1e-12);
        }

        /* Verify Forward CSR ordering and deduplicated attempt counts */
        for (uint32_t u = 0; u < exp_u; u++) {
            EntityGraphRowView bip_row;
            assert(entity_graph_get_row_by_id(g, u, &bip_row));
            uint32_t pu = g_to_pool_u[u];
            for (uint32_t k = 0; k < bip_row.degree; k++) {
                uint32_t z = bip_row.user_ids[k];
                assert(z < exp_z);
                if (k > 0) {
                    assert(z > bip_row.user_ids[k - 1]);
                }
                size_t cell = (size_t)pu * (size_t)pool_z + (size_t)g_to_pool_z[z];
                assert(bip_row.first_event_ids[k] == ref_first_event_id[cell]);
                LogEventView view = {0};
                assert(log_store_get_event_by_id(store, bip_row.first_event_ids[k], &view));
                assert(view.result == AUTH_FAILURE);
                assert(strcmp(view.ip_address, ip_pool[pu]) == 0);
                assert(strcmp(view.username, user_pool[g_to_pool_z[z]]) == 0);
                assert(B[cell] == 1);
                assert(bip_row.edge_attempts[k] == ref_attempts[cell]);
            }
        }

        /* Invariants 2 & 4: strictly ascending rows, zero self-loops, finite weights */
        const uint32_t *prow = entity_graph_proj_row_ptr(g);
        const uint32_t *pcol = entity_graph_proj_col_idx(g);
        const double *pw = entity_graph_proj_weight(g);
        uint32_t m_proj = entity_graph_proj_edge_count(g);
        assert(prow != NULL);
        assert(prow[0] == 0);
        assert(prow[exp_u] == 2U * m_proj);

        for (uint32_t u = 0; u < exp_u; u++) {
            for (uint32_t k = prow[u]; k < prow[u + 1]; k++) {
                uint32_t peer = pcol[k];
                assert(peer < exp_u);
                assert(peer != u);
                if (k > prow[u]) {
                    assert(peer > pcol[k - 1]);
                }
                assert(isfinite(pw[k]));
                assert(pw[k] >= cfg.min_aa_weight);
            }
        }

        /* Invariants 1, 3, 5: brute-force O(|U|^2 |Z|) oracle check */
        uint32_t oracle_proj_edges = 0;
        for (uint32_t u = 0; u < exp_u; u++) {
            uint32_t pu = g_to_pool_u[u];
            for (uint32_t v = u + 1; v < exp_u; v++) {
                uint32_t pv = g_to_pool_u[v];
                double w_ref = 0.0;
                double w_full = 0.0;
                uint32_t c_uv = 0;

                for (uint32_t z = 0; z < exp_z; z++) {
                    uint32_t pz = g_to_pool_z[z];
                    if (B[(size_t)pu * (size_t)pool_z + (size_t)pz] &&
                        B[(size_t)pv * (size_t)pool_z + (size_t)pz]) {
                        w_ref += w_trunc[z];
                        w_full += w_untrunc[z];
                        c_uv += is_hub_trunc[z];
                    }
                }

                /* Invariant 5: exact hub-truncation error bound */
                double bound = (double)c_uv / log((double)cfg.max_username_degree + 1.0);
                assert((w_full - w_ref) <= bound + 1e-12);

                double w_uv = 0.0;
                double w_vu = 0.0;
                bool has_uv = proj_lookup(g, u, v, &w_uv);
                bool has_vu = proj_lookup(g, v, u, &w_vu);

                /* Invariant 3: bit-exact symmetry */
                assert(has_uv == has_vu);
                if (has_uv) {
                    assert(w_uv == w_vu);
                    assert(isfinite(w_uv));
                }

                /* Invariant 1: weight parity against threshold */
                if (w_ref >= cfg.min_aa_weight) {
                    assert(has_uv);
                    assert(fabs(w_uv - w_ref) <= 1e-12);
                    oracle_proj_edges++;
                } else {
                    assert(!has_uv);
                }
            }
        }
        assert(oracle_proj_edges == m_proj);

        entity_graph_destroy(g);
        log_store_destroy(store);
        free(g_to_pool_u);
        free(g_to_pool_z);
        free(w_trunc);
        free(w_untrunc);
        free(is_hub_trunc);
        free(B);
        free(ref_attempts);
        free(ref_first_event_id);
        free(ip_seen);
        free(user_seen);
    }
}

static void assert_graphs_proj_identical(
    const EntityGraph *a,
    const EntityGraph *b
){
    uint32_t ip_count = entity_graph_ip_count(a);
    uint32_t user_count = entity_graph_user_count(a);
    uint32_t bip_edges = entity_graph_bip_edge_count(a);
    uint32_t proj_edges = entity_graph_proj_edge_count(a);

    assert(ip_count == entity_graph_ip_count(b));
    assert(user_count == entity_graph_user_count(b));
    assert(bip_edges == entity_graph_bip_edge_count(b));
    assert(proj_edges == entity_graph_proj_edge_count(b));

    for (uint32_t u = 0; u < ip_count; u++){
        assert(strcmp(entity_graph_ip_name(a, u), entity_graph_ip_name(b, u)) == 0);
    }

    for (uint32_t z = 0;  z < user_count; z++){
        assert(strcmp(entity_graph_user_name(a, z), entity_graph_user_name(b, z)) == 0);
    }

    const uint32_t *row_a = entity_graph_proj_row_ptr(a);
    const uint32_t *row_b = entity_graph_proj_row_ptr(b);
    assert(row_a != NULL && row_b != NULL);
    for (size_t i = 0; i <= (size_t)ip_count; i++){
        assert(row_a[i] == row_b[i]);
    }

    if (proj_edges > 0){
        const uint32_t *col_a = entity_graph_proj_col_idx(a);
        const uint32_t *col_b = entity_graph_proj_col_idx(b);
        const double *w_a = entity_graph_proj_weight(a);
        const double *w_b = entity_graph_proj_weight(b);
        assert(col_a != NULL && col_b != NULL && w_a != NULL && w_b != NULL);

        size_t directed = (size_t)proj_edges * 2U;
        for (size_t i = 0; i < directed; i++){
            assert(col_a[i] == col_b[i]);
            assert(w_a[i] == w_b[i]);
        }
    }
}

static void test_csprng_key_independence(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    char ip_buf[32];
    char user_buf[32];
    /* 24 IPs and 20 usernames force both interners to resize (> 16) */
    for (uint32_t u = 0; u < 24U; u++) {
        snprintf(ip_buf, sizeof(ip_buf), "10.50.0.%u", (unsigned)u);
        for (uint32_t k = 0; k < 4U; k++) {
            snprintf(user_buf, sizeof(user_buf), "svc_%02u", (unsigned)((u + k) % 20U));
            test_add_event(store, ip_buf, user_buf, AUTH_FAILURE,
                           (time_t)(u * 4U + k + 1U));
        }
    }

     EntityGraphConfig cfg_rand = entity_graph_config_default();
     assert(!cfg_rand.use_deterministic_key);
     EntityGraphConfig cfg_det = make_deterministic_config();

     EntityGraph *g1 = entity_graph_build(store, &cfg_rand);
     EntityGraph *g2 = entity_graph_build(store, &cfg_rand);
     EntityGraph *g3 = entity_graph_build(store, &cfg_det);
     assert(g1 != NULL && g2 != NULL && g3 != NULL);
     assert(entity_graph_proj_edge_count(g1) > 0);

     assert_graphs_proj_identical(g1, g2);
     assert_graphs_proj_identical(g1, g3);

     entity_graph_destroy(g1);
     entity_graph_destroy(g2);
     entity_graph_destroy(g3);
     log_store_destroy(store);

}

static void test_additive_dmax_and_stoplist_boundaries(void) {
    /* Part A: Additive threshold crossing + exact D_max vs D_max + 1 */
    LogStore *store = log_store_create();
    assert(store != NULL);

    /* db_ops (deg 3): A, B, C -> 1/ln(3) ~= 0.9102 */
    test_add_event(store, "10.2.0.1", "db_ops", AUTH_FAILURE, (time_t)1);
    test_add_event(store, "10.2.0.2", "db_ops", AUTH_FAILURE, (time_t)2);
    test_add_event(store, "10.2.0.3", "db_ops", AUTH_FAILURE, (time_t)3);

    /* ops_key (deg 3): A, B, D -> 1/ln(3) ~= 0.9102 */
    test_add_event(store, "10.2.0.1", "ops_key", AUTH_FAILURE, (time_t)4);
    test_add_event(store, "10.2.0.2", "ops_key", AUTH_FAILURE, (time_t)5);
    test_add_event(store, "10.2.0.4", "ops_key", AUTH_FAILURE, (time_t)6);

    /* at_dmax (deg 4 == D_max): active, weight = 1/ln(4) ~= 0.7213 */
    test_add_event(store, "10.3.0.1", "at_dmax", AUTH_FAILURE, (time_t)10);
    test_add_event(store, "10.3.0.2", "at_dmax", AUTH_FAILURE, (time_t)11);
    test_add_event(store, "10.3.0.3", "at_dmax", AUTH_FAILURE, (time_t)12);
    test_add_event(store, "10.3.0.4", "at_dmax", AUTH_FAILURE, (time_t)13);

    /* over_dmax (deg 5 == D_max + 1): truncated, weight = 0.0 */
    test_add_event(store, "10.4.0.1", "over_dmax", AUTH_FAILURE, (time_t)20);
    test_add_event(store, "10.4.0.2", "over_dmax", AUTH_FAILURE, (time_t)21);
    test_add_event(store, "10.4.0.3", "over_dmax", AUTH_FAILURE, (time_t)22);
    test_add_event(store, "10.4.0.4", "over_dmax", AUTH_FAILURE, (time_t)23);
    test_add_event(store, "10.4.0.5", "over_dmax", AUTH_FAILURE, (time_t)24);

    EntityGraphConfig cfg = make_deterministic_config();
    cfg.max_username_degree = 4;
    cfg.min_aa_weight = 1.00;

    EntityGraph *g = entity_graph_build(store, &cfg);
    assert(g != NULL);

    /* Only (10.2.0.1, 10.2.0.2) crosses tau = 1.00 via db_ops + ops_key */
    assert(entity_graph_proj_edge_count(g) == 1);

    uint32_t ua = find_ip_id(g, "10.2.0.1");
    uint32_t ub = find_ip_id(g, "10.2.0.2");
    uint32_t uc = find_ip_id(g, "10.2.0.3");
    uint32_t ud = find_ip_id(g, "10.2.0.4");
    assert(ua != UINT32_MAX && ub != UINT32_MAX && uc != UINT32_MAX && ud != UINT32_MAX);

    double w_ab = 0.0;
    assert(proj_lookup(g, ua, ub, &w_ab));
    assert(fabs(w_ab - (2.0 / log(3.0))) <= 1e-12);
    assert(!proj_lookup(g, ua, uc, NULL));
    assert(!proj_lookup(g, ub, uc, NULL));
    assert(!proj_lookup(g, ua, ud, NULL));
    assert(!proj_lookup(g, ub, ud, NULL));

    /* Exact D_max boundary check */
    uint32_t z_at = find_user_id(g, "at_dmax");
    uint32_t z_over = find_user_id(g, "over_dmax");
    assert(z_at != UINT32_MAX && z_over != UINT32_MAX);
    assert(entity_graph_user_degree(g, z_at) == 4);
    assert(fabs(entity_graph_user_aa_weight(g, z_at) - (1.0 / log(4.0))) <= 1e-12);
    assert(entity_graph_user_degree(g, z_over) == 5);
    assert(entity_graph_user_aa_weight(g, z_over) == 0.0);

    entity_graph_destroy(g);
    log_store_destroy(store);

    /* Part B: Empty stop-list vs stop-list with a NULL slot */
    LogStore *stop_store = log_store_create();
    assert(stop_store != NULL);

    test_add_event(stop_store, "10.5.0.1", "root", AUTH_FAILURE, (time_t)1);
    test_add_event(stop_store, "10.5.0.2", "root", AUTH_FAILURE, (time_t)2);
    test_add_event(stop_store, "10.5.0.1", "admin", AUTH_FAILURE, (time_t)3);
    test_add_event(stop_store, "10.5.0.2", "admin", AUTH_FAILURE, (time_t)4);

    /* B1: Empty stop-list -> "root" stays active (weight > 0) */
    EntityGraphConfig cfg_empty_stop = make_deterministic_config();
    cfg_empty_stop.stop_usernames = NULL;
    cfg_empty_stop.stop_username_count = 0;

    EntityGraph *g_empty = entity_graph_build(stop_store, &cfg_empty_stop);
    assert(g_empty != NULL);
    uint32_t z_root_open = find_user_id(g_empty, "root");
    assert(z_root_open != UINT32_MAX);
    assert(entity_graph_user_aa_weight(g_empty, z_root_open) > 0.0);
    assert(fabs(entity_graph_user_aa_weight(g_empty, z_root_open) - (1.0 / log(2.0))) <= 1e-12);
    entity_graph_destroy(g_empty);

    /* B2: Stop-list with NULL slot -> no crash, both "root" and "admin" zeroed */
    static const char *const stops_with_null[] = {"root", NULL, "admin"};
    EntityGraphConfig cfg_null_slot = make_deterministic_config();
    cfg_null_slot.stop_usernames = stops_with_null;
    cfg_null_slot.stop_username_count = 3;

    EntityGraph *g_null_slot = entity_graph_build(stop_store, &cfg_null_slot);
    assert(g_null_slot != NULL);
    uint32_t z_root_closed = find_user_id(g_null_slot, "root");
    uint32_t z_admin_closed = find_user_id(g_null_slot, "admin");
    assert(z_root_closed != UINT32_MAX && z_admin_closed != UINT32_MAX);
    assert(entity_graph_user_aa_weight(g_null_slot, z_root_closed) == 0.0);
    assert(entity_graph_user_aa_weight(g_null_slot, z_admin_closed) == 0.0);
    assert(entity_graph_proj_edge_count(g_null_slot) == 0);
    entity_graph_destroy(g_null_slot);

    log_store_destroy(stop_store);
}

static void test_collision_flood_abba(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    char username[25];
    for (uint32_t i = 0; i < 4096U; i++) {
        for (uint32_t b = 0; b < 12U; b++) {
            if (((i >> b) & 1U) == 0U) {
                username[2U * b] = 'A';
                username[2U * b + 1U] = 'b';
            } else {
                username[2U * b] = 'B';
                username[2U * b + 1U] = 'A';
            }
        }
        username[24] = '\0';
        test_add_event(store, "10.99.0.1", username, AUTH_FAILURE, (time_t)(i + 1U));
    }

    EntityGraphConfig cfg = make_deterministic_config();
    EntityGraph *g = entity_graph_build(store, &cfg);
    assert(g != NULL);

    assert(entity_graph_ip_count(g) == 1);
    assert(entity_graph_user_count(g) == 4096);
    assert(entity_graph_bip_edge_count(g) == 4096);
    assert(entity_graph_proj_edge_count(g) == 0);

    EntityGraphRowView row;
    assert(entity_graph_get_row_by_id(g, 0, &row));
    assert(row.degree == 4096);

    entity_graph_destroy(g);
    log_store_destroy(store);
}

static void test_kcore_triangle_with_trail(void){   

    uint32_t row_ptr[] = {0, 2, 4, 7, 9, 10};
    uint32_t col_idx[] = {1, 2, 0, 2, 0, 1, 3, 2, 4, 3};
    uint32_t expected[] = {2, 2, 2, 1, 1};

    EntityKCore *kcore_1 = entity_graph_kcore_compute_csr(5U, row_ptr, col_idx);
    assert(kcore_1 != NULL);

    assert(entity_kcore_vertex_count(kcore_1) == 5U);
    assert(entity_kcore_max_core(kcore_1) == 2U);
    const uint32_t *values = entity_kcore_values(kcore_1);
    assert(values != NULL);

    for (uint32_t v = 0U; v <= 4U; v++){
        assert(values[v] == expected[v]);
    }

    for (uint32_t v = 0U; v <= 4U; v++){
        uint32_t junk_variable = UINT32_MAX;
        assert(entity_kcore_get(kcore_1, v, &junk_variable));
        assert(junk_variable == expected[v]);
    }

    uint32_t out = 999U;
    assert(!entity_kcore_get(kcore_1, 5U, &out));
    assert(out == 999U);

    assert(!entity_kcore_get(NULL, 0U, &out));
    assert(out == 999U);

    assert(!entity_kcore_get(kcore_1, 0U, NULL));
    assert(entity_kcore_vertex_count(NULL) == 0U);
    assert(entity_kcore_max_core(NULL) == 0U);
    assert(entity_kcore_values(NULL) == NULL);

    entity_kcore_destroy(NULL);

    entity_kcore_destroy(kcore_1);
}

static void test_kcore_degenerate_graphs(void){

    const uint32_t row_ptr[] = {0U};

    EntityKCore *kcore = entity_graph_kcore_compute_csr(0U, row_ptr, NULL);
    assert(kcore != NULL);
    assert(entity_kcore_vertex_count(kcore) == 0U);
    assert(entity_kcore_max_core(kcore) == 0U);
    assert(entity_kcore_values(kcore) == NULL);

    uint32_t out = 999U;
    assert(!entity_kcore_get(kcore, 0U, &out));
    assert(out == 999U);

    entity_kcore_destroy(kcore);

    const uint32_t row_ptr_2[] = {0U, 0U};
    EntityKCore *kcore_2 = entity_graph_kcore_compute_csr(1U, row_ptr_2, NULL);
    assert(kcore_2 != NULL);

    assert(entity_kcore_vertex_count(kcore_2) == 1U);
    assert(entity_kcore_max_core(kcore_2) == 0U);
    assert(entity_kcore_values(kcore_2) != NULL);
    assert(entity_kcore_values(kcore_2)[0] == 0U);

    uint32_t out_2 = 999U;
    assert(entity_kcore_get(kcore_2, 0U, &out_2));
    assert(out_2 == 0U);

    out_2 = 999U;
    assert(!entity_kcore_get(kcore_2, 1U, &out_2));
    assert(out_2 == 999U);

    entity_kcore_destroy(kcore_2);

    const uint32_t row_ptr_3[] = {0U, 0U, 0U, 0U, 0U, 0U};
    EntityKCore *kcore_3 = entity_graph_kcore_compute_csr(5U, row_ptr_3, NULL);
    assert(kcore_3 != NULL);

    assert(entity_kcore_vertex_count(kcore_3) == 5U);
    assert(entity_kcore_max_core(kcore_3) == 0U);

    assert(entity_kcore_values(kcore_3) != NULL);

    for (uint32_t v = 0U; v <= 4U; v++){
        out = 999U;
        assert(entity_kcore_values(kcore_3)[v] == 0U); 
        assert(entity_kcore_get(kcore_3, v, &out));
        assert(out == 0U);   
    }
    out = 999U;
    assert(!entity_kcore_get(kcore_3, 5U, &out));
    assert(out == 999U);

    entity_kcore_destroy(kcore_3);
}

static void test_kcore_disconnected_components(void){

    const uint32_t row_ptr[] = {0,0,1,2,5,8,11,14};
    const uint32_t col_idx[] = {2, 1, 4, 5, 6, 3, 5, 6, 3, 4, 6, 3, 4, 5};
    uint32_t expected[] = {0,1,1,3,3,3,3};

    EntityKCore *kcore = entity_graph_kcore_compute_csr(7U, row_ptr, col_idx);
    assert(kcore != NULL);
    assert(entity_kcore_vertex_count(kcore) == 7U);
    assert(entity_kcore_max_core(kcore) == 3U);

    for (uint32_t v = 0; v < 7; v++){
        uint32_t out = 999U;
        assert(entity_kcore_values(kcore)[v] == expected[v]);
        assert(entity_kcore_get(kcore, v, &out));
        assert(out == expected[v]);
    }

    entity_kcore_destroy(kcore);
}

static void test_kcore_star_graph(void){

    uint32_t row_ptr[18];
    uint32_t col_idx[32];

    row_ptr[0] = 0U;
    row_ptr[1] = 16U;
    for (uint32_t leaf = 1U; leaf <= 16U; leaf++){
        col_idx[leaf - 1U] = leaf;
        row_ptr[leaf +  1U] = 16U + leaf;
        col_idx[16U + leaf - 1U] = 0U;
    }

    EntityKCore *kcore = entity_graph_kcore_compute_csr(17U, row_ptr, col_idx);
    assert(kcore != NULL);
    assert(entity_kcore_vertex_count(kcore) == 17U);
    assert(entity_kcore_max_core(kcore) == 1U);
    assert(entity_kcore_values(kcore) != NULL);

    for (uint32_t v = 0; v <= 16U; v++){
        uint32_t out = 999U;
        assert(entity_kcore_values(kcore)[v] == 1U);
        assert(entity_kcore_get(kcore, v, &out));
        assert(out == 1U);
    }

    entity_kcore_destroy(kcore);
}

static void test_kcore_malformed_csr_rejected(void){

    assert(entity_graph_kcore_compute_csr(2U, NULL, NULL) == NULL);

    assert(entity_graph_kcore_compute_csr(UINT32_MAX, (uint32_t[]){0} , NULL) == NULL);

    assert(entity_graph_kcore_compute_csr(0U, (uint32_t[]){1}, NULL) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){1,1,1}, NULL) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){0,1,0}, NULL) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){0,2,2}, (uint32_t[]){1,1}) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){0,1,1}, (uint32_t[]){1}) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){0,1,2}, NULL) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){0,1,2}, (uint32_t[]){2, 0}) == NULL);

    assert(entity_graph_kcore_compute_csr(2U, (uint32_t[]){0,1,2}, (uint32_t[]){0,1}) == NULL);

    assert(entity_graph_kcore_compute_csr(3, (uint32_t[]){0,2,4,4}, (uint32_t[]){1,1,0,0}) == NULL);

    assert(entity_graph_kcore_compute_csr(3U, (uint32_t[]){0,2,4,6}, (uint32_t[]){2,1,0,2,0,1}) == NULL);

    assert(entity_graph_kcore_compute_csr(4U, (uint32_t[]){0,1,2,3,4}, (uint32_t[]){1,2,3,0}) == NULL);

    assert(entity_graph_kcore_compute_csr(3U, (uint32_t[]){0,1,1,2}, (uint32_t[]){1,1}) == NULL);
}

static void test_kcore_entity_graph_wrapper_and_lifetime(void){

    assert(entity_graph_kcore_compute(NULL) == NULL);

    LogStore *store = log_store_create();
    assert(store != NULL);

    EntityGraphConfig g1_config = entity_graph_config_default();
    g1_config.use_deterministic_key = true;
    assert(log_store_add(
        store, (time_t)1000, "10.0.0.1", "svc_deploy",
        "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2000, "10.0.0.2", "svc_deploy",
        "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)3000, "10.0.0.3", "svc_deploy",
        "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)3010, "10.0.0.99", "only_me",
        "server1", AUTH_FAILURE
    ));

    EntityGraph *g1 = entity_graph_build(store, &g1_config);
    assert(g1 != NULL);
    assert(entity_graph_ip_count(g1) == 4U);
    assert(entity_graph_proj_edge_count(g1) == 3U);

    uint32_t expected_core[4];
    uint32_t isolated_seen = 0;
    uint32_t triangle_seen = 0;
    const char *ip_to_compare[3] = {"10.0.0.1", "10.0.0.2", "10.0.0.3"};
    for (uint32_t v = 0; v <= 3; v++){
        const char *name = entity_graph_ip_name(g1, v);
        assert(name != NULL);

        if (strcmp(name, "10.0.0.99") == 0){
            expected_core[v] = 0U;
            isolated_seen++;
        }

        for (uint32_t u = 0; u < 3; u++){
            if (strcmp(name, ip_to_compare[u]) == 0){
                expected_core[v] = 2U;
                triangle_seen++;
            }
        }
    }

    assert(isolated_seen == 1U);
    assert(triangle_seen == 3U);
    
    EntityKCore *kcore = entity_graph_kcore_compute(g1);
    assert(kcore != NULL);

    entity_graph_destroy(g1);
    log_store_destroy(store);

    assert(entity_kcore_vertex_count(kcore) == 4U);
    assert(entity_kcore_max_core(kcore) == 2U);
    assert(entity_kcore_values(kcore) != NULL);

    for (uint32_t v = 0; v <= 3; v++){
        uint32_t out = 999U;
        assert(entity_kcore_values(kcore)[v] == expected_core[v]);
        assert(entity_kcore_get(kcore, v, &out));
        assert(out == expected_core[v]);
    }

    entity_kcore_destroy(kcore);
}

static uint64_t prng_next(uint64_t *state) {
    *state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = *state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static uint32_t prng_bounded(uint64_t *state, uint32_t bound) {
    assert(bound > 0U);
    return (uint32_t)(prng_next(state) % (uint64_t)bound);
}

static void adj_add_edge(bool *adj, uint32_t n, uint32_t u, uint32_t v) {
    if (adj == NULL || u == v || u >= n || v >= n) {
        return;
    }
    adj[(size_t)u * (size_t)n + (size_t)v] = true;
    adj[(size_t)v * (size_t)n + (size_t)u] = true;
}

static void shuffle_u32(uint64_t *rng, uint32_t *arr, uint32_t n) {
    for (uint32_t i = n; i > 1U; i--) {
        uint32_t j = prng_bounded(rng, i);
        uint32_t tmp = arr[i - 1U];
        arr[i - 1U] = arr[j];
        arr[j] = tmp;
    }
}

static void csr_build_from_adj(
    uint32_t n, const bool *adj,
    uint32_t **out_row_ptr, uint32_t **out_col_idx
) {
    uint32_t *row_ptr = calloc((size_t)n + 1U, sizeof(*row_ptr));
    assert(row_ptr != NULL);

    if (n == 0U) {
        *out_row_ptr = row_ptr;
        *out_col_idx = NULL;
        return;
    }

    uint32_t offset = 0U;
    for (uint32_t v = 0U; v < n; v++) {
        row_ptr[v] = offset;
        for (uint32_t u = 0U; u < n; u++) {
            if (adj[(size_t)v * (size_t)n + (size_t)u]) {
                offset++;
            }
        }
    }
    row_ptr[n] = offset;

    if (offset == 0U) {
        *out_row_ptr = row_ptr;
        *out_col_idx = NULL;
        return;
    }

    uint32_t *col_idx = malloc((size_t)offset * sizeof(*col_idx));
    assert(col_idx != NULL);

    uint32_t cursor = 0U;
    for (uint32_t v = 0U; v < n; v++) {
        for (uint32_t u = 0U; u < n; u++) {
            if (adj[(size_t)v * (size_t)n + (size_t)u]) {
                col_idx[cursor++] = u;
            }
        }
    }
    assert(cursor == offset);

    *out_row_ptr = row_ptr;
    *out_col_idx = col_idx;
}

static void kcore_reference_oracle(
    uint32_t vertex_count, const uint32_t *row_ptr,
    const uint32_t *col_idx, uint32_t *core_ref
) {
    if (vertex_count == 0U) {
        return;
    }

    bool *removed = calloc((size_t)vertex_count, sizeof(*removed));
    assert(removed != NULL);

    uint32_t remaining = vertex_count;
    uint32_t k = 1U;

    while (remaining > 0U) {
        bool changed = false;
        do {
            changed = false;
            for (uint32_t v = 0U; v < vertex_count; v++) {
                if (removed[v]) {
                    continue;
                }
                uint32_t active_deg = 0U;
                uint32_t start = row_ptr[v];
                uint32_t end = row_ptr[(size_t)v + 1U];
                for (uint32_t e = start; e < end; e++) {
                    if (!removed[col_idx[e]]) {
                        active_deg++;
                    }
                }
                if (active_deg < k) {
                    removed[v] = true;
                    core_ref[v] = k - 1U;
                    remaining--;
                    changed = true;
                }
            }
        } while (changed);
        k++;
    }

    free(removed);
}

/* ============================================================================
 * Checkpoint 3.2: Graph Family Generators & 500-Seed Differential Fuzz Suite
 * ============================================================================ */

static void gen_erdos_renyi(
    uint64_t *rng, bool *adj, uint32_t n, uint32_t prob_per_thousand
) {
    for (uint32_t u = 0U; u < n; u++) {
        for (uint32_t v = u + 1U; v < n; v++) {
            if (prng_bounded(rng, 1000U) < prob_per_thousand) {
                adj_add_edge(adj, n, u, v);
            }
        }
    }
}

static void gen_barabasi_albert(uint64_t *rng, bool *adj, uint32_t n) {
    if (n < 2U) {
        return;
    }

    uint32_t m0 = 2U + prng_bounded(rng, 4U); /* 2..5 */
    if (m0 >= n) {
        m0 = n - 1U;
    }
    uint32_t m_attach = 1U + prng_bounded(rng, m0); /* 1..m0 */

    /* Max edges for n <= 200, m0 <= 5 is 10 + 195*5 = 985 => <= 1970 stubs */
    uint32_t stubs[2048];
    uint32_t stub_count = 0U;

    for (uint32_t u = 0U; u < m0; u++) {
        for (uint32_t v = u + 1U; v < m0; v++) {
            adj_add_edge(adj, n, u, v);
            assert(stub_count + 2U <= 2048U);
            stubs[stub_count++] = u;
            stubs[stub_count++] = v;
        }
    }

    for (uint32_t v = m0; v < n; v++) {
        uint32_t chosen[5];
        uint32_t picked = 0U;

        while (picked < m_attach) {
            uint32_t target = 0U;
            bool found = false;

            for (uint32_t attempt = 0U; attempt < 64U; attempt++) {
                uint32_t cand = stubs[prng_bounded(rng, stub_count)];
                if (cand >= v) {
                    continue;
                }
                bool dup = false;
                for (uint32_t c = 0U; c < picked; c++) {
                    if (chosen[c] == cand) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    target = cand;
                    found = true;
                    break;
                }
            }

            if (!found) {
                for (uint32_t cand = 0U; cand < v; cand++) {
                    bool dup = false;
                    for (uint32_t c = 0U; c < picked; c++) {
                        if (chosen[c] == cand) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        target = cand;
                        found = true;
                        break;
                    }
                }
            }

            assert(found);
            chosen[picked++] = target;
        }

        for (uint32_t c = 0U; c < picked; c++) {
            adj_add_edge(adj, n, v, chosen[c]);
            assert(stub_count + 2U <= 2048U);
            stubs[stub_count++] = v;
            stubs[stub_count++] = chosen[c];
        }
    }
}

static void gen_planted_clique(uint64_t *rng, bool *adj, uint32_t n) {
    if (n < 3U) {
        gen_erdos_renyi(rng, adj, n, 250U);
        return;
    }

    uint32_t perm[200];
    assert(n <= 200U);
    for (uint32_t i = 0U; i < n; i++) {
        perm[i] = i;
    }
    shuffle_u32(rng, perm, n);

    uint32_t max_clique = n < 25U ? n : 25U;
    uint32_t c_size = 3U + prng_bounded(rng, max_clique - 2U);

    for (uint32_t i = 0U; i < c_size; i++) {
        for (uint32_t j = i + 1U; j < c_size; j++) {
            adj_add_edge(adj, n, perm[i], perm[j]);
        }
    }

    /* Sparse random background noise */
    gen_erdos_renyi(rng, adj, n, 30U);
}

static void gen_structured_block(
    uint64_t *rng, bool *adj, uint32_t n,
    const uint32_t *verts, uint32_t bsz, uint32_t shape
) {
    if (bsz <= 1U) {
        return;
    }

    switch (shape % 5U) {
        case 0U: /* Path */
            for (uint32_t i = 0U; i + 1U < bsz; i++) {
                adj_add_edge(adj, n, verts[i], verts[i + 1U]);
            }
            break;
        case 1U: /* Cycle */
            for (uint32_t i = 0U; i + 1U < bsz; i++) {
                adj_add_edge(adj, n, verts[i], verts[i + 1U]);
            }
            if (bsz >= 3U) {
                adj_add_edge(adj, n, verts[bsz - 1U], verts[0]);
            }
            break;
        case 2U: /* Complete K_bsz */
            for (uint32_t i = 0U; i < bsz; i++) {
                for (uint32_t j = i + 1U; j < bsz; j++) {
                    adj_add_edge(adj, n, verts[i], verts[j]);
                }
            }
            break;
        case 3U: /* Star K_{1, bsz-1} */
            for (uint32_t i = 1U; i < bsz; i++) {
                adj_add_edge(adj, n, verts[0], verts[i]);
            }
            break;
        default: /* Sparse ER inside block */
            for (uint32_t i = 0U; i < bsz; i++) {
                for (uint32_t j = i + 1U; j < bsz; j++) {
                    if (prng_bounded(rng, 100U) < 15U) {
                        adj_add_edge(adj, n, verts[i], verts[j]);
                    }
                }
            }
            break;
    }
}

static void gen_disconnected_union(uint64_t *rng, bool *adj, uint32_t n) {
    if (n == 0U) {
        return;
    }

    uint32_t perm[200];
    assert(n <= 200U);
    for (uint32_t i = 0U; i < n; i++) {
        perm[i] = i;
    }
    shuffle_u32(rng, perm, n);

    uint32_t max_blocks = n < 5U ? n : 5U;
    uint32_t num_blocks = 1U + prng_bounded(rng, max_blocks);
    uint32_t pos = 0U;

    for (uint32_t b = 0U; b < num_blocks && pos < n; b++) {
        uint32_t rem_verts = n - pos;
        uint32_t rem_blocks = num_blocks - b;
        uint32_t bsz = rem_verts;

        if (rem_blocks > 1U) {
            uint32_t max_bsz = rem_verts - (rem_blocks - 1U);
            bsz = 1U + prng_bounded(rng, max_bsz);
        }

        uint32_t shape = prng_bounded(rng, 6U); /* 5 => isolated block */
        if (shape < 5U) {
            /* Keep complete sub-blocks moderate so O(n^3) oracle stays fast */
            if (shape == 2U && bsz > 35U) {
                shape = 4U;
            }
            gen_structured_block(rng, adj, n, &perm[pos], bsz, shape);
        }
        pos += bsz;
    }
}

static void verify_universal_invariants(
    uint32_t n, const uint32_t *row_ptr, const uint32_t *col_idx,
    const EntityKCore *kcore
) {
    uint32_t max_core = entity_kcore_max_core(kcore);
    const uint32_t *cores = entity_kcore_values(kcore);

    if (n == 0U) {
        assert(max_core == 0U);
        assert(cores == NULL);
        return;
    }
    assert(cores != NULL);

    /* Universal Invariant 1: every v has >= core[v] neighbors with core[u] >= core[v] */
    for (uint32_t v = 0U; v < n; v++) {
        uint32_t support = 0U;
        uint32_t start = row_ptr[v];
        uint32_t end = row_ptr[(size_t)v + 1U];
        for (uint32_t e = start; e < end; e++) {
            if (cores[col_idx[e]] >= cores[v]) {
                support++;
            }
        }
        assert(support >= cores[v]);
    }

    /* Universal Invariant 2: for every k in [0, max_core], H_k has min internal degree >= k */
    for (uint32_t k = 0U; k <= max_core; k++) {
        for (uint32_t v = 0U; v < n; v++) {
            if (cores[v] < k) {
                continue;
            }
            uint32_t internal_deg = 0U;
            uint32_t start = row_ptr[v];
            uint32_t end = row_ptr[(size_t)v + 1U];
            for (uint32_t e = start; e < end; e++) {
                if (cores[col_idx[e]] >= k) {
                    internal_deg++;
                }
            }
            assert(internal_deg >= k);
        }
    }
}

static void test_kcore_differential_fuzz_500_seeds(void) {
    for (uint32_t seed = 0U; seed < 500U; seed++) {
        uint64_t rng = 0x5EED8200ULL ^ ((uint64_t)seed * 0x9E3779B97F4A7C15ULL);
        uint32_t family = seed % 10U;
        uint32_t n = 0U;

        switch (family) {
            case 0U: /* ER sparse */
                n = 1U + prng_bounded(&rng, 200U);
                break;
            case 1U: /* ER medium */
                n = 1U + prng_bounded(&rng, 160U);
                break;
            case 2U: /* ER dense */
                n = 1U + prng_bounded(&rng, 90U);
                break;
            case 3U:
            case 4U: /* Barabasi-Albert */
                n = 4U + prng_bounded(&rng, 197U);
                break;
            case 5U:
            case 6U: /* Planted clique + noise */
                n = 5U + prng_bounded(&rng, 196U);
                break;
            case 7U: /* Structured single shape (path/cycle/complete/star/empty) */
                if ((seed / 10U) % 5U == 0U) {
                    n = 0U; /* Explicit empty graph seeds */
                } else {
                    n = 1U + prng_bounded(&rng, 70U);
                }
                break;
            default: /* 8, 9: Disconnected unions + occasional zero-edge */
                n = 2U + prng_bounded(&rng, 199U);
                break;
        }

        bool *adj = NULL;
        if (n > 0U) {
            adj = calloc((size_t)n * (size_t)n, sizeof(*adj));
            assert(adj != NULL);
        }

        switch (family) {
            case 0U:
                gen_erdos_renyi(&rng, adj, n, 40U);
                break;
            case 1U:
                gen_erdos_renyi(&rng, adj, n, 200U);
                break;
            case 2U:
                gen_erdos_renyi(&rng, adj, n, 750U);
                break;
            case 3U:
            case 4U:
                gen_barabasi_albert(&rng, adj, n);
                break;
            case 5U:
            case 6U:
                gen_planted_clique(&rng, adj, n);
                break;
            case 7U:
                if (n > 0U) {
                    uint32_t perm[200];
                    for (uint32_t i = 0U; i < n; i++) {
                        perm[i] = i;
                    }
                    shuffle_u32(&rng, perm, n);
                    uint32_t shape = (seed / 10U) % 4U; /* path/cycle/complete/star */
                    gen_structured_block(&rng, adj, n, perm, n, shape);
                }
                break;
            case 8U:
                if ((seed / 10U) % 5U != 0U) {
                    /* Every 5th seed in family 8 stays zero-edge intentionally */
                    gen_disconnected_union(&rng, adj, n);
                }
                break;
            default:
                gen_disconnected_union(&rng, adj, n);
                break;
        }

        uint32_t *row_ptr = NULL;
        uint32_t *col_idx = NULL;
        csr_build_from_adj(n, adj, &row_ptr, &col_idx);

        EntityKCore *kcore = entity_graph_kcore_compute_csr(n, row_ptr, col_idx);
        assert(kcore != NULL);
        assert(entity_kcore_vertex_count(kcore) == n);

        uint32_t *core_ref = NULL;
        if (n > 0U) {
            core_ref = calloc((size_t)n, sizeof(*core_ref));
            assert(core_ref != NULL);
        }

        kcore_reference_oracle(n, row_ptr, col_idx, core_ref);

        uint32_t ref_max = 0U;
        const uint32_t *cores = entity_kcore_values(kcore);
        if (n == 0U) {
            assert(cores == NULL);
        } else {
            assert(cores != NULL);
            for (uint32_t v = 0U; v < n; v++) {
                assert(cores[v] == core_ref[v]);
                if (core_ref[v] > ref_max) {
                    ref_max = core_ref[v];
                }
            }
        }
        assert(entity_kcore_max_core(kcore) == ref_max);

        verify_universal_invariants(n, row_ptr, col_idx, kcore);

        entity_kcore_destroy(kcore);
        free(core_ref);
        free(col_idx);
        free(row_ptr);
        free(adj);
    }
}

/* ============================================================================
 * Checkpoint 3.3: End-to-End Sentinel Security Scenarios
 * ============================================================================ */

static void test_kcore_security_low_and_slow_spray(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    /*
     * 12 coordinated bots (198.51.100.1 .. .12), ONLY 2 failed attempts each,
     * spaced 30 minutes apart (beating every M1-M7 count/burst/targeting rule).
     *
     * Four non-hub corporate accounts, each touched by exactly 6 bots
     * (Adamic-Adar weight = 1 / ln(6) ~= 0.558 >= 0.50):
     *   svc_deploy : bots 0..5
     *   db_backup  : bots 6..11
     *   ci_runner  : bots 0..2, 6..8
     *   billing_ro : bots 3..5, 9..11
     *
     * Resulting G_proj on the 12 bots is a connected 8-regular graph => core = 8.
     */
    const char *first_target[12] = {
        "svc_deploy", "svc_deploy", "svc_deploy",
        "svc_deploy", "svc_deploy", "svc_deploy",
        "db_backup",  "db_backup",  "db_backup",
        "db_backup",  "db_backup",  "db_backup"
    };
    const char *second_target[12] = {
        "ci_runner",  "ci_runner",  "ci_runner",
        "billing_ro", "billing_ro", "billing_ro",
        "ci_runner",  "ci_runner",  "ci_runner",
        "billing_ro", "billing_ro", "billing_ro"
    };

    for (uint32_t b = 0U; b < 12U; b++) {
        char ip[32];
        int written = snprintf(ip, sizeof(ip), "198.51.100.%u", (unsigned)(b + 1U));
        assert(written > 0 && (size_t)written < sizeof(ip));

        assert(log_store_add(
            store, (time_t)(10000 + (long)b * 60L), ip,
            first_target[b], "bastion01", AUTH_FAILURE
        ));
        assert(log_store_add(
            store, (time_t)(11800 + (long)b * 60L), ip,
            second_target[b], "bastion01", AUTH_FAILURE
        ));
    }

    /* 10 uncoordinated internet scanners hitting universal hub "root" */
    for (uint32_t s = 0U; s < 10U; s++) {
        char ip[32];
        int written = snprintf(ip, sizeof(ip), "203.0.113.%u", (unsigned)(s + 1U));
        assert(written > 0 && (size_t)written < sizeof(ip));

        assert(log_store_add(
            store, (time_t)(20000 + (long)s * 10L), ip,
            "root", "bastion01", AUTH_FAILURE
        ));
    }

    EntityGraphConfig cfg = entity_graph_config_default();
    EntityGraph *graph = entity_graph_build(store, &cfg);
    assert(graph != NULL);
    assert(entity_graph_ip_count(graph) == 22U);
    assert(entity_graph_proj_edge_count(graph) == 48U);

    EntityKCore *kcore = entity_graph_kcore_compute(graph);
    assert(kcore != NULL);
    assert(entity_kcore_vertex_count(kcore) == 22U);
    assert(entity_kcore_max_core(kcore) == 8U);

    uint32_t bots_verified = 0U;
    uint32_t scanners_verified = 0U;

    for (uint32_t v = 0U; v < 22U; v++) {
        const char *name = entity_graph_ip_name(graph, v);
        assert(name != NULL);

        uint32_t core_val = UINT32_MAX;
        assert(entity_kcore_get(kcore, v, &core_val));

        if (strncmp(name, "198.51.100.", 11U) == 0) {
            assert(core_val == 8U);
            bots_verified++;
        } else if (strncmp(name, "203.0.113.", 10U) == 0) {
            assert(core_val == 0U);
            scanners_verified++;
        } else {
            assert(false);
        }
    }

    assert(bots_verified == 12U);
    assert(scanners_verified == 10U);

    entity_kcore_destroy(kcore);
    entity_graph_destroy(graph);
    log_store_destroy(store);
}

static void test_kcore_security_star_hub_blind_spot(void) {
    LogStore *store = log_store_create();
    assert(store != NULL);

    /*
     * 1 master recon IP probes 12 distinct corporate accounts.
     * 12 single-shot residential proxies each hit 1 of those accounts.
     * Each account has degree 2 (weight = 1 / ln(2) ~= 1.44 >= 0.50),
     * producing an exact star graph K_{1,12} in G_proj.
     */
    const uint32_t spoke_count = 12U;
    const char *hub_ip = "192.0.2.1";

    for (uint32_t i = 0U; i < spoke_count; i++) {
        char acct[32];
        char proxy_ip[32];

        int w1 = snprintf(acct, sizeof(acct), "corp_acct_%u", (unsigned)i);
        int w2 = snprintf(proxy_ip, sizeof(proxy_ip), "192.0.2.%u", (unsigned)(100U + i));
        assert(w1 > 0 && (size_t)w1 < sizeof(acct));
        assert(w2 > 0 && (size_t)w2 < sizeof(proxy_ip));

        assert(log_store_add(
            store, (time_t)(30000 + (long)i * 5L), hub_ip,
            acct, "bastion01", AUTH_FAILURE
        ));
        assert(log_store_add(
            store, (time_t)(31000 + (long)i * 5L), proxy_ip,
            acct, "bastion01", AUTH_FAILURE
        ));
    }

    EntityGraphConfig cfg = entity_graph_config_default();
    EntityGraph *graph = entity_graph_build(store, &cfg);
    assert(graph != NULL);
    assert(entity_graph_ip_count(graph) == spoke_count + 1U);
    assert(entity_graph_proj_edge_count(graph) == spoke_count);

    EntityKCore *kcore = entity_graph_kcore_compute(graph);
    assert(kcore != NULL);
    assert(entity_kcore_vertex_count(kcore) == spoke_count + 1U);
    assert(entity_kcore_max_core(kcore) == 1U);

    bool hub_found = false;
    for (uint32_t v = 0U; v < spoke_count + 1U; v++) {
        const char *name = entity_graph_ip_name(graph, v);
        assert(name != NULL);

        uint32_t core_val = UINT32_MAX;
        assert(entity_kcore_get(kcore, v, &core_val));
        assert(core_val == 1U);

        if (strcmp(name, hub_ip) == 0) {
            hub_found = true;
        }
    }
    assert(hub_found);

    entity_kcore_destroy(kcore);
    entity_graph_destroy(graph);
    log_store_destroy(store);
}

static void assert_articulation_result(
    const EntityArticulation *art,
    uint32_t expected_n, uint32_t *expected_verts,
    uint32_t expected_count
){

    assert(art != NULL);
    assert(entity_articulation_vertex_count(art) == expected_n);
    assert(entity_articulation_count(art) == expected_count);

    if (expected_n == 0) assert(entity_articulation_flags(art) == NULL);
    else assert(entity_articulation_flags(art) != NULL);

    if (expected_count == 0) assert(entity_articulation_vertices(art) == NULL);
    else {
        assert(entity_articulation_vertices(art) != NULL);
        for (uint32_t i = 0U; i < expected_count; i++){
            assert(entity_articulation_vertices(art)[i] == expected_verts[i]);
            if (i > 0){
                assert(entity_articulation_vertices(art)[i] > entity_articulation_vertices(art)[i - 1]);
            }
        }
    }

    uint32_t exp_idx = 0U;
    bool expected_cut = false;

    for (uint32_t v = 0U; v < expected_n; v++){
        if (exp_idx < expected_count && expected_verts[exp_idx] == v){
            expected_cut = true;
            exp_idx++;
        } else {
            expected_cut = false;
        }

        if (expected_cut == true) assert(entity_articulation_flags(art)[v] == 1);
        else if (expected_cut == false) assert(entity_articulation_flags(art)[v] == 0);

        bool got = !expected_cut;
        assert(entity_articulation_is_cut(art, v, &got) == true);
        assert(got == expected_cut);
    }

    assert(exp_idx == expected_count);

    bool sentinel = true;
    assert(entity_articulation_is_cut(art, expected_n, &sentinel) == false);
    assert(sentinel == true);

    sentinel = false;
    assert(entity_articulation_is_cut(art, UINT32_MAX, &sentinel) == false);
    assert(sentinel == false);

    assert(entity_articulation_is_cut(art, 0, NULL) == false);
}

static void check_csr_articulation(
    uint32_t vertex_count, uint32_t *row_ptr, uint32_t *col_idx,
    uint32_t *expected_verts, uint32_t expected_count
){
    EntityArticulation *art = entity_graph_articulation_compute_csr(
        vertex_count, row_ptr, col_idx
    );

    assert_articulation_result(art, vertex_count, expected_verts, expected_count);

    entity_articulation_destroy(art);
}

static void test_articulation_null_and_degenerate(void){

    entity_articulation_destroy(NULL);
    assert(entity_articulation_vertex_count(NULL) == 0);
    assert(entity_articulation_count(NULL) == 0);
    assert(entity_articulation_flags(NULL) == NULL);
    assert(entity_articulation_vertices(NULL) == NULL);
    
    bool sentinel = true;
    assert(entity_articulation_is_cut(NULL, 0, &sentinel) == false);
    assert(sentinel == true);

    assert(entity_graph_articulation_compute(NULL) == NULL);

    check_csr_articulation(0, (uint32_t[]){0}, NULL, NULL, 0);
    check_csr_articulation(4, (uint32_t[]){0, 0, 0, 0, 0}, NULL, NULL, 0);
    check_csr_articulation(1, (uint32_t[]){0, 0}, NULL, NULL, 0);
    check_csr_articulation(2, (uint32_t[]){0, 1, 2}, (uint32_t[]){1, 0}, NULL, 0);
    check_csr_articulation(3, (uint32_t[]){0, 2, 4, 6}, (uint32_t[]){1, 2, 0, 2, 0, 1}, NULL , 0);
}

static void test_articulation_deterministic_topologies(void){

    check_csr_articulation(2, (uint32_t[]){0, 1, 2}, (uint32_t[]){1, 0}, NULL, 0);
    check_csr_articulation(3, (uint32_t[]){0, 2, 3, 4}, (uint32_t[]){1, 2, 0, 0}, (uint32_t[]){0}, 1);
    check_csr_articulation(6, (uint32_t[]){0, 5, 6, 7, 8, 9, 10}, 
    (uint32_t[]){1, 2, 3, 4, 5, 0, 0, 0, 0, 0}, (uint32_t[]){0}, 1);
    check_csr_articulation(5, (uint32_t[]){0, 1, 5, 6, 7, 8},
    (uint32_t[]){1, 0, 2, 3, 4, 1, 1, 1}, (uint32_t[]){1}, 1);
    check_csr_articulation(5, (uint32_t[]){0, 2, 6, 8, 10, 12},
    (uint32_t[]){1, 2, 0, 2, 3, 4, 0, 1, 1, 4, 1, 3}, (uint32_t[]){1}, 1);
    check_csr_articulation(6, (uint32_t[]){0, 2, 4, 8, 10, 13, 14},
    (uint32_t[]){1, 2, 0, 2, 0, 1, 3, 4, 2, 4, 2, 3, 5, 4}, (uint32_t[]){2, 4}, 2);
    check_csr_articulation(7, (uint32_t[]){0, 2, 4, 6, 7, 9, 10, 10},
    (uint32_t[]){1, 2, 0, 2, 0, 1, 4, 3, 5, 4}, (uint32_t[]){4}, 1);
}

static void test_articulation_wrapper_and_lifetime(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(
        store, (time_t)1000, "10.0.0.1",
        "svc_alpha", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)1060, "10.0.0.2",
        "svc_alpha", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2000, "10.0.0.2",
        "svc_beta", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2020, "10.0.0.3",
        "svc_beta", "host1", AUTH_FAILURE
    ));

    EntityGraphConfig config = entity_graph_config_default();

    EntityGraph *graph = entity_graph_build(store, &config); 
    assert(graph != NULL);
    assert(entity_graph_ip_count(graph) == 3U);
    assert(entity_graph_proj_edge_count(graph) == 2U);

    uint32_t pivot_id = UINT32_MAX;
    for (uint32_t v = 0U; v < 3U; v++){
        const char *ip_name = entity_graph_ip_name(graph, v);
        assert(ip_name != NULL);
        if (strcmp(ip_name, "10.0.0.2") == 0){
            pivot_id = v;
        }
    }

    assert(pivot_id != UINT32_MAX);

    EntityArticulation *art = entity_graph_articulation_compute(graph);
    assert(art != NULL);

    entity_graph_destroy(graph);
    log_store_destroy(store);

    assert_articulation_result(art, 3U, &pivot_id, 1U);
    entity_articulation_destroy(art);

    /* Empty EntityGraph wrapper (ip_count == 0, proj_col_idx == NULL) */
    {
        LogStore *empty_store = log_store_create();
        assert(empty_store != NULL);

        EntityGraph *empty_graph = entity_graph_build(empty_store, &config);
        assert(empty_graph != NULL);
        assert(entity_graph_ip_count(empty_graph) == 0U);
        assert(entity_graph_proj_edge_count(empty_graph) == 0U);

        EntityArticulation *empty_art = entity_graph_articulation_compute(empty_graph);
        entity_graph_destroy(empty_graph);
        log_store_destroy(empty_store);

        assert_articulation_result(empty_art, 0U, NULL, 0U);
        entity_articulation_destroy(empty_art);
    }

    /* Zero-edge EntityGraph wrapper (3 isolated "root"-only scanners, proj_col_idx == NULL) */
    {
        LogStore *zero_store = log_store_create();
        assert(zero_store != NULL);
        assert(log_store_add(zero_store, (time_t)3000, "198.51.100.10", "root", "h1", AUTH_FAILURE));
        assert(log_store_add(zero_store, (time_t)3001, "198.51.100.11", "root", "h1", AUTH_FAILURE));
        assert(log_store_add(zero_store, (time_t)3002, "198.51.100.12", "root", "h1", AUTH_FAILURE));

        EntityGraph *zero_graph = entity_graph_build(zero_store, &config);
        assert(zero_graph != NULL);
        assert(entity_graph_ip_count(zero_graph) == 3U);
        assert(entity_graph_proj_edge_count(zero_graph) == 0U);

        EntityArticulation *zero_art = entity_graph_articulation_compute(zero_graph);
        entity_graph_destroy(zero_graph);
        log_store_destroy(zero_store);

        assert_articulation_result(zero_art, 3U, NULL, 0U);
        entity_articulation_destroy(zero_art);
    }
}

static void test_articulation_malformed_csr_rejected(void){

    assert(entity_graph_articulation_compute_csr(1, NULL, NULL) == NULL);
    assert(entity_graph_articulation_compute_csr(UINT32_MAX, (const uint32_t[]){0}, NULL) == NULL);
    assert(entity_graph_articulation_compute_csr(0, (const uint32_t[]){1}, NULL) == NULL);
    assert(entity_graph_articulation_compute_csr(2, (const uint32_t[]){1, 1, 1}, NULL) == NULL);
    assert(entity_graph_articulation_compute_csr(3, (const uint32_t[]){0, 1, 0, 0},
    NULL) == NULL);
    assert(entity_graph_articulation_compute_csr(2, (const uint32_t[]){0, 2, 2},
    (const uint32_t[]){0, 1}) == NULL);
    assert(entity_graph_articulation_compute_csr(2, (const uint32_t[]){0, 1, 1},
    (const uint32_t[]){1}) == NULL);
    assert(entity_graph_articulation_compute_csr(2, (const uint32_t[]){0, 1, 2},
    NULL) == NULL);
    assert(entity_graph_articulation_compute_csr(2, (const uint32_t[]){0, 1, 2},
    (const uint32_t[]){2, 0}) == NULL);
    assert(entity_graph_articulation_compute_csr(2, (const uint32_t[]){0, 1, 2},
    (const uint32_t[]){0, 1}) == NULL);
    assert(entity_graph_articulation_compute_csr(3, (const uint32_t[]){0, 2, 4, 4},
    (const uint32_t[]){1, 1, 0, 0}) == NULL);
    assert(entity_graph_articulation_compute_csr(3, (const uint32_t[]){0, 2, 3, 4},
    (const uint32_t[]){2, 1, 0, 0}) == NULL);
    assert(entity_graph_articulation_compute_csr(3, (const uint32_t[]){0, 1, 2, 2},
    (const uint32_t[]){2, 0}) == NULL);
    assert(entity_graph_articulation_compute_csr(3, (const uint32_t[]){0, 1, 2, 4},
    (const uint32_t[]){1, 2, 0, 1}) == NULL);
}

static uint64_t art_fuzz_next_u64(uint64_t *state){
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static uint32_t art_fuzz_u32(uint64_t *state, uint32_t bound){
    assert(bound > 0U);
    return (uint32_t)(art_fuzz_next_u64(state) % (uint64_t)bound);
}

static void art_adj_add_edge(uint8_t adj[60][60], uint32_t u, uint32_t v){
    if (u == v){
        return;
    }
    adj[u][v] = 1U;
    adj[v][u] = 1U;
}

static uint32_t count_components_without(
    uint32_t n,
    const uint32_t *row_ptr,
    const uint32_t *col_idx,
    uint32_t skipped_v
){
    if (n == 0U){
        return 0U;
    }
    assert(n <= 64U);

    uint8_t visited[64];
    uint32_t queue[64];
    memset(visited, 0, sizeof(visited));

    uint32_t components = 0U;

    for (uint32_t s = 0U; s < n; s++){
        if (s == skipped_v || visited[s] != 0U){
            continue;
        }

        components++;
        visited[s] = 1U;

        uint32_t head = 0U;
        uint32_t tail = 0U;
        queue[tail++] = s;

        while (head < tail){
            uint32_t u = queue[head++];
            uint32_t start = row_ptr[u];
            uint32_t end = row_ptr[(size_t)u + 1U];

            for (uint32_t k = start; k < end; k++){
                uint32_t w = col_idx[k];
                if (w == skipped_v || visited[w] != 0U){
                    continue;
                }
                visited[w] = 1U;
                queue[tail++] = w;
            }
        }
    }

    return components;
}

static void test_articulation_fuzz_500_seeds(void){
    uint8_t adj[60][60];
    uint32_t perm[60];
    uint32_t row_ptr[61];
    uint32_t col_idx[60 * 59];
    uint32_t expected_verts[60];

    for (uint32_t seed = 0U; seed < 500U; seed++){
        uint64_t rng = 0x51a7f00d12345678ULL ^ ((uint64_t)seed * 0x9e3779b97f4a7c15ULL);
        uint32_t n = 0U;

        if (seed == 0U){
            n = 0U;
        } else if (seed == 1U){
            n = 1U;
        } else {
            n = 2U + art_fuzz_u32(&rng, 59U); /* [2, 60] */
        }

        memset(adj, 0, sizeof(adj));

        for (uint32_t i = 0U; i < n; i++){
            perm[i] = i;
        }
        for (uint32_t i = n; i > 1U; i--){
            uint32_t j = art_fuzz_u32(&rng, i);
            uint32_t tmp = perm[i - 1U];
            perm[i - 1U] = perm[j];
            perm[j] = tmp;
        }

        if (n >= 2U){
            uint32_t bucket = seed % 7U;

            if (bucket == 0U){
                /* Sparse random: edge probability ~1.5/n to 3.0/n */
                uint32_t thresh = (15000U + art_fuzz_u32(&rng, 15001U)) / n;
                if (thresh > 9500U){
                    thresh = 9500U;
                }
                for (uint32_t u = 0U; u < n; u++){
                    for (uint32_t v = u + 1U; v < n; v++){
                        if (art_fuzz_u32(&rng, 10000U) < thresh){
                            art_adj_add_edge(adj, u, v);
                        }
                    }
                }
            } else if (bucket == 1U){
                /* Medium random: 15% to 35% */
                uint32_t thresh = 1500U + art_fuzz_u32(&rng, 2001U);
                for (uint32_t u = 0U; u < n; u++){
                    for (uint32_t v = u + 1U; v < n; v++){
                        if (art_fuzz_u32(&rng, 10000U) < thresh){
                            art_adj_add_edge(adj, u, v);
                        }
                    }
                }
            } else if (bucket == 2U){
                /* Dense random: 60% to 95% */
                uint32_t thresh = 6000U + art_fuzz_u32(&rng, 3501U);
                for (uint32_t u = 0U; u < n; u++){
                    for (uint32_t v = u + 1U; v < n; v++){
                        if (art_fuzz_u32(&rng, 10000U) < thresh){
                            art_adj_add_edge(adj, u, v);
                        }
                    }
                }
            } else if (bucket == 3U || bucket == 4U){
                /* Random tree, plus 1-5 extra chords in bucket 4 */
                for (uint32_t i = 1U; i < n; i++){
                    uint32_t p = art_fuzz_u32(&rng, i);
                    art_adj_add_edge(adj, perm[i], perm[p]);
                }
                if (bucket == 4U){
                    uint32_t chords = 1U + art_fuzz_u32(&rng, 5U);
                    for (uint32_t c = 0U; c < chords; c++){
                        uint32_t u = art_fuzz_u32(&rng, n);
                        uint32_t v = art_fuzz_u32(&rng, n);
                        art_adj_add_edge(adj, u, v);
                    }
                }
            } else if (bucket == 5U){
                /* Random star or double-star + optional chords */
                if (n >= 4U && art_fuzz_u32(&rng, 2U) == 1U){
                    art_adj_add_edge(adj, perm[0], perm[1]);
                    for (uint32_t i = 2U; i < n; i++){
                        uint32_t hub = art_fuzz_u32(&rng, 2U);
                        art_adj_add_edge(adj, perm[hub], perm[i]);
                    }
                } else {
                    for (uint32_t i = 1U; i < n; i++){
                        art_adj_add_edge(adj, perm[0], perm[i]);
                    }
                }
                uint32_t extra = art_fuzz_u32(&rng, 3U);
                for (uint32_t c = 0U; c < extra; c++){
                    uint32_t u = art_fuzz_u32(&rng, n);
                    uint32_t v = art_fuzz_u32(&rng, n);
                    art_adj_add_edge(adj, u, v);
                }
            } else {
                /* Multi-component forest of paths/cycles/cliques + optional single bridges */
                uint32_t blocks = 2U + art_fuzz_u32(&rng, 3U);
                if (blocks > n){
                    blocks = n;
                }

                uint32_t block_starts[4];
                uint32_t block_ends[4];
                uint32_t base = n / blocks;
                uint32_t rem = n % blocks;
                uint32_t cur = 0U;

                for (uint32_t b = 0U; b < blocks; b++){
                    uint32_t len = base + (b < rem ? 1U : 0U);
                    uint32_t start = cur;
                    uint32_t end = cur + len;
                    block_starts[b] = start;
                    block_ends[b] = end;
                    cur = end;

                    if (len == 2U){
                        art_adj_add_edge(adj, perm[start], perm[start + 1U]);
                    } else if (len >= 3U){
                        uint32_t shape = art_fuzz_u32(&rng, 3U);
                        if (shape == 0U || shape == 1U){
                            for (uint32_t i = start; i + 1U < end; i++){
                                art_adj_add_edge(adj, perm[i], perm[i + 1U]);
                            }
                            if (shape == 1U){
                                art_adj_add_edge(adj, perm[end - 1U], perm[start]);
                            }
                        } else {
                            for (uint32_t i = start; i < end; i++){
                                for (uint32_t j = i + 1U; j < end; j++){
                                    art_adj_add_edge(adj, perm[i], perm[j]);
                                }
                            }
                        }
                    }
                }

                for (uint32_t b = 0U; b + 1U < blocks; b++){
                    if (art_fuzz_u32(&rng, 2U) == 0U){
                        uint32_t len_a = block_ends[b] - block_starts[b];
                        uint32_t len_b = block_ends[b + 1U] - block_starts[b + 1U];
                        uint32_t ia = block_starts[b] + art_fuzz_u32(&rng, len_a);
                        uint32_t ib = block_starts[b + 1U] + art_fuzz_u32(&rng, len_b);
                        art_adj_add_edge(adj, perm[ia], perm[ib]);
                    }
                }
            }
        }

        /* Convert symmetric adjacency matrix into strictly ascending CSR */
        row_ptr[0] = 0U;
        uint32_t pos = 0U;
        for (uint32_t u = 0U; u < n; u++){
            for (uint32_t v = 0U; v < n; v++){
                if (adj[u][v] != 0U){
                    col_idx[pos++] = v;
                }
            }
            row_ptr[u + 1U] = pos;
        }

        uint32_t *csr_cols = (pos > 0U) ? col_idx : NULL;

        /* Brute-force connectivity oracle: v is cut iff c(G - v) > c(G) */
        uint32_t base_components = count_components_without(n, row_ptr, csr_cols, UINT32_MAX);
        uint32_t expected_count = 0U;

        for (uint32_t v = 0U; v < n; v++){
            uint32_t without_v = count_components_without(n, row_ptr, csr_cols, v);
            if (without_v > base_components){
                expected_verts[expected_count++] = v;
            }
        }

        check_csr_articulation(
            n,
            row_ptr,
            csr_cols,
            (expected_count > 0U) ? expected_verts : NULL,
            expected_count
        );
    }
}

static void test_articulation_deep_path_stress(void){
    const uint32_t n = 200000U;
    const size_t half_edges = (size_t)(n - 1U) * 2U;
    const uint32_t expected_count = n - 2U;

    uint32_t *row_ptr = malloc(((size_t)n + 1U) * sizeof(*row_ptr));
    uint32_t *col_idx = malloc(half_edges * sizeof(*col_idx));
    uint32_t *expected_verts = malloc((size_t)expected_count * sizeof(*expected_verts));
    assert(row_ptr != NULL && col_idx != NULL && expected_verts != NULL);

    row_ptr[0] = 0U;
    uint32_t cursor = 0U;
    for (uint32_t v = 0U; v < n; v++){
        if (v > 0U){
            col_idx[cursor++] = v - 1U;
        }
        if (v + 1U < n){
            col_idx[cursor++] = v + 1U;
        }
        row_ptr[(size_t)v + 1U] = cursor;
    }
    assert((size_t)cursor == half_edges);

    for (uint32_t i = 0U; i < expected_count; i++){
        expected_verts[i] = i + 1U;
    }

    check_csr_articulation(n, row_ptr, col_idx, expected_verts, expected_count);

    free(expected_verts);
    free(col_idx);
    free(row_ptr);
}

static void test_articulation_security_pivot_and_redundancy(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(
        store, (time_t)1000, "10.0.1.1",
        "deploy_west", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)1060, "10.0.1.2",
        "deploy_west", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2000, "10.0.1.3",
        "deploy_west", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2020, "10.0.9.9",
        "deploy_west", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2030, "10.0.2.1",
        "deploy_east", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2080, "10.0.2.2",
        "deploy_east", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)3020, "10.0.2.3",
        "deploy_east", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)3090, "10.0.9.9",
        "deploy_east", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)3000, "10.0.1.1",
        "root", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)2070, "10.0.2.1",
        "root", "host1", AUTH_FAILURE
    ));


    EntityGraphConfig config = entity_graph_config_default();
    EntityGraph *graph = entity_graph_build(store, &config);

    assert(graph != NULL);
    assert(entity_graph_ip_count(graph) == 7U);
    assert(entity_graph_proj_edge_count(graph) == 12U);

    uint32_t pivot_id = UINT32_MAX;
    for (uint32_t v = 0U; v < 7U; v++){
        const char *ip_name = entity_graph_ip_name(graph, v);
        assert(ip_name != NULL);

        if (strcmp(ip_name, "10.0.9.9") == 0){
            pivot_id = v;
        }
    }

    assert(pivot_id != UINT32_MAX);

    EntityArticulation *art = entity_graph_articulation_compute(graph);
    assert(art != NULL);

    assert_articulation_result(art, 7U, &pivot_id, 1U);

    entity_articulation_destroy(art);
    entity_graph_destroy(graph);

    assert(log_store_add(
        store, (time_t)4010, "10.0.1.1",
        "sync_peer", "host1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)4060, "10.0.2.1",
        "sync_peer", "host1", AUTH_FAILURE
    ));

    EntityGraph *graph_new = entity_graph_build(store, &config);
    assert(graph_new != NULL);

    assert(entity_graph_ip_count(graph_new) == 7U);
    assert(entity_graph_proj_edge_count(graph_new) == 13U);

    EntityArticulation *art_new = entity_graph_articulation_compute(graph_new);
    assert(art_new != NULL);

    assert_articulation_result(art_new, 7U, NULL, 0U);

    entity_articulation_destroy(art_new);
    entity_graph_destroy(graph_new);
    log_store_destroy(store);
}

static void test_articulation_security_star_hub_blind_spot(void){
    LogStore *store = log_store_create();
    assert(store != NULL);

    /* Exact K_{1,12}: hub 192.0.2.1 connected to 12 leaves via unique deg-2 users */
    char ip_buf[32];
    char user_buf[32];
    for (uint32_t i = 1U; i <= 12U; i++){
        int wi = snprintf(ip_buf, sizeof(ip_buf), "192.0.2.%u", (unsigned)(i + 1U));
        int wu = snprintf(user_buf, sizeof(user_buf), "spoke_user_%02u", (unsigned)i);
        assert(wi > 0 && (size_t)wi < sizeof(ip_buf));
        assert(wu > 0 && (size_t)wu < sizeof(user_buf));

        assert(log_store_add(store, (time_t)(1000 + (long)(i * 2U)),
                             "192.0.2.1", user_buf, "srv1", AUTH_FAILURE));
        assert(log_store_add(store, (time_t)(1001 + (long)(i * 2U)),
                             ip_buf, user_buf, "srv1", AUTH_FAILURE));
    }

    EntityGraphConfig config = entity_graph_config_default();
    EntityGraph *graph = entity_graph_build(store, &config);
    assert(graph != NULL);
    assert(entity_graph_ip_count(graph) == 13U);
    assert(entity_graph_proj_edge_count(graph) == 12U);

    /* Confirm M8.2 k-core cannot separate hub from leaves (max_core == 1) */
    EntityKCore *kcore = entity_graph_kcore_compute(graph);
    assert(kcore != NULL);
    assert(entity_kcore_vertex_count(kcore) == 13U);
    assert(entity_kcore_max_core(kcore) == 1U);
    entity_kcore_destroy(kcore);

    uint32_t hub_id = UINT32_MAX;
    for (uint32_t v = 0U; v < entity_graph_ip_count(graph); v++){
        const char *name = entity_graph_ip_name(graph, v);
        assert(name != NULL);
        if (strcmp(name, "192.0.2.1") == 0){
            hub_id = v;
        }
    }
    assert(hub_id != UINT32_MAX);

    /* Confirm M8.3 isolates exclusively 192.0.2.1 */
    EntityArticulation *art = entity_graph_articulation_compute(graph);
    assert_articulation_result(art, 13U, &hub_id, 1U);
    entity_articulation_destroy(art);
    entity_graph_destroy(graph);

    /* Phase 2: add isolated degree-0 "root"-only scanner IPs */
    assert(log_store_add(store, (time_t)2000, "198.51.100.1", "root", "srv1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2001, "198.51.100.2", "root", "srv1", AUTH_FAILURE));

    EntityGraph *graph_with_scanners = entity_graph_build(store, &config);
    assert(graph_with_scanners != NULL);
    assert(entity_graph_ip_count(graph_with_scanners) == 15U);
    assert(entity_graph_proj_edge_count(graph_with_scanners) == 12U);

    uint32_t hub_id_2 = UINT32_MAX;
    for (uint32_t v = 0U; v < entity_graph_ip_count(graph_with_scanners); v++){
        const char *name = entity_graph_ip_name(graph_with_scanners, v);
        assert(name != NULL);
        if (strcmp(name, "192.0.2.1") == 0){
            hub_id_2 = v;
        }
    }
    assert(hub_id_2 != UINT32_MAX);

    EntityArticulation *art_scanners = entity_graph_articulation_compute(graph_with_scanners);
    assert_articulation_result(art_scanners, 15U, &hub_id_2, 1U);

    entity_articulation_destroy(art_scanners);
    entity_graph_destroy(graph_with_scanners);
    log_store_destroy(store);
}

int main(void) {
    test_config_and_validation();
    test_empty_and_filtered_store();
    test_stage1_hand_worked();
    test_stage2_multi_username_and_threshold();
    test_duplicate_suppression_svc_git();
    test_csprng_key_independence();
    test_additive_dmax_and_stoplist_boundaries();
    test_collision_flood_abba();
    test_dense_matrix_oracle_500_trials();
    test_kcore_triangle_with_trail();
    test_kcore_degenerate_graphs();
    test_kcore_disconnected_components();
    test_kcore_star_graph();
    test_kcore_malformed_csr_rejected();
    test_kcore_entity_graph_wrapper_and_lifetime();
    test_kcore_differential_fuzz_500_seeds();
    test_kcore_security_low_and_slow_spray();
    test_kcore_security_star_hub_blind_spot();
    test_articulation_null_and_degenerate();
    test_articulation_deterministic_topologies();
    test_articulation_wrapper_and_lifetime();
    test_articulation_malformed_csr_rejected();
    test_articulation_fuzz_500_seeds();
    test_articulation_deep_path_stress();
    test_articulation_security_pivot_and_redundancy();
    test_articulation_security_star_hub_blind_spot();

    printf("All EntityGraph tests passed (including 500-trial dense oracle).\n");
    return 0;
}