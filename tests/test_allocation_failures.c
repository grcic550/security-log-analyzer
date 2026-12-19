#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

#include "entries.h"
#include "ip_table.h"
#include "ip_table_oa.h"
#include "event_index.h"
#include "ip_heap.h"
#include "detector.h"
#include "entity_graph.h"

#define OOM_SWEEP_MAX_K 10000

static size_t allocations_until_failure = 0;
static bool fail_next_realloc = false;

static void reset_alloc_failures(void){
    allocations_until_failure = 0;
    fail_next_realloc = false;
}

static void fail_on_nth_any_alloc(size_t n) {
    reset_alloc_failures();
    assert(n > 0);
    allocations_until_failure = n;
}

static bool should_fail_any_alloc(void){
    if (allocations_until_failure > 0){
        allocations_until_failure--;

        if (allocations_until_failure == 0){
            return true;
        }
    }

    return false;
}

void *__real_malloc(size_t size);
void *__real_realloc(void *ptr, size_t size);
void *__real_calloc(size_t nmemb, size_t size);

void *__wrap_calloc(size_t nmemb, size_t size){
    if (should_fail_any_alloc()){
        errno = ENOMEM;
        return NULL;
    }

    return __real_calloc(nmemb, size);
}

void *__wrap_malloc(size_t size) {
    if (should_fail_any_alloc()){
        errno = ENOMEM;
        return NULL;
    }

    return __real_malloc(size);
}

void *__wrap_realloc(void *ptr, size_t size) {

    if(fail_next_realloc){
        fail_next_realloc = false;
        errno = ENOMEM;
        return NULL;
    }

    if (should_fail_any_alloc()){
        errno = ENOMEM;
        return NULL;
    }

    return __real_realloc(ptr, size);
}

static void test_malloc_failure(size_t failure_number) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "2026-11-14T10:15:00 192.168.1.20 LOGIN_FAILED";

    ParseIssue issue = PARSE_ISSUE_NONE;

    fail_on_nth_any_alloc(failure_number);

    assert(!log_store_parse_simple_line(store, line, TIMESTAMP_UTC, 0, 0, &issue));

    assert(issue == PARSE_ISSUE_STORAGE_FAILURE);
    assert(log_store_get_count(store) == 0);
    assert(allocations_until_failure == 0);

    log_store_destroy(store);
}

static void test_store_realloc_failure(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *initial_lines[8] = {"2026-11-14T10:00:00 192.168.1.10 LOGIN_SUCCESS",
                                    "2026-11-14T10:01:00 192.168.1.11 LOGIN_SUCCESS",
                                    "2026-11-14T10:02:00 192.168.1.12 LOGIN_SUCCESS",
                                    "2026-11-14T10:03:00 192.168.1.13 LOGIN_SUCCESS",
                                    "2026-11-14T10:04:00 192.168.1.14 LOGIN_SUCCESS",
                                    "2026-11-14T10:05:00 192.168.1.15 LOGIN_SUCCESS",
                                    "2026-11-14T10:06:00 192.168.1.16 LOGIN_SUCCESS",
                                    "2026-11-14T10:07:00 192.168.1.17 LOGIN_SUCCESS"};

    ParseIssue issue = PARSE_ISSUE_NONE;

    for (size_t i = 0; i < 8; i++) {
        assert(log_store_parse_simple_line(store, initial_lines[i], TIMESTAMP_UTC, 0, 0, &issue));
    }

    const char *ninth_line = "2026-11-14T10:15:00 192.168.1.20 LOGIN_FAILED";

    fail_next_realloc = true;

    assert(!log_store_parse_simple_line(store, ninth_line, TIMESTAMP_UTC, 0, 0, &issue));

    assert(issue == PARSE_ISSUE_STORAGE_FAILURE);
    assert(log_store_get_count(store) == 8);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 0);

    fail_next_realloc = false;

    assert(log_store_parse_simple_line(store, ninth_line, TIMESTAMP_UTC, 0, 0, &issue));

    assert(issue == PARSE_ISSUE_NONE);
    assert(log_store_get_count(store) == 9);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 1);

    log_store_destroy(store);
}

static void test_ssh_malloc_failure(size_t failure_number) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "Nov 14 10:15:00 server1 sshd[1234]: "
                       "Failed password for root from "
                       "192.168.1.20 port 52341 ssh2";

    ParseIssue issue = PARSE_ISSUE_NONE;

    fail_on_nth_any_alloc(failure_number);

    assert(log_store_parse_ssh_line(store, line, 2026, TIMESTAMP_UTC, 0, 0, &issue) == PARSE_ERROR);

    assert(issue == PARSE_ISSUE_STORAGE_FAILURE);
    assert(log_store_get_count(store) == 0);
    assert(allocations_until_failure == 0);

    log_store_destroy(store);
}

static void test_ip_table_malloc_failure(size_t failure_number) {

    IpTable *table = ip_table_create(2);
    assert(table != NULL);

    fail_on_nth_any_alloc(failure_number);

    assert(!ip_table_insert(table, "192.168.1.20"));
    assert(ip_table_get_count(table, "192.168.1.20") == 0);
    assert(allocations_until_failure == 0);

    ip_table_destroy(table);
}

static void test_oom_table_ip_table_create_and_resize_sweep(void){

    static const char *const ips[4] = {
        "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"
    };
    size_t failures = 0;

    for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
        fail_on_nth_any_alloc(k);
        IpTable *table = ip_table_create(2);
        if (table == NULL){
            reset_alloc_failures();
            failures++;
            continue;
        }

        bool failed = false;
        size_t inserted = 0;
        for (size_t i = 0; i < 4; i++){
            if (!ip_table_insert(
                table, ips[i]
            )){
                reset_alloc_failures();
                failed = true;
                failures++;

                assert(ip_table_size(table) == inserted);
                for (size_t j = 0; j < inserted; j++){
                    assert(ip_table_get_count(table, ips[j]) == 1);
                }
                assert(ip_table_get_count(table, ips[i]) == 0);
                break;
            }
            inserted++;
        }

        reset_alloc_failures();
        if (!failed){
            assert(ip_table_size(table) == 4);
            for (size_t i = 0; i < 4; i++){
                assert(ip_table_get_count(table, ips[i]) == 1);
            }
            ip_table_destroy(table);
            break;
        }

        ip_table_destroy(table);
        assert(k < OOM_SWEEP_MAX_K);
    }

    assert(failures >= 2);
}

static void test_oom_ip_table_oa_create_insert_resize_sweep(void){

    static const char *const ips[6] = {
        "10.1.0.1", "10.1.0.2", "10.1.0.3", "10.1.0.4",
        "10.1.0.5", "10.1.0.6"
    };

    size_t failures = 0;

    for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
        fail_on_nth_any_alloc(k);
        IpTableOA *table = ip_table_oa_create(2);
        if (table == NULL){
            reset_alloc_failures();
            failures++;
            continue;
        }

        bool failed = false;
        size_t inserted = 0;
        for (size_t i = 0; i < 6; i++){
            if (!ip_table_oa_insert(table, ips[i])){
                reset_alloc_failures();
                failed = true;
                failures++;
                assert(ip_table_oa_size(table) == inserted);
                for (size_t j = 0; j < inserted; j++){
                    assert(ip_table_oa_get_count(table, ips[j]) == 1);
                }
                assert(ip_table_oa_get_count(table, ips[i]) == 0);
                break;
            }
            inserted++;
        }

        reset_alloc_failures();
        if (!failed){
            assert(ip_table_oa_size(table) == 6);
            for (size_t i = 0; i < 6; i++){
                assert(ip_table_oa_get_count(table, ips[i]) == 1);
            }
            ip_table_oa_destroy(table);
            break;
        }
        ip_table_oa_destroy(table);
        assert(k < OOM_SWEEP_MAX_K);
    }

    assert(failures >= 2);
}

static void test_oom_event_index_sweep(void){

    static const char *const users[20] = {
        "root", "root", "root", "root", "root",
        "u01", "u02", "u03", "u04", "u05",
        "u06", "u07", "u08", "u09", "u10",
        "u11", "u12", "u13", "u14", "u15"
    };
    size_t failures = 0;

    for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
        fail_on_nth_any_alloc(k);
        EventIndex *idx = event_index_create(8);
        if (idx == NULL){
            reset_alloc_failures();
            failures++;
            continue;
        }

        bool failed = false;
        size_t added = 0;
        for (size_t i = 0; i < 20; i++){
            if (!event_index_add(idx, users[i], i + 1)){
                reset_alloc_failures();
                failed = true;
                failures++;

                size_t expected_root = (added < 5) ? added : 5;
                size_t root_count = 0;
                const size_t *ids = NULL;
                if (expected_root > 0){
                    assert(event_index_get(idx, "root", &ids, &root_count));
                    assert(ids != NULL && root_count == expected_root);
                }
                break;
            }
            added++;
        }

        reset_alloc_failures();
        if (!failed){
            size_t root_count = 0;
            const size_t *ids = NULL;
            assert(event_index_get(idx, "root", &ids, &root_count));
            assert(ids != NULL && root_count == 5);
            event_index_destroy(idx);
            break;
        }

        event_index_destroy(idx);
        assert(k < OOM_SWEEP_MAX_K);
    }

    assert(failures >= 2);
}

static void test_oom_ip_min_heap_sweep(void) {
    reset_alloc_failures();
    IpTable *table = ip_table_create(16);
    assert(table != NULL);

    char ip_buf[32];
    for (size_t i = 1; i <= 10; i++){
        snprintf(ip_buf, sizeof(ip_buf), "192.51.100.%zu", i);
        for (size_t c = 0; c < i; c++){
            assert(ip_table_insert(table, ip_buf));
        }
    }

    size_t failures = 0;
    for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
        IpRankEntry top[5] = {0};
        size_t out_count = 0;

        fail_on_nth_any_alloc(k);
        bool ok = ip_heap_top_k_from_table(table, 5, top, &out_count);
        reset_alloc_failures();

        if (!ok){
            failures++;
            assert(out_count == 0);
            assert(k < OOM_SWEEP_MAX_K);
            continue;
        }

        assert(out_count == 5);
        assert(top[0].ip_address != NULL);
        assert(top[0].failed_attempts == 10);
        break;
    }

    ip_table_destroy(table);
    assert(failures > 0);
}

typedef struct {
    size_t callback_count;
} AlertCountCtx;

static void count_alert_cb(const CountAlert *alert, void *context){
    (void)alert;
    AlertCountCtx *ctx = context;
    ctx->callback_count++;
}

static void burst_alert_cb(const BurstAlert *alert, void *context){
    (void)alert;
    AlertCountCtx *ctx = context;
    ctx->callback_count++;
}

static void cross_host_alert_cb(const CrossHostAlert *alert, void *context){
    (void)alert;
    AlertCountCtx *ctx = context;
    ctx->callback_count++;
}

static void distributed_alert_cb(const DistributedAccountAlert *alert, void *context){
    (void)alert;
    AlertCountCtx *ctx = context;
    ctx->callback_count++;
}

static void account_targeting_alert_cb(const AccountTargetingAlert *alert, void *context){
    (void)alert;
    AlertCountCtx *ctx = context;
    ctx->callback_count++;
}

static LogStore *build_rich_detector_store(void){

    reset_alloc_failures();
    LogStore *store = log_store_create();
    assert(store != NULL);

    char ip_buf[32];
    char user_buf[32];
    static const char *const hosts[3] = {"web1", "web2", "db1"};

    for (int ep = 0; ep < 2; ep++){
        time_t base_t = (ep == 0) ? 1000 : 5000;
        for (int a = 1; a <= 6; a++){
            snprintf(ip_buf, sizeof(ip_buf), "203.0.113.%d", a);

            int reps = (a == 1) ? 12 : 3;
            for (int r = 0; r < reps; r++){
                const char *host = hosts[r % 3];
                assert(log_store_add_with_source(
                    store, base_t + r, ip_buf, "root",
                    host, AUTH_FAILURE, 0, 10 + (size_t)r
                ));
            }
        }
    }

    for (int ep = 0; ep < 2; ep++){
        time_t base_t = (ep == 0) ? 2000 : 6000;
        for (int u = 0; u < 20; u++){
            snprintf(user_buf, sizeof(user_buf), "target_%02d", u);
            assert(log_store_add_with_source(
                store, base_t + u, "192.168.100.10", user_buf,
                hosts[u % 2], AUTH_FAILURE, 0, 20 + (size_t)u
            ));
        }
    }

    for (int i = 1; i <= 18; i++){
        snprintf(ip_buf, sizeof(ip_buf), "192.0.2.%d", i);
        assert(log_store_add_with_source(
            store, 3000 + i, ip_buf, "admin", "db1", AUTH_FAILURE,
            0, 30 + (size_t)i
        ));
    }

    return store;
}

static void test_oom_all_five_detectors_sweep(void){

    LogStore *store = build_rich_detector_store();
    assert(store != NULL);

    IpTable *table = ip_table_create(8);
    assert(table != NULL);

    assert(detector_populate_ip_table(table, store));

    /*5a. detector_find_count_alerts*/
    
    {
        size_t failures = 0;
        for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
            AlertCountCtx ctx = {0};
            size_t alerts_found = 0;

            fail_on_nth_any_alloc(k);
            bool ok = detector_find_count_alerts(
                table, 5, count_alert_cb, &ctx, &alerts_found
            );
            reset_alloc_failures();

            if (!ok){
                failures++;
                assert(k < OOM_SWEEP_MAX_K);
                continue;
            }

            assert(alerts_found > 0 && ctx.callback_count == alerts_found);
            break;
        }
        assert(failures > 0);
    }

    /*5b. detector_find_burst_alerts_in_store*/

    {
        size_t failures = 0;
        for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
            AlertCountCtx ctx = {0};
            size_t alerts_found = 0;

            fail_on_nth_any_alloc(k);
            bool ok = detector_find_burst_alerts_in_store(
                store, 5, 60.0, burst_alert_cb, &ctx, &alerts_found
            );
            reset_alloc_failures();

            if (!ok){
                failures++;
                assert(k < OOM_SWEEP_MAX_K);
                continue;
            }
            assert(alerts_found > 0 && ctx.callback_count == alerts_found);
            break;
        }
        assert(failures > 0);
    }

    /*5c. detector_find_account_targeting_in_store*/

    {
        size_t failures = 0;
        for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
            AlertCountCtx ctx = {0};
            size_t alerts_found = 0;

            fail_on_nth_any_alloc(k);
            bool ok = detector_find_account_targeting_in_store(
                store, 5, 60.0, account_targeting_alert_cb, &ctx, &alerts_found
            );
            reset_alloc_failures();

            if (!ok){
                failures++;
                assert(k < OOM_SWEEP_MAX_K);
                continue;
            }
            assert(alerts_found > 0 && ctx.callback_count == alerts_found);
            break;
        }
        assert(failures > 0);
    }

    /*5d. detector_find_distributed_account_in_store*/

    {
        size_t failures = 0;
        for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
            AlertCountCtx ctx = {0};
            size_t alerts_found = 0;

            fail_on_nth_any_alloc(k);
            bool ok = detector_find_distributed_account_in_store(
                store, 5, 60.0, distributed_alert_cb, &ctx, &alerts_found
            );
            reset_alloc_failures();

            if (!ok){
                failures++;
                assert(ctx.callback_count == 0);
                assert(alerts_found == 0);
                assert(k < OOM_SWEEP_MAX_K);
                continue;
            }
            assert(alerts_found > 0 && ctx.callback_count == alerts_found);
            break;
        }
        assert(failures > 0);
    }
    /*5e. detector_find_cross_host_in_store*/

    {
        size_t failures = 0;
        for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++){
            AlertCountCtx ctx = {0};
            size_t alerts_found = 0;

            fail_on_nth_any_alloc(k);
            bool ok = detector_find_cross_host_in_store(
                store, 3, 60.0, cross_host_alert_cb, &ctx, &alerts_found
            );
            reset_alloc_failures();

            if (!ok){
                failures++;
                assert(k < OOM_SWEEP_MAX_K);
                continue;
            }
            assert(alerts_found > 0 && ctx.callback_count == alerts_found);
            break;
        }
        assert(failures > 0);
    }

    ip_table_destroy(table);
    log_store_destroy(store);
}

static void test_oom_entity_graph_sweep(void) {
    EntityGraphConfig cfg = entity_graph_config_default();
    cfg.use_deterministic_key = true;
    cfg.deterministic_key.k0 = 0x0706050403020100ULL;
    cfg.deterministic_key.k1 = 0x0f0e0d0c0b0a0908ULL;

    /* ---------------------------------------------------------------------
     * Sweep A: empty LogStore (graph + interners + 3 empty row_ptr arrays)
     * --------------------------------------------------------------------- */
    LogStore *empty_store = log_store_create();
    assert(empty_store != NULL);

    size_t empty_failures = 0;
    bool empty_succeeded = false;

    for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++) {
        fail_on_nth_any_alloc(k);
        EntityGraph *g = entity_graph_build(empty_store, &cfg);
        reset_alloc_failures(); /* match reset call in test_oom_ip_min_heap_sweep */

        if (g == NULL) {
            empty_failures++;
        } else {
            assert(entity_graph_ip_count(g) == 0);
            assert(entity_graph_user_count(g) == 0);
            assert(entity_graph_bip_edge_count(g) == 0);
            assert(entity_graph_proj_edge_count(g) == 0);
            assert(entity_graph_proj_row_ptr(g) != NULL);
            assert(entity_graph_proj_row_ptr(g)[0] == 0);
            entity_graph_destroy(g);
            empty_succeeded = true;
            break;
        }
    }

    assert(empty_succeeded);
    assert(empty_failures >= 4);
    log_store_destroy(empty_store);

    /* ---------------------------------------------------------------------
     * Sweep B: rich LogStore (24 IPs, 24 usernames, 96 failures, 72 proj edges)
     * --------------------------------------------------------------------- */
    LogStore *rich_store = log_store_create();
    assert(rich_store != NULL);

    char ip_buf[32];
    char user_buf[32];
    for (uint32_t z = 0; z < 24U; z++) {
        snprintf(user_buf, sizeof(user_buf), "svc_%02u", (unsigned)z);
        for (uint32_t offset = 0; offset < 4U; offset++) {
            uint32_t u = (z + offset) % 24U;
            snprintf(ip_buf, sizeof(ip_buf), "10.9.0.%u", (unsigned)u);
            bool ok = log_store_add(rich_store, (time_t)(z * 4U + offset + 1U),
                                    ip_buf, user_buf, "test-host", AUTH_FAILURE);
            assert(ok);
        }
    }

    size_t rich_failures = 0;
    bool rich_succeeded = false;

    for (size_t k = 1; k <= OOM_SWEEP_MAX_K; k++) {
        fail_on_nth_any_alloc(k);
        EntityGraph *g = entity_graph_build(rich_store, &cfg);
        reset_alloc_failures(); /* match reset call in test_oom_ip_min_heap_sweep */

        if (g == NULL) {
            rich_failures++;
        } else {
            assert(entity_graph_ip_count(g) == 24);
            assert(entity_graph_user_count(g) == 24);
            assert(entity_graph_bip_edge_count(g) == 96);
            assert(entity_graph_proj_edge_count(g) == 72);
            entity_graph_destroy(g);
            rich_succeeded = true;
            break;
        }
    }

    assert(rich_succeeded);
    assert(rich_failures >= 20);
    log_store_destroy(rich_store);
}

static void run_kcore_oom_sweep(
    const EntityGraph *graph,
    uint32_t expected_vertices,
    uint32_t expected_max_core,
    size_t min_expected_allocs
) {
    bool succeeded = false;

    for (size_t k = 1; k <= 64; k++) {
        fail_on_nth_any_alloc(k);
        EntityKCore *kcore = entity_graph_kcore_compute(graph);
        reset_alloc_failures();

        if (kcore != NULL) {
            assert(k > min_expected_allocs);
            assert(entity_kcore_vertex_count(kcore) == expected_vertices);
            assert(entity_kcore_max_core(kcore) == expected_max_core);
            entity_kcore_destroy(kcore);
            succeeded = true;
            break;
        }
    }

    assert(succeeded);
}

static void test_oom_entity_kcore_sweeps(void) {
    EntityGraphConfig cfg = entity_graph_config_default();

    /* Sweep A: Empty EntityGraph (n = 0) -> 1 alloc (EntityKCore header) */
    {
        LogStore *store = log_store_create();
        assert(store != NULL);

        EntityGraph *graph = entity_graph_build(store, &cfg);
        assert(graph != NULL);
        assert(entity_graph_ip_count(graph) == 0U);

        run_kcore_oom_sweep(graph, 0U, 0U, 1);

        entity_graph_destroy(graph);
        log_store_destroy(store);
    }

    /* Sweep B: Zero-edge EntityGraph (n = 5, m = 0) -> 2 allocs (kcore + deg) */
    {
        LogStore *store = log_store_create();
        assert(store != NULL);

        for (uint32_t i = 0U; i < 5U; i++) {
            char ip[32];
            char user[32];
            int w1 = snprintf(ip, sizeof(ip), "10.9.0.%u", (unsigned)(i + 1U));
            int w2 = snprintf(user, sizeof(user), "uniq_user_%u", (unsigned)i);
            assert(w1 > 0 && (size_t)w1 < sizeof(ip));
            assert(w2 > 0 && (size_t)w2 < sizeof(user));

            assert(log_store_add(
                store, (time_t)(1000 + (long)i), ip, user, "srv", AUTH_FAILURE
            ));
        }

        EntityGraph *graph = entity_graph_build(store, &cfg);
        assert(graph != NULL);
        assert(entity_graph_ip_count(graph) == 5U);
        assert(entity_graph_proj_edge_count(graph) == 0U);

        run_kcore_oom_sweep(graph, 5U, 0U, 2);

        entity_graph_destroy(graph);
        log_store_destroy(store);
    }

    /*
     * Sweep C: Rich EntityGraph (24 IPs, 72 projected edges) -> 5 allocs
     * (kcore, deg, vert, pos, bin).
     *
     * 4 cliques of 6 IPs (4 * 15 = 60 edges, each weight = 1/ln(6) ~= 0.558)
     * + 4 cross-group bridges of 3 IPs (4 * 3 = 12 edges, weight = 1/ln(3) ~= 0.910)
     * = 24 IPs, 72 undirected projected edges, max_core = 5.
     */
    {
        LogStore *store = log_store_create();
        assert(store != NULL);

        for (uint32_t g = 0U; g < 4U; g++) {
            char group_user[32];
            int wu = snprintf(group_user, sizeof(group_user), "group_acct_%u", (unsigned)g);
            assert(wu > 0 && (size_t)wu < sizeof(group_user));

            for (uint32_t member = 0U; member < 6U; member++) {
                uint32_t id = g * 6U + member;
                char ip[32];
                int wi = snprintf(ip, sizeof(ip), "10.24.0.%u", (unsigned)(id + 1U));
                assert(wi > 0 && (size_t)wi < sizeof(ip));

                assert(log_store_add(
                    store, (time_t)(2000 + (long)id), ip, group_user, "srv", AUTH_FAILURE
                ));
            }
        }

        const uint32_t bridges[4][3] = {
            {0U,  6U, 12U},
            {1U,  7U, 18U},
            {2U, 13U, 19U},
            {8U, 14U, 20U}
        };

        for (uint32_t b = 0U; b < 4U; b++) {
            char bridge_user[32];
            int wu = snprintf(bridge_user, sizeof(bridge_user), "bridge_acct_%u", (unsigned)b);
            assert(wu > 0 && (size_t)wu < sizeof(bridge_user));

            for (uint32_t j = 0U; j < 3U; j++) {
                uint32_t id = bridges[b][j];
                char ip[32];
                int wi = snprintf(ip, sizeof(ip), "10.24.0.%u", (unsigned)(id + 1U));
                assert(wi > 0 && (size_t)wi < sizeof(ip));

                assert(log_store_add(
                    store, (time_t)(3000 + (long)(b * 3U + j)), ip,
                    bridge_user, "srv", AUTH_FAILURE
                ));
            }
        }

        EntityGraph *graph = entity_graph_build(store, &cfg);
        assert(graph != NULL);
        assert(entity_graph_ip_count(graph) == 24U);
        assert(entity_graph_proj_edge_count(graph) == 72U);

        run_kcore_oom_sweep(graph, 24U, 5U, 5);

        entity_graph_destroy(graph);
        log_store_destroy(store);
    }
}

static void run_articulation_csr_oom_sweep(
    uint32_t n, const uint32_t *row_ptr,
    const uint32_t *col_idx, uint32_t expected_cuts,
    size_t expected_allocs
) {
    bool succeeded = false;

    for (size_t k = 1; k <= 64; k++) {
        fail_on_nth_any_alloc(k);
        EntityArticulation *art = entity_graph_articulation_compute_csr(n, row_ptr, col_idx);
        reset_alloc_failures();

        if (art != NULL) {
            assert(k == expected_allocs + 1U);
            assert(entity_articulation_vertex_count(art) == n);
            assert(entity_articulation_count(art) == expected_cuts);
            entity_articulation_destroy(art);
            succeeded = true;
            break;
        }
    }

    assert(succeeded);
}

static void run_articulation_wrapper_oom_sweep(
    const EntityGraph *graph,
    uint32_t expected_n,
    uint32_t expected_cuts,
    size_t expected_allocs
){
    bool succeeded = false;

    for (size_t k = 1; k <= 64; k++){
        fail_on_nth_any_alloc(k);
        EntityArticulation *art = entity_graph_articulation_compute(graph);
        reset_alloc_failures();

        if (art != NULL){
            assert(k == expected_allocs + 1U);
            assert(entity_articulation_vertex_count(art) == expected_n);
            assert(entity_articulation_count(art) == expected_cuts);
            entity_articulation_destroy(art);
            succeeded = true;
            break;
        }
    }

    assert(succeeded);
}

static void test_oom_entity_articulation_sweeps(void){

    run_articulation_csr_oom_sweep(0, (const uint32_t[]){0},
    NULL, 0U, 1U);
    run_articulation_csr_oom_sweep(4, (const uint32_t[]){0, 0, 0, 0, 0},
    NULL, 0U, 2U);
    run_articulation_csr_oom_sweep(3, (const uint32_t[]){0, 2, 4, 6},
    (const uint32_t[]){1, 2, 0, 2, 0, 1}, 0U, 5U);
    run_articulation_csr_oom_sweep(3, (const uint32_t[]){0, 1, 3, 4},
    (const uint32_t[]){1, 0, 2, 1}, 1U, 6U);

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
        store, (time_t)1020, "10.0.0.3",
        "svc_beta", "host1", AUTH_FAILURE
    ));

    EntityGraphConfig config = entity_graph_config_default();
    EntityGraph *graph = entity_graph_build(store, &config);
    assert(graph != NULL);

    assert(entity_graph_ip_count(graph) == 3U);
    assert(entity_graph_proj_edge_count(graph) == 2U);

    run_articulation_wrapper_oom_sweep(graph, 3U, 1U, 6U);

    entity_graph_destroy(graph);
    log_store_destroy(store);

    /* Empty EntityGraph wrapper (n = 0, proj_col_idx == NULL) -> 1 alloc */
    {
        LogStore *empty_store = log_store_create();
        assert(empty_store != NULL);

        EntityGraph *empty_graph = entity_graph_build(empty_store, &config);
        assert(empty_graph != NULL);
        assert(entity_graph_ip_count(empty_graph) == 0U);
        assert(entity_graph_proj_edge_count(empty_graph) == 0U);

        run_articulation_wrapper_oom_sweep(empty_graph, 0U, 0U, 1U);

        entity_graph_destroy(empty_graph);
        log_store_destroy(empty_store);
    }

    /* Zero-edge EntityGraph wrapper (3 "root"-only scanners) -> 2 allocs */
    {
        LogStore *zero_store = log_store_create();
        assert(zero_store != NULL);
        assert(log_store_add(zero_store, (time_t)1000, "198.51.100.1", "root", "host1", AUTH_FAILURE));
        assert(log_store_add(zero_store, (time_t)1001, "198.51.100.2", "root", "host1", AUTH_FAILURE));
        assert(log_store_add(zero_store, (time_t)1002, "198.51.100.3", "root", "host1", AUTH_FAILURE));

        EntityGraph *zero_graph = entity_graph_build(zero_store, &config);
        assert(zero_graph != NULL);
        assert(entity_graph_ip_count(zero_graph) == 3U);
        assert(entity_graph_proj_edge_count(zero_graph) == 0U);

        run_articulation_wrapper_oom_sweep(zero_graph, 3U, 0U, 2U);

        entity_graph_destroy(zero_graph);
        log_store_destroy(zero_store);
    }
}

int main(void) {

    for (size_t i = 1; i <= 2; i++) {
        test_malloc_failure(i);
    }

    for (size_t i = 1; i <= 4; i++) {
        test_ssh_malloc_failure(i);
    }

    for (size_t i = 1; i <= 2; i++) {
        test_ip_table_malloc_failure(i);
    }

    test_store_realloc_failure();
    test_oom_table_ip_table_create_and_resize_sweep();
    test_oom_ip_table_oa_create_insert_resize_sweep();
    test_oom_event_index_sweep();
    test_oom_ip_min_heap_sweep();
    test_oom_all_five_detectors_sweep();
    test_oom_entity_graph_sweep();
    test_oom_entity_kcore_sweeps();
    test_oom_entity_articulation_sweeps();

    puts("Allocation failure tests passed!\n\n");
    return 0;
}