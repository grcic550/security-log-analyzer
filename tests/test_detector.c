#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "detector.h"
#include "entries.h"

typedef struct {
    size_t alerts_received;
    time_t expected_start;
    time_t expected_end;
    size_t expected_failures;
    size_t expected_distinct;
} AccountTargetingTestContext;

typedef struct {
    bool received_ip20;
    bool received_ip30;
    size_t alerts_received;
} MultipleAlertsTestContext;

typedef struct {
    AccountTargetingAlert alerts[4];
    size_t count;
} RecordedAlertsContext;

typedef struct {
    BurstAlert alerts[4];
    size_t count;
} RecordedBurstAlertsContext;

typedef struct {
    CountAlert alerts[4];
    size_t count;
} RecordedCountAlertContext;

typedef struct {
    BurstAlert alerts[64];
    size_t count;
} BigBurstRecorder;

typedef struct {
    CrossHostAlert alerts[16];
    size_t count;
} CrossHostRecorder;

typedef struct {
    size_t alert_count;
    size_t saved_ids[16];
    size_t saved_id_count;
} EvidenceRecorder;

static void record_burst_evidence(const BurstAlert *alert, void *context){

    EvidenceRecorder *rec = context;

    if (alert == NULL || rec == NULL){
        return;
    }

    rec->alert_count++;
    rec->saved_id_count = alert->event_id_count;
    for (size_t i = 0; i < alert->event_id_count && i < 16; i++){
        rec->saved_ids[i] = alert->event_ids[i];
    }
}

static void record_account_targeting_evidence(const AccountTargetingAlert *alert, void *context){

    EvidenceRecorder *rec = context;

    if(alert == NULL || rec == NULL){
        return;
    }

    rec->alert_count++;
    rec->saved_id_count = alert->event_id_count;
    for (size_t i = 0; i < alert->event_id_count && i < 16; i++){
        rec->saved_ids[i] = alert->event_ids[i];
    }
}

static void record_cross_host_evidence(const CrossHostAlert *alert, void *context){
    
    EvidenceRecorder *rec = context;

    if(alert == NULL || rec == NULL){
        return;
    }

    rec->alert_count++;
    rec->saved_id_count = alert->event_id_count;
    for (size_t i = 0; i < alert->event_id_count && i < 16; i++){
        rec->saved_ids[i] = alert->event_ids[i];
    }
}

static void record_cross_host_alert(const CrossHostAlert *alert, void *context) {

    CrossHostRecorder *rec = context;

    assert(alert != NULL);
    assert(rec != NULL);

    if (rec->count < 16) {
        rec->alerts[rec->count++] = *alert;
    }
}

static void record_big_burst_alert(const BurstAlert *alert, void *context) {

    BigBurstRecorder *rec = context;

    assert(alert != NULL);
    assert(rec != NULL);

    if (rec->count < 64) {
        rec->alerts[rec->count++] = *alert;
    }
}

static void record_count_alert(const CountAlert *alert, void *context) {

    RecordedCountAlertContext *ctx = context;

    assert(alert != NULL);
    assert(ctx != NULL);
    if (ctx->count < 4) {
        ctx->alerts[ctx->count++] = *alert;
    }
}

static void record_burst_alert(const BurstAlert *alert, void *context) {

    RecordedBurstAlertsContext *rec = context;

    assert(alert != NULL);
    assert(rec != NULL);

    if (rec->count < 4) {
        rec->alerts[rec->count++] = *alert;
    }
}

static void test_is_suspicious(void) {

    assert(is_suspicious(0, 3) == false);
    assert(is_suspicious(2, 3) == false);
    assert(is_suspicious(3, 3) == true);
    assert(is_suspicious(10, 3) == true);
    assert(is_suspicious(3, 0) == false);
}

static void test_detection_report(void) {

    IpTable *table = ip_table_create(2);
    assert(table != NULL);

    assert(ip_table_insert(table, "192.168.1.10"));

    assert(ip_table_insert(table, "192.168.1.20"));
    assert(ip_table_insert(table, "192.168.1.20"));
    assert(ip_table_insert(table, "192.168.1.20"));

    RecordedCountAlertContext context = {0};
    size_t alerts_found = 0;

    assert(detector_find_count_alerts(table, 3, record_count_alert, &context, &alerts_found));
    assert(alerts_found == 1);
    assert(context.count == 1);
    assert(strcmp(context.alerts[0].ip_address, "192.168.1.20") == 0);
    assert(context.alerts[0].failed_attempts == 3);

    RecordedCountAlertContext context2 = {0};
    size_t alerts_found2 = 0;

    assert(detector_find_count_alerts(table, 5, record_count_alert, &context2, &alerts_found2));

    assert(alerts_found2 == 0);
    assert(context2.count == 0);

    assert(!detector_find_count_alerts(NULL, 3, record_count_alert, &context, &alerts_found));
    assert(!detector_find_count_alerts(table, 0, record_count_alert, &context, &alerts_found));
    assert(!detector_find_count_alerts(table, 3, NULL, &context, &alerts_found));
    assert(!detector_find_count_alerts(table, 3, record_count_alert, &context, NULL));

    ip_table_destroy(table);
}

static void test_failure_burst(void) {

    time_t timestamps[] = {1000, 1020, 1050, 1300};

    assert(has_failure_burst(timestamps, 4, 3, 60.0));
    assert(!has_failure_burst(timestamps, 4, 4, 60.0));
    assert(!has_failure_burst(timestamps, 4, 3, 40.0));
    assert(has_failure_burst(timestamps, 4, 2, 40.0));
    assert(!has_failure_burst(timestamps, 4, 0, 20.0));
    assert(!has_failure_burst(timestamps, 4, 3, 0.0));
    assert(!has_failure_burst(NULL, 4, 3, 60.0));

    assert(!has_failure_burst(NULL, 2, 2, 60.0));

    time_t timestamps_3[] = {1000, 1060};

    assert(has_failure_burst(timestamps_3, 2, 2, 60.0));
    assert(!has_failure_burst(timestamps_3, 2, 2, 59.0));
}

static void test_failures_in_window(void) {

    time_t timestamps[] = {1000, 1010, 1020, 1030, 1040, 2000};

    assert(max_failures_in_window(timestamps, 6, 60.0) == 5);

    assert(max_failures_in_window(timestamps, 6, 15.0) == 2);

    assert(max_failures_in_window(timestamps, 6, 5.0) == 1);

    assert(max_failures_in_window(timestamps, 6, 0.0) == 0);

    assert(max_failures_in_window(NULL, 6, 60.0) == 0);

    assert(max_failures_in_window(timestamps, 0, 60.0) == 0);

    time_t timestamps2[] = {1000, 1060};

    assert(max_failures_in_window(timestamps2, 2, 60.0) == 2);
}

static void verify_account_targeting_alert(const AccountTargetingAlert *alert, void *context) {
    AccountTargetingTestContext *test = context;

    assert(alert != NULL);
    assert(alert->ip_address != NULL);
    assert(strcmp(alert->ip_address, "192.168.1.20") == 0);

    assert(alert->failed_attempts == test->expected_failures);
    assert(alert->distinct_usernames == test->expected_distinct);
    assert(alert->window_start == test->expected_start);
    assert(alert->window_end == test->expected_end);
    assert(alert->window_start <= alert->window_end);

    test->alerts_received++;
}

static void test_detect_account_targeting(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 5;
    context.expected_failures = 5;
    context.expected_start = 1000;
    context.expected_end = 1040;

    assert(detector_find_account_targeting_in_store(store, 5, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_account_targeting_same_username(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    size_t alerts_found = 0;
    AccountTargetingTestContext context = {0};

    context.expected_distinct = 0;
    context.expected_failures = 5;
    context.expected_start = 1000;
    context.expected_end = 1040;

    assert(detector_find_account_targeting_in_store(store, 5, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 0);
    assert(context.alerts_received == 0);

    log_store_destroy(store);
}

static void test_account_targeting_outside_window(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1100, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1200, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1300, "192.168.1.20", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1400, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    size_t alerts_found = 0;
    AccountTargetingTestContext context = {0};

    context.expected_distinct = 5;
    context.expected_failures = 5;
    context.expected_start = 1000;
    context.expected_end = 1400;

    assert(detector_find_account_targeting_in_store(store, 5, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 0);
    assert(context.alerts_received == 0);

    log_store_destroy(store);
}

static void test_account_targeting_different_IP(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1020, "192.168.1.30", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1030, "192.168.1.30", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1040, "192.168.1.30", "support", "server1", AUTH_FAILURE));

    size_t alerts_found = 0;
    AccountTargetingTestContext context = {0};

    context.expected_distinct = 5;
    context.expected_failures = 5;
    context.expected_start = 1000;
    context.expected_end = 1040;

    assert(detector_find_account_targeting_in_store(store, 5, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 0);
    assert(context.alerts_received == 0);

    log_store_destroy(store);
}

static void test_account_targeting_window_expiration(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1100, "192.168.1.20", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1110, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1120, "192.168.1.20", "deploy", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1130, "192.168.1.20", "postgres", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1140, "192.168.1.20", "guest", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 5;
    context.expected_failures = 5;
    context.expected_start = 1100;
    context.expected_end = 1140;

    assert(detector_find_account_targeting_in_store(store, 5, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_account_targeting_out_of_order(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 5;
    context.expected_failures = 5;
    context.expected_start = 1000;
    context.expected_end = 1040;

    assert(detector_find_account_targeting_in_store(store, 5, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void verify_multiple_targeting_alerts(const AccountTargetingAlert *alert, void *context) {

    MultipleAlertsTestContext *test = context;

    assert(test != NULL);
    assert(alert != NULL);
    assert(alert->ip_address != NULL);

    if (strcmp(alert->ip_address, "192.168.1.20") == 0) {
        assert(!test->received_ip20);

        assert(alert->window_start == (time_t)1000);
        assert(alert->window_end == (time_t)1040);
        assert(alert->failed_attempts == 3);
        assert(alert->distinct_usernames == 3);

        test->received_ip20 = true;
    } else if (strcmp(alert->ip_address, "192.168.1.30") == 0) {
        assert(!test->received_ip30);

        assert(alert->window_start == (time_t)1010);
        assert(alert->window_end == (time_t)1050);
        assert(alert->failed_attempts == 3);
        assert(alert->distinct_usernames == 3);

        test->received_ip30 = true;
    } else {
        assert(!"Unexpected IP address in account-targeting alert");
    }

    test->alerts_received++;
}

static void test_account_targeting_multiple_alerts(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.30", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1030, "192.168.1.30", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1050, "192.168.1.30", "guest", "server1", AUTH_FAILURE));

    MultipleAlertsTestContext context = {0};
    size_t alerts_found = 0;

    assert(detector_find_account_targeting_in_store(
        store, 3, 60.0, verify_multiple_targeting_alerts, &context, &alerts_found));

    assert(context.received_ip20);
    assert(context.received_ip30);
    assert(alerts_found == 2);
    assert(context.alerts_received == 2);

    log_store_destroy(store);
}

static void test_account_targeting_ignores_success(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_SUCCESS));

    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "backup", "server1", AUTH_SUCCESS));

    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 3;
    context.expected_failures = 3;
    context.expected_start = 1000;
    context.expected_end = 1040;

    assert(detector_find_account_targeting_in_store(store, 3, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_account_targeting_window_boundary(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store, (time_t)1060, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 2;
    context.expected_failures = 2;
    context.expected_start = 1000;
    context.expected_end = 1060;

    assert(detector_find_account_targeting_in_store(store, 2, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_account_targeting_invalid_parameters(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    assert(!detector_find_account_targeting_in_store(store, 0, 60.0, verify_account_targeting_alert,
                                                     &context, &alerts_found));

    assert(!detector_find_account_targeting_in_store(store, 3, 0.0, verify_account_targeting_alert,
                                                     &context, &alerts_found));

    assert(!detector_find_account_targeting_in_store(
        store, 3, -60.0, verify_account_targeting_alert, &context, &alerts_found));

    assert(!detector_find_account_targeting_in_store(store, 3, NAN, verify_account_targeting_alert,
                                                     &context, &alerts_found));

    assert(!detector_find_account_targeting_in_store(
        store, 3, INFINITY, verify_account_targeting_alert, &context, &alerts_found));

    assert(
        !detector_find_account_targeting_in_store(store, 3, 60.0, NULL, &context, &alerts_found));

    assert(!detector_find_account_targeting_in_store(store, 3, 60.0, verify_account_targeting_alert,
                                                     &context, NULL));

    log_store_destroy(store);
}

static void test_detector_find_account_targeting_in_store(void) {

    LogStore *store1 = log_store_create();
    assert(store1 != NULL);

    LogStore *store2 = log_store_create();
    assert(store2 != NULL);

    assert(log_store_add(store1, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store1, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store1, (time_t)1040, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    assert(log_store_add(store2, (time_t)1110, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    MultipleAlertsTestContext context1 = {0};
    size_t alerts_found1 = 0;

    assert(detector_find_account_targeting_in_store(
        store1, 3, 60.0, verify_multiple_targeting_alerts, &context1, &alerts_found1));

    assert(log_store_get_count(store1) == 3);
    assert(log_store_count_by_event(store1, AUTH_FAILURE) == 3);
    assert(context1.alerts_received == 1);

    MultipleAlertsTestContext context2 = {0};
    size_t alerts_found2 = 0;

    assert(detector_find_account_targeting_in_store(
        store2, 3, 60.0, verify_multiple_targeting_alerts, &context2, &alerts_found2));

    assert(log_store_get_count(store2) == 1);
    assert(log_store_count_by_event(store2, AUTH_FAILURE) == 1);
    assert(context2.alerts_received == 0);

    log_store_destroy(store1);
    log_store_destroy(store2);
}

static void test_detector_analyze_windows_in_store(void) {

    LogStore *store1 = log_store_create();
    assert(store1 != NULL);

    LogStore *store2 = log_store_create();
    assert(store2 != NULL);

    assert(log_store_add(store1, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store1, (time_t)1020, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    assert(log_store_add(store1, (time_t)1040, "192.168.1.20", "support", "server1", AUTH_FAILURE));

    assert(log_store_add(store2, (time_t)1000, "912.168.1.20", "backup", "server1", AUTH_FAILURE));

    RecordedBurstAlertsContext rec1 = {0};
    size_t found1 = 0;

    assert(
        detector_find_burst_alerts_in_store(store1, 3, 60.0, record_burst_alert, &rec1, &found1));
    assert(found1 == 1);
    assert(rec1.count == 1);
    assert(strcmp(rec1.alerts[0].ip_address, "192.168.1.20") == 0);
    assert(rec1.alerts[0].failed_attempts == 3);
    assert(rec1.alerts[0].window_start == 1000);
    assert(rec1.alerts[0].window_end == 1040);

    RecordedBurstAlertsContext rec2 = {0};
    size_t found2 = 0;

    assert(
        detector_find_burst_alerts_in_store(store2, 3, 60.0, record_burst_alert, &rec2, &found2));
    assert(found2 == 0);
    assert(rec2.count == 0);

    assert(!detector_find_burst_alerts_in_store(NULL, 3, 60.0, record_burst_alert, &rec1, &found1));
    assert(
        !detector_find_burst_alerts_in_store(store1, 0, 60.0, record_burst_alert, &rec1, &found1));
    assert(
        !detector_find_burst_alerts_in_store(store1, 3, 0.0, record_burst_alert, &rec1, &found1));
    assert(
        !detector_find_burst_alerts_in_store(store1, 3, NAN, record_burst_alert, &rec1, &found1));
    assert(!detector_find_burst_alerts_in_store(store1, 3, 60.0, NULL, &rec1, &found1));
    assert(!detector_find_burst_alerts_in_store(store1, 3, 60.0, record_burst_alert, &rec1, NULL));

    log_store_destroy(store1);
    log_store_destroy(store2);
}

static void test_account_targeting_peak_not_first_match(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "backup", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1050, "192.168.1.20", "deploy", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 5;
    context.expected_failures = 6;
    context.expected_start = 1000;
    context.expected_end = 1050;

    assert(detector_find_account_targeting_in_store(store, 3, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_account_targeting_tie_breaks_by_attempts(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "a", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "b", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "c", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "a", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "b", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {0};
    size_t alerts_found = 0;

    context.expected_distinct = 3;
    context.expected_failures = 5;
    context.expected_start = 1000;
    context.expected_end = 1040;

    assert(detector_find_account_targeting_in_store(store, 3, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void verify_multiple_episodes_alerts(const AccountTargetingAlert *alert, void *context) {

    RecordedAlertsContext *test = context;

    if (test->count < 4) {
        test->alerts[test->count++] = *alert;
    }
}

static void test_account_targeting_multiple_episodes_same_ip(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "a", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "b", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "c", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2000, "192.168.1.20", "d", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2010, "192.168.1.20", "e", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2020, "192.168.1.20", "f", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2030, "192.168.1.20", "g", "server1", AUTH_FAILURE));

    RecordedAlertsContext context = {0};
    size_t alerts_found = 0;

    assert(detector_find_account_targeting_in_store(store, 3, 60.0, verify_multiple_episodes_alerts,
                                                    &context, &alerts_found));

    assert(context.count == 2);
    assert(alerts_found == 2);
    assert(context.alerts[0].window_start == 1000);
    assert(context.alerts[0].window_end == 1020);
    assert(context.alerts[0].distinct_usernames == 3);
    assert(context.alerts[0].failed_attempts == 3);

    assert(context.alerts[1].window_start == 2000);
    assert(context.alerts[1].window_end == 2030);
    assert(context.alerts[1].distinct_usernames == 4);
    assert(context.alerts[1].failed_attempts == 4);

    log_store_destroy(store);
}

static void test_find_peak_failure_window(void) {

    time_t ts1[] = {1000, 1020, 1020, 1060, 1070, 1080, 1090};
    FailureWindowPeak peak = {0};
    assert(find_peak_failure_window(ts1, 7, 60.0, &peak));

    assert(peak.failed_attempts == 5);
    assert(peak.window_start == 1020);
    assert(peak.window_end == 1080);

    time_t ts2[] = {1000, 1010, 1020, 2000, 2010, 2020};

    assert(find_peak_failure_window(ts2, 6, 60.0, &peak));

    assert(peak.failed_attempts == 3);
    assert(peak.window_start == 1000);
    assert(peak.window_end == 1020);

    assert(!find_peak_failure_window(NULL, 6, 60.0, &peak));
    assert(!find_peak_failure_window(ts1, 0, 60.0, &peak));
    assert(!find_peak_failure_window(ts1, 6, 0.0, &peak));
    assert(!find_peak_failure_window(ts1, 6, NAN, &peak));
    assert(!find_peak_failure_window(ts1, 6, 60.0, NULL));
}

static void test_burst_multiple_episodes_same_ip(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "backup", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2000, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2010, "192.168.1.20", "server", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2020, "192.168.1.20", "backup", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)2030, "192.168.1.20", "admin", "server1", AUTH_FAILURE));

    RecordedBurstAlertsContext ctx = {0};
    size_t alerts_found = 0;

    assert(detector_find_burst_alerts_in_store(store, 3, 60.0, record_burst_alert, &ctx,
                                               &alerts_found));

    assert(alerts_found == 2);
    assert(ctx.alerts[0].failed_attempts == 3);
    assert(ctx.alerts[0].window_start == 1000);
    assert(ctx.alerts[0].window_end == 1020);

    assert(ctx.alerts[1].failed_attempts == 4);
    assert(ctx.alerts[1].window_start == 2000);
    assert(ctx.alerts[1].window_end == 2030);

    log_store_destroy(store);
}

static void test_account_targeting_many_usernames_resizing(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    for (size_t i = 0; i < 200; i++) {

        char username[16];

        snprintf(username, sizeof(username), "user_%zu", i);
        assert(log_store_add(store, (time_t)(1000 + i), "192.168.1.20", username, "server1",
                             AUTH_FAILURE));
    }

    AccountTargetingTestContext context = {.expected_distinct = 61,
                                           .expected_failures = 61,
                                           .expected_start = 1000,
                                           .expected_end = 1060};

    size_t alerts_found = 0;

    assert(detector_find_account_targeting_in_store(store, 50, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_account_targeting_pruned_username_reappears(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "admin", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1070, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1080, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    AccountTargetingTestContext context = {.expected_distinct = 3,
                                           .expected_failures = 3,
                                           .expected_start = 1030,
                                           .expected_end = 1080};

    size_t alerts_found = 0;

    assert(detector_find_account_targeting_in_store(store, 3, 60.0, verify_account_targeting_alert,
                                                    &context, &alerts_found));

    assert(alerts_found == 1);
    assert(context.alerts_received == 1);

    log_store_destroy(store);
}

static void test_detector_config(void) {

    DetectorConfig config_default = detector_config_default();

    assert(config_default.burst_threshold == 3);
    assert(config_default.burst_window_seconds == 60.0);
    assert(config_default.count_threshold == 3);
    assert(config_default.target_min_usernames == 3);
    assert(config_default.target_window_seconds == 60.0);
    assert(config_default.cross_host_min_hosts == 2);
    assert(config_default.cross_host_window_seconds == 300.0);
    assert(config_default.distributed_min_ips == 3);
    assert(config_default.distributed_window_seconds == 3600.0);

    assert(detector_config_is_valid(&config_default));
    assert(!detector_config_is_valid(NULL));

    config_default.count_threshold = 0;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.burst_threshold = 0;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.target_min_usernames = 0;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.burst_window_seconds = NAN;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.target_window_seconds = -10.0;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.target_window_seconds = INFINITY;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.cross_host_window_seconds = -1.0;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.cross_host_min_hosts = 0;
    assert(!detector_config_is_valid(&config_default));

    config_default = detector_config_default();
    config_default.distributed_min_ips = 0;
    assert(!detector_config_is_valid(&config_default));
    
    config_default = detector_config_default();
    config_default.distributed_window_seconds = -10.0;
    assert(!detector_config_is_valid(&config_default));
}

static bool ref_find_peak_failure_window(const time_t *timestamps, size_t count,
                                         double window_seconds, FailureWindowPeak *out_peak) {

    if (timestamps == NULL || count == 0 || !isfinite(window_seconds) || window_seconds <= 0.0 ||
        out_peak == NULL) {
        return false;
    }

    FailureWindowPeak best = {0};

    for (size_t right = 0; right < count; right++) {

        size_t left = 0;

        while (left < right && difftime(timestamps[right], timestamps[left]) > window_seconds) {
            left++;
        }

        size_t attempts = right - left + 1;

        if (attempts > best.failed_attempts) {
            best.failed_attempts = attempts;
            best.window_end = timestamps[right];
            best.window_start = timestamps[left];
        }
    }

    *out_peak = best;
    return true;
}

static int compare_time_t(const void *a, const void *b) {

    const time_t *t1 = a;
    const time_t *t2 = b;

    if (*t1 < *t2)
        return -1;
    if (*t1 > *t2)
        return 1;
    return 0;
}

static void test_differential_burst_oracle(void) {

    srand(2026);

    for (int trial = 0; trial < 300; trial++) {

        size_t n = (size_t)(rand() % 40) + 1;

        double windows[] = {5.0, 10.0, 30.0, 60.0};
        double window = windows[rand() % 4];

        size_t threshold = (size_t)(rand() % 5) + 1;
        time_t raw[40] = {0};

        for (size_t i = 0; i < 40; i++) {
            raw[i] = 1000 + (rand() % 120);
        }

        time_t sorted[40];
        memcpy(sorted, raw, 40 * sizeof(time_t));

        qsort(sorted, n, sizeof(sorted[0]), compare_time_t);

        FailureWindowPeak fast_peak = {0};
        FailureWindowPeak ref_peak = {0};

        assert(find_peak_failure_window(sorted, n, window, &fast_peak));
        assert(ref_find_peak_failure_window(sorted, n, window, &ref_peak));
        assert(fast_peak.failed_attempts == ref_peak.failed_attempts);
        assert(fast_peak.window_start == ref_peak.window_start);
        assert(fast_peak.window_end == ref_peak.window_end);

        LogStore *store = log_store_create();
        assert(store != NULL);

        for (size_t i = 0; i < n; i++) {
            char username[32];
            snprintf(username, sizeof(username), "user_%zu", i);

            assert(log_store_add(store, raw[i], "192.168.1.20", username, "server1", AUTH_FAILURE));
        }

        BigBurstRecorder actual = {0};
        size_t actual_found = 0;

        assert(detector_find_burst_alerts_in_store(store, threshold, window, record_big_burst_alert,
                                                   &actual, &actual_found));

        FailureWindowPeak expected[64] = {0};
        size_t expected_count = 0;
        size_t ep_start = 0;
        while (ep_start < n) {
            size_t ep_end = ep_start + 1;
            while (ep_end < n && difftime(sorted[ep_end], sorted[ep_end - 1]) <= window) {
                ep_end++;
            }

            FailureWindowPeak ep_peak = {0};
            assert(ref_find_peak_failure_window(&sorted[ep_start], ep_end - ep_start, window,
                                                &ep_peak));

            if (ep_peak.failed_attempts >= threshold) {
                expected[expected_count++] = ep_peak;
            }
            ep_start = ep_end;
        }

        assert(actual_found == expected_count);
        assert(actual.count == expected_count);

        for (size_t i = 0; i < expected_count; i++) {
            assert(actual.alerts[i].failed_attempts == expected[i].failed_attempts);
            assert(actual.alerts[i].window_start == expected[i].window_start);
            assert(actual.alerts[i].window_end == expected[i].window_end);
        }

        log_store_destroy(store);
    }
}

typedef struct {
    time_t timestamp;
    const char *username;
} RefTargetingEvent;

typedef struct {
    AccountTargetingAlert alerts[64];
    size_t count;
} BigTargetingRecorder;

typedef struct {
    DistributedAccountAlert alerts[64];
    size_t count;
} DistributedRecorder;

typedef struct {
    time_t timestamp;
    const char *ip_address;
    const char *username;
    AuthResult result;
} RefDistributingEvent;

static void record_distributed_alert(const DistributedAccountAlert *alert, void *context) {

    DistributedRecorder *rec = context;

    assert(alert != NULL);
    assert(rec != NULL);

    if (rec->count < 64){
        rec->alerts[rec->count++] = *alert;
    }
}

static void record_big_targeting_alert(const AccountTargetingAlert *alert, void *context) {

    BigTargetingRecorder *rec = context;

    assert(alert != NULL);
    assert(rec != NULL);

    if (rec->count < 64) {
        rec->alerts[rec->count++] = *alert;
    }
}

static int compare_ref_targeting_event(const void *a, const void *b) {
    const RefTargetingEvent *e1 = a;
    const RefTargetingEvent *e2 = b;

    if (e1->timestamp < e2->timestamp)
        return -1;
    if (e1->timestamp > e2->timestamp)
        return 1;
    return 0;
}

static bool ref_account_targeting_episode(const RefTargetingEvent *events, size_t ep_start,
                                          size_t ep_end, size_t min_distinct, double window_seconds,
                                          AccountTargetingAlert *out_best) {

    bool found = false;
    AccountTargetingAlert best = {0};

    for (size_t right = ep_start; right < ep_end; right++) {
        size_t left = ep_start;

        while (left < right &&
               difftime(events[right].timestamp, events[left].timestamp) > window_seconds) {
            left++;
        }

        size_t distinct = 0;
        for (size_t k = left; k <= right; k++) {
            bool seen = false;
            for (size_t prev = left; prev < k; prev++) {
                if (strcmp(events[prev].username, events[k].username) == 0) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                distinct++;
            }
        }
        size_t attempts = right - left + 1;
        if (distinct >= min_distinct) {
            if (!found || distinct > best.distinct_usernames ||
                (distinct == best.distinct_usernames && attempts > best.failed_attempts)) {
                found = true;

                best.distinct_usernames = distinct;
                best.failed_attempts = attempts;
                best.window_start = events[left].timestamp;
                best.window_end = events[right].timestamp;
            }
        }
    }

    if (found) {
        *out_best = best;
        return true;
    }

    return false;
}

static void test_differential_account_targeting_oracle(void) {

    const char *users[12] = {"u0", "u1", "u2", "u3", "u4",  "u5",
                             "u6", "u7", "u8", "u9", "u10", "u11"};

    srand(9001);

    for (int trial = 0; trial < 200; trial++) {
        size_t n = (size_t)(rand() % 40) + 1;
        double windows[] = {5.0, 10.0, 30.0, 60.0};

        double window = windows[rand() % 4];
        size_t min_distinct = (size_t)(rand() % 5) + 1;

        RefTargetingEvent raw[40] = {0};

        for (size_t i = 0; i < n; i++) {
            raw[i].timestamp = 1000 + (rand() % 120);
            raw[i].username = users[rand() % 12];
        }

        RefTargetingEvent sorted[40] = {0};

        memcpy(sorted, raw, n * sizeof(raw[0]));

        qsort(sorted, n, sizeof(sorted[0]), compare_ref_targeting_event);

        LogStore *store = log_store_create();
        assert(store != NULL);

        for (size_t i = 0; i < n; i++) {
            assert(log_store_add(store, raw[i].timestamp, "192.168.1.20", raw[i].username,
                                 "server1", AUTH_FAILURE));
        }

        BigTargetingRecorder actual = {0};
        size_t actual_found = 0;

        assert(detector_find_account_targeting_in_store(
            store, min_distinct, window, record_big_targeting_alert, &actual, &actual_found));

        size_t ep_start = 0;
        AccountTargetingAlert expected[64] = {0};
        size_t expected_count = 0;

        while (ep_start < n) {

            size_t ep_end = ep_start + 1;

            while (ep_end < n &&
                   difftime(sorted[ep_end].timestamp, sorted[ep_end - 1].timestamp) <= window) {
                ep_end++;
            }

            AccountTargetingAlert ep_peak = {0};
            if (ref_account_targeting_episode(sorted, ep_start, ep_end, min_distinct, window,
                                              &ep_peak)) {
                expected[expected_count++] = ep_peak;
            }
            ep_start = ep_end;
        }

        assert(actual_found == expected_count);
        assert(actual.count == expected_count);

        for (size_t i = 0; i < expected_count; i++) {
            assert(actual.alerts[i].distinct_usernames == expected[i].distinct_usernames);
            assert(actual.alerts[i].failed_attempts == expected[i].failed_attempts);
            assert(actual.alerts[i].window_start == expected[i].window_start);
            assert(actual.alerts[i].window_end == expected[i].window_end);
        }

        log_store_destroy(store);
    }
}

static void test_detector_populate_ip_table(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    IpTable *table = ip_table_create(4);
    assert(table != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "root", "server1", AUTH_SUCCESS));
    assert(log_store_add(store, (time_t)1030, "192.168.1.30", "guest", "server1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1040, "192.168.1.40", "user", "server1", AUTH_SUCCESS));

    assert(detector_populate_ip_table(table, store));
    assert(ip_table_size(table) == 2);
    assert(ip_table_get_count(table, "192.168.1.20") == 2);
    assert(ip_table_get_count(table, "192.168.1.30") == 1);
    assert(ip_table_get_count(table, "192.168.1.40") == 0);

    assert(!detector_populate_ip_table(NULL, store));
    assert(!detector_populate_ip_table(table, NULL));

    ip_table_destroy(table);
    log_store_destroy(store);
}

static void test_cross_host_basic_and_peak(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "test", "db1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "backup", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1050, "192.168.1.20", "support", "bastion", AUTH_FAILURE));

    CrossHostRecorder host1 = {0};
    size_t found1 = 0;

    assert(detector_find_cross_host_in_store(store, 2, 300.0, record_cross_host_alert, &host1,
                                             &found1));

    assert(found1 == 1);
    assert(host1.alerts[0].distinct_hosts == 3);
    assert(host1.alerts[0].failed_attempts == 4);
    assert(host1.alerts[0].window_start == 1000);
    assert(host1.alerts[0].window_end == 1050);

    log_store_destroy(store);
}

static void test_cross_host_same_host_no_alert(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "admin", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "backup", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "test", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1040, "192.168.1.20", "dameon", "web1", AUTH_FAILURE));

    CrossHostRecorder host2 = {0};
    size_t found2 = 0;

    assert(detector_find_cross_host_in_store(store, 2, 300.0, record_cross_host_alert, &host2,
                                             &found2));

    assert(found2 == 0);

    log_store_destroy(store);
}

static void test_cross_host_filters_and_invalid_parms(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", "root", "web1", AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "root", NULL, AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1020, "192.168.1.20", "root", "db1", AUTH_SUCCESS));
    assert(log_store_add(store, (time_t)1030, "192.168.1.20", "root", "", AUTH_FAILURE));

    CrossHostRecorder host2 = {0};
    size_t found2 = 0;

    assert(detector_find_cross_host_in_store(store, 2, 300.0, record_cross_host_alert, &host2,
                                             &found2));

    assert(found2 == 0);

    assert(!detector_find_cross_host_in_store(NULL, 2, 300.0, record_cross_host_alert, &host2,
                                              &found2));
    assert(!detector_find_cross_host_in_store(store, 0, 300.0, record_cross_host_alert, &host2,
                                              &found2));
    assert(!detector_find_cross_host_in_store(store, 2, -10.0, record_cross_host_alert, &host2,
                                              &found2));
    assert(!detector_find_cross_host_in_store(store, 2, NAN, record_cross_host_alert, &host2,
                                              &found2));
    assert(!detector_find_cross_host_in_store(store, 2, 300.0, NULL, &host2, &found2));
    assert(
        !detector_find_cross_host_in_store(store, 2, 300.0, record_cross_host_alert, &host2, NULL));

    log_store_destroy(store);
}

static void test_distributed_account_basic_and_uaf(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(
        store, (time_t)1000, "10.0.0.1",
        "root", "server1", AUTH_FAILURE
    ));
    assert(log_store_add(
        store, (time_t)1010, "10.0.0.2",
        "root", "server1", AUTH_FAILURE
    ));
    assert(log_store_add(
        store, (time_t)1020, "10.0.0.3",
        "root", "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)1005, "10.0.0.4",
        "admin", "server1", AUTH_FAILURE
    ));
    assert(log_store_add(
        store, (time_t)1015, "10.0.0.5",
        "admin", "server1", AUTH_FAILURE
    ));
    assert(log_store_add(
        store, (time_t)1025, "10.0.0.6",
        "admin", "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)1030, "10.0.0.1",
        "bob", "server1", AUTH_FAILURE
    ));
    assert(log_store_add(
        store, (time_t)1040, "10.0.0.1",
        "bob", "server1", AUTH_FAILURE
    ));
    assert(log_store_add(
        store, (time_t)1050, "10.0.0.1",
        "bob", "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)1060, "10.0.0.7",
        "carol", "server1", AUTH_SUCCESS
    ));
    assert(log_store_add(
        store, (time_t)1070, "10.0.0.8",
        "carol", "server1", AUTH_SUCCESS
    ));
    assert(log_store_add(
        store, (time_t)1080, "10.0.0.9",
        "carol", "server1", AUTH_SUCCESS
    ));

    assert(log_store_add(
        store, (time_t)1080, "10.0.0.9",
        NULL, "server1", AUTH_FAILURE
    ));

    assert(log_store_add(
        store, (time_t)1080, "10.0.0.9",
        "", "server1", AUTH_FAILURE
    ));

    DistributedRecorder actual = {0};
    size_t found = 0;

    assert(detector_find_distributed_account_in_store(
        store, 3, 60.0, record_distributed_alert,
        &actual, &found
    ));

    assert(found == 2);
    assert(strcmp(actual.alerts[0].username, "admin") == 0);
    assert(actual.alerts[0].distinct_ips == 3);

    assert(actual.alerts[0].failed_attempts == 3);
    assert(actual.alerts[0].window_start == 1005);
    assert(actual.alerts[0].window_end == 1025);

    assert(strcmp(actual.alerts[1].username, "root") == 0);

    assert(!detector_find_distributed_account_in_store(
        NULL, 3, 60.0, record_distributed_alert,
        &actual, &found
    ));
    assert(!detector_find_distributed_account_in_store(
        store, 0, 60.0, record_distributed_alert,
        &actual, &found
    ));
    assert(!detector_find_distributed_account_in_store(
        store, 3, NAN, record_distributed_alert,
        &actual, &found
    ));
    assert(!detector_find_distributed_account_in_store(
        store, 3, 60.0, NULL,
        &actual, &found
    ));
    assert(!detector_find_distributed_account_in_store(
        store, 3, 60.0, record_distributed_alert,
        &actual, NULL
    ));

    assert(actual.count == 2);
    assert(actual.alerts[1].distinct_ips == 3);

    assert(actual.alerts[1].failed_attempts == 3);
    assert(actual.alerts[1].window_start == 1000);
    assert(actual.alerts[1].window_end == 1020);

    log_store_destroy(store);
}

static int compare_ref_distributed_event(const void *a, const void *b) {
    const RefDistributingEvent *e1 = a;
    const RefDistributingEvent *e2 = b;

    if (e1->timestamp < e2->timestamp)
        return -1;
    if (e1->timestamp > e2->timestamp)
        return 1;
    return 0;
}

static bool ref_distributed_episode(const char *target_username, const RefDistributingEvent *events, size_t ep_start,
                                          size_t ep_end, size_t min_distinct, double window_seconds,
                                          DistributedAccountAlert *out_best
                                        ) {

    bool found = false;
    DistributedAccountAlert best = {0};

    for (size_t right = ep_start; right < ep_end; right++) {
        size_t left = ep_start;

        while (left < right &&
               difftime(events[right].timestamp, events[left].timestamp) > window_seconds) {
            left++;
        }

        size_t distinct = 0;
        for (size_t k = left; k <= right; k++) {
            bool seen = false;
            for (size_t prev = left; prev < k; prev++) {
                if (strcmp(events[prev].ip_address, events[k].ip_address) == 0) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                distinct++;
            }
        }
        size_t attempts = right - left + 1;
        if (distinct >= min_distinct) {
            if (!found || distinct > best.distinct_ips ||
                (distinct == best.distinct_ips && attempts > best.failed_attempts)) {
                found = true;

                best.username = target_username;
                best.distinct_ips = distinct;
                best.failed_attempts = attempts;
                best.window_start = events[left].timestamp;
                best.window_end = events[right].timestamp;
            }
        }
    }

    if (found) {
        *out_best = best;
        return true;
    }

    return false;
}

static void test_differential_distributed_account_oracle(void) {

    const char *users[8] = {"alice", "bob", "carol", "root", NULL, ""};
    const char *ip_address[12] = {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4",
                                    "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8",
                                    "10.0.0.9", "10.0.0.10"
                                };
    srand(9001);

    for (int trial = 0; trial < 200; trial++) {
        size_t n = (size_t)(rand() % 40) + 1;
        double windows[] = {5.0, 10.0, 30.0, 60.0};

        double window = windows[rand() % 4];
        size_t min_distinct = (size_t)(rand() % 5) + 1;

        RefDistributingEvent raw[40] = {0};

        for (size_t i = 0; i < n; i++) {
            raw[i].ip_address = ip_address[rand() % 10];
            raw[i].timestamp = 1000 + (rand() % 120);
            raw[i].username = users[rand() % 6];
            raw[i].result = rand() % 4 == 0 ? AUTH_SUCCESS : AUTH_FAILURE;
        }

        LogStore *store = log_store_create();
        assert(store != NULL);

        for (size_t i = 0; i < n; i++) {
            assert(log_store_add(
                store, raw[i].timestamp, raw[i].ip_address, raw[i].username,
                "server1", raw[i].result
            ));
        }

        DistributedRecorder actual = {0};
        size_t actual_found = 0;

        assert(detector_find_distributed_account_in_store(
            store, min_distinct, window, record_distributed_alert, &actual,
            &actual_found
        ));

        DistributedAccountAlert expected[64] = {0};
        size_t expected_count = 0;

        for (size_t u = 0; u <= 3; u++){
            RefDistributingEvent user_events[40];
            size_t user_count = 0;

            for (size_t i = 0; i < n; i++){
                if (raw[i].result == AUTH_FAILURE && raw[i].username != NULL &&
                    strcmp(raw[i].username, users[u]) == 0
                ){
                    user_events[user_count++] = raw[i];
                }
            }

            if (user_count == 0){
                continue;
            }

            qsort(user_events, user_count, sizeof(user_events[0]), compare_ref_distributed_event);

            size_t ep_start = 0;

            while (ep_start < user_count) {

                size_t ep_end = ep_start + 1;

                while (ep_end < user_count &&
                    difftime(user_events[ep_end].timestamp, user_events[ep_end - 1].timestamp) <= window) {
                    ep_end++;
                }

                DistributedAccountAlert ep_peak = {0};
                if (ref_distributed_episode(
                    users[u], user_events, ep_start, ep_end,
                    min_distinct, window, &ep_peak
                )) {
                    expected[expected_count++] = ep_peak;
                }
                ep_start = ep_end;
            }
        }

        assert(actual_found == expected_count);
        assert(actual.count == expected_count);

        for (size_t i = 0; i < expected_count; i++){
            assert(strcmp(actual.alerts[i].username, expected[i].username) == 0);
            assert(actual.alerts[i].distinct_ips == expected[i].distinct_ips);
            assert(actual.alerts[i].failed_attempts == expected[i].failed_attempts);
            assert(actual.alerts[i].window_start == expected[i].window_start);
            assert(actual.alerts[i].window_end == expected[i].window_end);

        }

        log_store_destroy(store);

    }
}

static void test_attack_detector_with_ips(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    IpTable *table = ip_table_create(8);
    assert(table != NULL);

    const char *line1 = "Nov 10 14:30:15 server1 sshd[1234]: Failed password for root from 2001:db8::1 port 52341 ssh2";
    const char *line2 = "Nov 10 14:30:20 server1 sshd[1235]: Failed password for root from 2001:0db8::0001 port 52342 ssh2";
    const char *line3 = "Nov 10 14:30:25 server1 sshd[1236]: Failed password for root from 2001:DB8:0:0:0:0:0:1 port 52343 ssh2";

    ParseIssue issue1 = PARSE_ISSUE_NONE;

    assert(log_store_parse_ssh_line(
        store, line1, 2026, TIMESTAMP_UTC, 0, 0, &issue1 
    ) == PARSE_OK);

    ParseIssue issue2 = PARSE_ISSUE_NONE;

    assert(log_store_parse_ssh_line(
        store, line2, 2026, TIMESTAMP_UTC, 0, 10, &issue2
    ) == PARSE_OK);

    ParseIssue issue3 = PARSE_ISSUE_NONE;
    
    assert(log_store_parse_ssh_line(
        store, line3, 2026, TIMESTAMP_UTC, 0, 15, &issue3
    ) == PARSE_OK);

    assert(detector_populate_ip_table(table, store));
    assert(ip_table_size(table) == 1);
    assert(ip_table_get_count(table, "2001:db8::1") == 3);

    BigBurstRecorder burst_context = {0};
    size_t alerts_found = 0;

    assert(detector_find_burst_alerts_in_store(
        store, 3, 60.0, record_big_burst_alert, &burst_context, &alerts_found
    ));

    assert(alerts_found == 1);
    assert(burst_context.count == 1);
    assert(strcmp(burst_context.alerts[0].ip_address, "2001:db8::1") == 0);

    DistributedRecorder distributed_context = {0};
    size_t distributed_alerts_found = 0;

    assert(detector_find_distributed_account_in_store(
        store, 2, 60.0, record_distributed_alert, 
        &distributed_context, &distributed_alerts_found
    ));

    assert(distributed_alerts_found == 0);

    log_store_destroy(store);
    ip_table_destroy(table);
}

static void test_count_alert_determinism(void){

    for (size_t i = 0; i < 5; i++){
        IpTable *table = ip_table_create(8);
        assert(table != NULL);

        for (size_t j = 0; j < 5; j++){
            assert(ip_table_insert(table, "10.0.0.3"));
            if (j < 3){
                assert(ip_table_insert(table, "10.0.0.2"));
                assert(ip_table_insert(table, "10.0.0.1"));
            }
        }

        RecordedCountAlertContext recorded = {0};
        size_t alerts_found = 0;

        assert(detector_find_count_alerts(
            table, 3, record_count_alert, &recorded, &alerts_found
        ));

        assert(alerts_found == 3);
        assert(recorded.count == 3);

        // 1st: highest count (5)
        assert(strcmp(recorded.alerts[0].ip_address, "10.0.0.3") == 0);
        assert(recorded.alerts[0].failed_attempts == 5);

        // 2nd: tied count (3), wins alphabetical tie-break ("10.0.0.1" < "10.0.0.2")
        assert(strcmp(recorded.alerts[1].ip_address, "10.0.0.1") == 0);
        assert(recorded.alerts[1].failed_attempts == 3);

        // 3rd: tied count (3), second alphabetically
        assert(strcmp(recorded.alerts[2].ip_address, "10.0.0.2") == 0);
        assert(recorded.alerts[2].failed_attempts == 3);

        ip_table_destroy(table);
    }
}

static void test_evidence_provenance(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line0 = "Nov 10 14:30:10 host1 sshd[1234]: Failed password for alice from 10.0.0.99 port 52341 ssh2";
    const char *line1 = "Nov 10 14:30:11 host1 sshd[1234]: Accepted password for admin from 10.0.0.99 port 52341 ssh2";
    const char *line2 = "Nov 10 14:30:15 host2 sshd[1234]: Failed password for bob from 10.0.0.99 port 52341 ssh2";
    const char *line3 = "Nov 10 14:30:15 host3 sshd[1234]: Failed password for charlie from 10.0.0.99 port 52341 ssh2";
    const char *line4 = "Nov 10 14:30:16 host2 sshd[1234]: Accepted password for bob from 10.0.0.99 port 52341 ssh2";

    ParseIssue issue0 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, line0, 2026, TIMESTAMP_UTC, 0, 10, &issue0
    ) == PARSE_OK);

    ParseIssue issue1 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, line1, 2026, TIMESTAMP_UTC, 0, 10, &issue1
    ) == PARSE_OK);

    ParseIssue issue2 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, line2, 2026, TIMESTAMP_UTC, 0, 10, &issue2
    ) == PARSE_OK);

    ParseIssue issue3 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, line3, 2026, TIMESTAMP_UTC, 0, 10, &issue3
    ) == PARSE_OK);

    ParseIssue issue4 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, line4, 2026, TIMESTAMP_UTC, 0, 10, &issue4
    ) == PARSE_OK);

    EvidenceRecorder burst_rec = {0};
    size_t burst_found = 0;

    assert(detector_find_burst_alerts_in_store(
        store, 3, 60.0, record_burst_evidence, &burst_rec, &burst_found
    ));

    assert(burst_found == 1);
    assert(burst_rec.alert_count == 1);
    assert(burst_rec.saved_id_count == 3);
    assert(burst_rec.saved_ids[0] == 1);
    assert(burst_rec.saved_ids[1] == 3);
    assert(burst_rec.saved_ids[2] == 4);

    EvidenceRecorder account_targeting_rec = {0};
    size_t account_targeting_found = 0;

    assert(detector_find_account_targeting_in_store(
        store, 3, 60.0, record_account_targeting_evidence, &account_targeting_rec,
        &account_targeting_found
    ));

    assert(account_targeting_found == 1);
    assert(account_targeting_rec.alert_count == 1);
    assert(account_targeting_rec.saved_id_count == 3);
    assert(account_targeting_rec.saved_ids[0] == 1);
    assert(account_targeting_rec.saved_ids[1] == 3);
    assert(account_targeting_rec.saved_ids[2] == 4);

   
    EvidenceRecorder cross_host_rec = {0};
    size_t cross_host_found = 0;

    assert(detector_find_cross_host_in_store(
        store, 3, 60.0, record_cross_host_evidence, &cross_host_rec,
        &cross_host_found
    ));

    assert(cross_host_found== 1);
    assert(cross_host_rec.alert_count == 1);
    assert(cross_host_rec.saved_id_count == 3);
    assert(cross_host_rec.saved_ids[0] == 1);
    assert(cross_host_rec.saved_ids[1] == 3);
    assert(cross_host_rec.saved_ids[2] == 4);

    log_store_destroy(store);
}

typedef struct {
    const char *username;
    size_t ids[16];
    size_t id_count;
} RecordedDistributedAlert;

typedef struct {
    RecordedDistributedAlert alerts[8];
    size_t alert_count;
} DistributedAlertRecorder;

static void record_distributed_alert_2(const DistributedAccountAlert *alert, void *context){

    DistributedAlertRecorder *rec = context;
    if(alert == NULL || rec == NULL){
        return;
    }

    if (rec->alert_count < 8){
        RecordedDistributedAlert *slot = &rec->alerts[rec->alert_count];
        slot->username = alert->username;
        slot->id_count = alert->event_id_count;
        for (size_t i = 0; i < alert->event_id_count && i < 16; i++){
            slot->ids[i] = alert->event_ids[i];
        }
    }
    rec->alert_count++;
}

static void test_distributed_account_provenance_and_reordering(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *failed_root1 = "Nov 10 14:30:10 host1 sshd[101]: Failed password for root from 10.0.1.1 port 50001 ssh2";
    const char *failed_root2 = "Nov 10 14:30:11 host1 sshd[102]: Failed password for root from 10.0.1.2 port 50002 ssh2";
    const char *failed_root3 = "Nov 10 14:30:11 host1 sshd[102]: Failed password for root from 10.0.1.2 port 50002 ssh2";
    const char *failed_root4 = "Nov 10 14:30:12 host1 sshd[104]: Failed password for root from 10.0.1.4 port 50004 ssh2";
    const char *failed_root5 = "Nov 10 14:30:13 host1 sshd[105]: Failed password for root from 10.0.1.5 port 50005 ssh2";

    const char *failed_alice1 = "Nov 10 14:30:20 host1 sshd[106]: Failed password for alice from 10.0.2.1 port 50006 ssh2";
    const char *failed_alice2 = "Nov 10 14:30:21 host1 sshd[107]: Failed password for alice from 10.0.2.2 port 50007 ssh2";
    const char *failed_alice3 = "Nov 10 14:30:22 host1 sshd[108]: Failed password for alice from 10.0.2.3 port 50008 ssh2";
    const char *failed_alice4 = "Nov 10 14:30:22 host1 sshd[109]: Failed password for alice from 10.0.2.4 port 50009 ssh2";
    const char *failed_alice5 = "Nov 10 14:30:23 host1 sshd[110]: Failed password for alice from 10.0.2.5 port 50010 ssh2";

    ParseIssue issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, failed_root1, 2026, TIMESTAMP_UTC,
        0, 10,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_root2, 2026, TIMESTAMP_UTC,
        0, 20,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_root3, 2026, TIMESTAMP_UTC,
        0, 22,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_root4, 2026, TIMESTAMP_UTC,
        0, 23,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_root5, 2026, TIMESTAMP_UTC,
        0, 24,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_alice1, 2026, TIMESTAMP_UTC,
        0, 25,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_alice2, 2026, TIMESTAMP_UTC,
        0, 26,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_alice3, 2026, TIMESTAMP_UTC,
        0, 27,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_alice4, 2026, TIMESTAMP_UTC,
        0, 28,  &issue
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line(
        store, failed_alice5, 2026, TIMESTAMP_UTC,
        0, 29,  &issue
    ) == PARSE_OK);

    DistributedAlertRecorder rec = {0};
    size_t found = 0;
    assert(detector_find_distributed_account_in_store(
        store, 3, 60.0, record_distributed_alert_2, &rec, &found
    ));

    assert(found == 2);
    assert(rec.alert_count == 2);

    assert(strcmp(rec.alerts[0].username, "alice") == 0);
    assert(rec.alerts[0].id_count == 5);
    assert(rec.alerts[0].ids[0] == 6);
    assert(rec.alerts[0].ids[1] == 7);
    assert(rec.alerts[0].ids[2] == 8);
    assert(rec.alerts[0].ids[3] == 9);
    assert(rec.alerts[0].ids[4] == 10);

    assert(strcmp(rec.alerts[1].username, "root") == 0);
    assert(rec.alerts[1].id_count == 5);
    assert(rec.alerts[1].ids[0] == 1);
    assert(rec.alerts[1].ids[1] == 2);
    assert(rec.alerts[1].ids[2] == 3);
    assert(rec.alerts[1].ids[3] == 4);
    assert(rec.alerts[1].ids[4] == 5);

    log_store_destroy(store);
}

static void test_detector_unsorted_timestamps_rejected(void){

    const time_t drop_at_start[] = {2000, 1000};
    const time_t drop_in_middle[] = {1000, 2000, 1500};
    const double window_seconds = 60.0;

    FailureWindowPeak peak = {0};

    assert(!find_peak_failure_window(
        drop_at_start, 2, window_seconds, &peak
    ));
    assert(max_failures_in_window(drop_at_start, 2, window_seconds) == 0);
    assert(!has_failure_burst(drop_at_start, 2, 3, window_seconds));


    assert(!find_peak_failure_window(drop_in_middle, 3, window_seconds, &peak));
    assert(max_failures_in_window(drop_in_middle, 3, window_seconds) == 0);
    assert(!has_failure_burst(drop_in_middle, 3, 3, window_seconds));
}

int main(void) {

    test_is_suspicious();
    test_detection_report();
    test_detector_populate_ip_table();
    test_failure_burst();
    test_failures_in_window();
    test_detect_account_targeting();
    test_account_targeting_same_username();
    test_account_targeting_outside_window();
    test_account_targeting_different_IP();
    test_account_targeting_window_expiration();
    test_account_targeting_out_of_order();
    test_account_targeting_multiple_alerts();
    test_account_targeting_ignores_success();
    test_account_targeting_window_boundary();
    test_account_targeting_invalid_parameters();
    test_detector_find_account_targeting_in_store();
    test_detector_analyze_windows_in_store();
    test_account_targeting_peak_not_first_match();
    test_account_targeting_tie_breaks_by_attempts();
    test_account_targeting_multiple_episodes_same_ip();
    test_burst_multiple_episodes_same_ip();
    test_find_peak_failure_window();
    test_account_targeting_many_usernames_resizing();
    test_account_targeting_pruned_username_reappears();
    test_detector_config();
    test_differential_burst_oracle();
    test_differential_account_targeting_oracle();
    test_cross_host_filters_and_invalid_parms();
    test_cross_host_same_host_no_alert();
    test_cross_host_basic_and_peak();
    test_distributed_account_basic_and_uaf();
    test_differential_distributed_account_oracle();
    test_attack_detector_with_ips();
    test_count_alert_determinism();
    test_evidence_provenance();
    test_distributed_account_provenance_and_reordering();
    test_detector_unsorted_timestamps_rejected();

    printf("All test passed!\n\n");

    return 0;
}
