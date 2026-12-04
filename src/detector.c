#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "detector.h"
#include "entries.h"
#include "ip_table.h"
#include "event_index.h"
#include "siphash.h"

typedef struct {
    size_t threshold;
    CountAlert *alerts;
    size_t count;
    size_t capacity;
} DetectorContext;

typedef struct {
    const char *ip_address;
    time_t timestamp;
    size_t event_id;
} FailedEvent;

typedef struct {
    FailedEvent *events;
    size_t count;
    size_t capacity;
} FailureCollector;

typedef struct {
    const char *ip_address;
    const char *username;
    time_t timestamp;
    size_t event_id;
} AccountTargetingEvent;

typedef struct {
    AccountTargetingEvent *events;
    size_t count;
    size_t capacity;
    bool allocation_failed;
} AccountTargetingCollector;

typedef struct UsernameNode {
    const char *username;
    size_t frequency;
    struct UsernameNode *next;
} UsernameNode;

typedef struct {
    UsernameNode **buckets;
    size_t bucket_count;
    size_t distinct_count;

    SipHashKey hash_key;
} StringFrequencyTable;

typedef struct {
    IpTable *table;
    bool failed;
} IpTablePopulatedContext;

typedef struct {
    const char *ip_address;
    const char *hostname;
    time_t timestamp;
    size_t event_id;
} CrossHostEvent;

typedef struct {
    CrossHostEvent *events;
    size_t count;
    size_t capacity;
    bool allocation_failed;
} CrossHostCollector;

typedef struct {
    const char *ip_address;
    time_t timestamp;

    size_t event_id;
} DistributedEvent;

typedef struct {
    EventIndex *index;
    bool allocation_failed;
} UsernameIndexCollector;

typedef struct {
    DistributedAccountAlert alert;
    size_t evidence_offset;

} BufferedDistributedAlert;

typedef struct {
    const LogStore *store;
    size_t min_distinct_ips;
    double window_seconds;
    bool failed;

    BufferedDistributedAlert *alerts;
    size_t alert_count;
    size_t alert_capacity;

    size_t *evidence_pool;
    size_t evidence_count;
    size_t evidence_capacity;
} DistributedAccountContext;

static int compare_count_alerts(const void *a, const void *b){
    const CountAlert *first = a;
    const CountAlert *second = b;

    if (first->failed_attempts < second->failed_attempts) return 1;
    if (first->failed_attempts > second->failed_attempts) return -1;

    return strcmp(first->ip_address, second->ip_address);
}

static bool append_distributed_alert(
    const DistributedAccountAlert *alert,
    const DistributedEvent *events,
    size_t best_left,
    size_t best_right, 
    DistributedAccountContext *context
){

    DistributedAccountContext *ctx = context;

    if (alert == NULL || events == NULL || ctx == NULL){
        return false;
    }

    size_t slice_len = best_right - best_left + 1;

    if(slice_len > SIZE_MAX - ctx->evidence_count){
        ctx->failed = true;
        return false;
    }

    size_t needed = ctx->evidence_count + slice_len;

    if (needed > SIZE_MAX / 2){
        ctx->failed = true;
        return false;
    }

    if (needed > ctx->evidence_capacity){

        size_t new_evidence_capacity = ctx->evidence_capacity == 0 ? 8 : ctx->evidence_capacity;
        
        while(new_evidence_capacity < needed){
            if (new_evidence_capacity > SIZE_MAX / 2){
                ctx->failed = true;
                return false;
            }
            new_evidence_capacity *= 2;
        }

        if (new_evidence_capacity > SIZE_MAX /sizeof(size_t)){
            ctx->failed = true;
            return false;
        }

        size_t *temp = realloc(ctx->evidence_pool, new_evidence_capacity * sizeof(*temp));

        if(temp == NULL){
            ctx->failed = true;
            return false;
        }

        ctx->evidence_pool = temp;
        ctx->evidence_capacity = new_evidence_capacity;
    }

    if (ctx->alert_count >= ctx->alert_capacity){
        if (ctx->alert_capacity > SIZE_MAX / 2){
            ctx->failed = true;
            return false;
        }
        
        size_t new_alert_capacity = ctx->alert_capacity == 0 ? 8 : ctx->alert_capacity * 2;

        if (new_alert_capacity > SIZE_MAX / sizeof(BufferedDistributedAlert)){
            ctx->failed = true;
            return false;
        }

        BufferedDistributedAlert *alerts = realloc(ctx->alerts, new_alert_capacity * sizeof(*alerts));

        if(alerts == NULL){
            ctx->failed = true;
            return false;
        }

        ctx->alerts = alerts;
        ctx->alert_capacity = new_alert_capacity;
    }

    size_t offset = ctx->evidence_count;

    for (size_t k = 0; k < slice_len; k++){
        ctx->evidence_pool[offset + k] = events[best_left + k].event_id;
    }

    ctx->evidence_count = needed;

    BufferedDistributedAlert item = {
        .alert = *alert,
        .evidence_offset = offset
    };

    item.alert.event_id_count = slice_len;
    item.alert.event_ids = NULL;

    ctx->alerts[ctx->alert_count++] = item;

    return true;
}

static int compare_distributed_alerts(const void *a, const void *b){
    const BufferedDistributedAlert *e1 = a;
    const BufferedDistributedAlert *e2 = b;

    int result = strcmp(e1->alert.username, e2->alert.username);

    if (result == 0){
        if (e1->alert.window_start < e2->alert.window_start) return -1;
        if (e1->alert.window_start > e2->alert.window_start) return 1;
        if (e1->alert.window_end < e2->alert.window_end) return -1;
        if (e1->alert.window_end > e2->alert.window_end) return 1;

        return 0;
    }

    return result;
}


static void populate_ip_table_callback(const LogEventView *event, void *context) {

    IpTablePopulatedContext *ctx = context;

    if (ctx->failed || event == NULL) {
        return;
    }
    if (event->result == AUTH_FAILURE) {
        if (!ip_table_insert(ctx->table, event->ip_address)) {
            ctx->failed = true;
        }
    }
}

bool detector_populate_ip_table(IpTable *table, const LogStore *store) {
    if (table == NULL || store == NULL) {
        return false;
    }

    IpTablePopulatedContext ctx = {.table = table, .failed = false};

    log_store_foreach(store, populate_ip_table_callback, &ctx);
    return !ctx.failed;
}

static size_t hash_username(const char *username, size_t bucket_count, SipHashKey key) {

    if (username == NULL){
        return 0;
    }

    return (size_t)(siphash24_str(username, key) % bucket_count);
}

static bool string_freq_decrement(StringFrequencyTable *table, const char *username) {

    if (table == NULL || username == NULL || table->buckets == NULL || table->bucket_count == 0) {
        return false;
    }

    size_t index = hash_username(username, table->bucket_count, table->hash_key);

    UsernameNode **link = &table->buckets[index];

    while (*link != NULL) {

        UsernameNode *current = *link;

        if (strcmp(current->username, username) == 0) {
            current->frequency--;

            if (current->frequency == 0) {
                *link = current->next;
                free(current);
                table->distinct_count--;
            }

            return true;
        }

        link = &current->next;
    }

    return false;
}

static bool string_freq_resize(StringFrequencyTable *table) {

    if (table == NULL || table->buckets == NULL || table->bucket_count == 0 ||
        table->bucket_count > SIZE_MAX / 2) {
        return false;
    }

    size_t new_bucket_count = table->bucket_count * 2;

    if (new_bucket_count > SIZE_MAX / sizeof(UsernameNode)){
        return false;
    }
    
    UsernameNode **new_buckets = calloc(new_bucket_count, sizeof(*new_buckets));

    if (new_buckets == NULL) {
        return false;
    }

    for (size_t i = 0; i < table->bucket_count; i++) {

        UsernameNode *current = table->buckets[i];

        while (current != NULL) {
            UsernameNode *next = current->next;
            size_t new_index = hash_username(current->username, new_bucket_count, table->hash_key);

            current->next = new_buckets[new_index];
            new_buckets[new_index] = current;

            current = next;
        }
    }

    free(table->buckets);
    table->buckets = new_buckets;
    table->bucket_count = new_bucket_count;

    return true;
}

static bool string_freq_increment(StringFrequencyTable *table, const char *username) {
    if (table == NULL || username == NULL || table->buckets == NULL || table->bucket_count == 0) {

        return false;
    }

    size_t index = hash_username(username, table->bucket_count, table->hash_key);

    UsernameNode *current = table->buckets[index];

    while (current != NULL) {

        if (strcmp(current->username, username) == 0) {

            current->frequency++;
            return true;
        }

        current = current->next;
    }

    if ((double)(table->distinct_count + 1) / (double)table->bucket_count >= 0.75) {
        if (!string_freq_resize(table)) {
            return false;
        }

        index = hash_username(username, table->bucket_count, table->hash_key);
    }

    UsernameNode *new_node = malloc(sizeof(*new_node));

    if (new_node == NULL) {
        return false;
    }

    new_node->frequency = 1;
    new_node->username = username;
    table->distinct_count++;

    new_node->next = table->buckets[index];
    table->buckets[index] = new_node;

    return true;
}

static bool string_freq_init(StringFrequencyTable *table, size_t bucket_count) {

    if (table == NULL || bucket_count == 0) {
        return false;
    }

    if (bucket_count > SIZE_MAX / 2) {
        return false;
    }

    if (bucket_count > SIZE_MAX /sizeof(UsernameNode)){
        return false;
    }

    SipHashKey key = {0};

    if (!siphash_random_key(&key)){
        return false;
    }

    UsernameNode **new_buckets = calloc(bucket_count, sizeof(*new_buckets));

    if (new_buckets == NULL) {
        return false;
    }

    table->buckets = new_buckets;
    table->bucket_count = bucket_count;
    table->distinct_count = 0;
    table->hash_key = key;

    return true;
}

static void string_freq_destroy(StringFrequencyTable *table) {

    if (table == NULL) {
        return;
    }

    for (size_t i = 0; i < table->bucket_count; i++) {

        UsernameNode *current = table->buckets[i];

        while (current != NULL) {
            UsernameNode *next = current->next;

            free(current);

            current = next;
        }
    }
    free(table->buckets);
    table->buckets = NULL;
    table->bucket_count = 0;
    table->distinct_count = 0;
}

static int compare_account_targeting_events(const void *a, const void *b) {

    const AccountTargetingEvent *first = a;
    const AccountTargetingEvent *second = b;

    int result = strcmp(first->ip_address, second->ip_address);

    if (result == 0) {

        if (first->timestamp < second->timestamp) return -1;
        if (first->timestamp > second->timestamp) return 1;
        if (first->event_id < second->event_id) return -1;
        if (first->event_id > second->event_id) return 1;

        return 0;
    }

    return result;
}

static void collect_account_targeting_event(const LogEventView *event, void *context) {
    AccountTargetingCollector *collector = context;

    if (collector->allocation_failed) {
        return;
    }

    if (event->result == AUTH_FAILURE && event->username != NULL && event->username[0] != '\0') {

        if (collector->count >= collector->capacity) {

            if (collector->capacity > SIZE_MAX / 2){
                collector->allocation_failed = true;
                return;
            }

            size_t new_capacity = collector->capacity == 0 ? 8 : 2 * collector->capacity;

            if (new_capacity > SIZE_MAX / sizeof(*collector->events)){
                collector->allocation_failed = true;
                return;
            }

            AccountTargetingEvent *temp = realloc(collector->events, new_capacity * sizeof(*temp));

            if (temp == NULL) {
                collector->allocation_failed = true;
                return;
            }

            collector->events = temp;
            collector->capacity = new_capacity;
        }

        collector->events[collector->count].ip_address = event->ip_address;
        collector->events[collector->count].username = event->username;
        collector->events[collector->count].timestamp = event->timestamp;
        collector->events[collector->count].event_id = event->event_id;

        collector->count++;
    }
}

static bool analyze_account_targeting_episode(const AccountTargetingEvent *events, size_t ep_start,
                                              size_t ep_end, size_t min_distinct_usernames,
                                              double window_seconds,
                                              AccountTargetingCallback callback, void *context,
                                              size_t *alerts_found) {
    StringFrequencyTable frequencies = {0};

    if (!string_freq_init(&frequencies, 16)) {
        return false;
    }

    bool found_peak = false;
    AccountTargetingAlert best = {0};
    size_t best_left = ep_start;
    size_t best_right = ep_start;
    size_t left = ep_start;

    for (size_t right = ep_start; right < ep_end; right++) {
        while (difftime(events[right].timestamp, events[left].timestamp) > window_seconds) {
            if (!string_freq_decrement(&frequencies, events[left].username)) {
                string_freq_destroy(&frequencies);
                return false;
            }
            left++;
        }

        if (!string_freq_increment(&frequencies, events[right].username)) {
            string_freq_destroy(&frequencies);
            return false;
        }

        if (frequencies.distinct_count >= min_distinct_usernames) {

            size_t attempts = right - left + 1;
            size_t distinct = frequencies.distinct_count;

            bool is_better =
                !found_peak || distinct > best.distinct_usernames ||
                (distinct == best.distinct_usernames && attempts > best.failed_attempts);
            if (is_better) {

                best_right = right;
                best_left = left;

                best.ip_address = events[ep_start].ip_address;
                best.window_start = events[left].timestamp;
                best.window_end = events[right].timestamp;
                best.failed_attempts = attempts;
                best.distinct_usernames = distinct;

                found_peak = true;
            }
        }
    }

    string_freq_destroy(&frequencies);

    if (found_peak) {

        size_t evidence_count = best_right - best_left + 1;

        if(evidence_count > SIZE_MAX / sizeof(size_t)){
            return false;
        }

        size_t *evidence = malloc(evidence_count * sizeof(*evidence));

        if(evidence == NULL){
            return false;
        }

        for (size_t k = 0; k < evidence_count; k++){
            evidence[k] = events[best_left + k].event_id;            
        }

        best.event_ids = evidence;
        best.event_id_count = evidence_count;

        callback(&best, context);
        (*alerts_found)++;
        free(evidence);
    }

    return true;
}

static bool analyze_account_targeting_events(AccountTargetingCollector *collector,
                                             size_t min_distinct_usernames, double window_seconds,
                                             AccountTargetingCallback callback, void *context,
                                             size_t *alerts_found) {

    size_t start = 0;

    while (start < collector->count) {

        size_t end = start + 1;

        while (end < collector->count && strcmp(collector->events[start].ip_address,
                                                collector->events[end].ip_address) == 0) {

            end++;
        }

        size_t ep_start = start;
        while (ep_start < end) {
            size_t ep_end = ep_start + 1;
            while (ep_end < end &&
                   difftime(collector->events[ep_end].timestamp,
                            collector->events[ep_end - 1].timestamp) <= window_seconds) {

                ep_end++;
            }

            if (ep_end - ep_start >= min_distinct_usernames) {
                if (!analyze_account_targeting_episode(collector->events, ep_start, ep_end,
                                                       min_distinct_usernames, window_seconds,
                                                       callback, context, alerts_found)) {
                    return false;
                }
            }

            ep_start = ep_end;
        }

        start = end;
    }

    return true;
}

bool detector_find_account_targeting_in_store(const LogStore *store, size_t min_distinct_usernames,
                                              double window_seconds,
                                              AccountTargetingCallback callback, void *context,
                                              size_t *alerts_found) {

    if (min_distinct_usernames == 0 || store == NULL || !isfinite(window_seconds) ||
        window_seconds <= 0.0 || alerts_found == NULL || callback == NULL) {
        return false;
    }

    *alerts_found = 0;
    AccountTargetingCollector collector = {0};

    log_store_foreach(store, collect_account_targeting_event, &collector);

    if (collector.allocation_failed) {
        free(collector.events);
        return false;
    }

    if (collector.count > 1) {
        qsort(collector.events, collector.count, sizeof(*collector.events),
              compare_account_targeting_events);
    }

    if (!analyze_account_targeting_events(&collector, min_distinct_usernames, window_seconds,
                                          callback, context, alerts_found)) {
        free(collector.events);
        return false;
    }

    free(collector.events);

    return true;
}

static bool find_peak_burst_in_episode(const FailedEvent *events, size_t ep_start, size_t ep_end,
                                       double window_seconds, FailureWindowPeak *out_peak, size_t *out_best_left, size_t *out_best_right) {

    if (events == NULL || ep_start >= ep_end || !isfinite(window_seconds) ||
        window_seconds <= 0.0 || out_peak == NULL || out_best_left == NULL || out_best_right == NULL) {
        return false;
    }

    size_t left = ep_start;
    FailureWindowPeak best = {0};
    size_t best_right = 0;
    size_t best_left = 0;

    for (size_t right = ep_start; right < ep_end; right++) {

        while (difftime(events[right].timestamp, events[left].timestamp) > window_seconds) {
            left++;
        }

        size_t attempts = right - left + 1;

        if (attempts > best.failed_attempts) {
            best.failed_attempts = attempts;
            best.window_start = events[left].timestamp;
            best.window_end = events[right].timestamp;

            best_left = left;
            best_right = right;
        }
    }

    *out_peak = best;
    *out_best_left = best_left;
    *out_best_right = best_right;

    return true;
}

static int compare_failed_events(const void *a, const void *b) {

    const FailedEvent *first = a;
    const FailedEvent *second = b;
    int result = strcmp(first->ip_address, second->ip_address);

    if (result == 0) {

        if (first->timestamp < second->timestamp) return -1;
        if (first->timestamp > second->timestamp) return 1;
        if (first->event_id < second->event_id) return -1;
        if (first->event_id > second->event_id) return 1;

        return 0;
    }

    return result;
}

static void collect_failed_event(const LogEventView *event, void *context) {
    FailureCollector *collector = context;

    if (event->result == AUTH_FAILURE && collector->count < collector->capacity) {

        collector->events[collector->count].timestamp = event->timestamp;
        collector->events[collector->count].ip_address = event->ip_address;
        collector->events[collector->count].event_id = event->event_id;

        collector->count++;
    }
}

static bool analyze_collected_failures(FailureCollector *collector, size_t threshold,
                                       double window_seconds, BurstAlertsCallback callback,
                                       void *context, size_t *alerts_found) {

    if (threshold == 0 || !isfinite(window_seconds) || window_seconds <= 0.0) {
        return false;
    }

    if (collector->count > 1) {
        qsort(collector->events, collector->count, sizeof(*collector->events),
              compare_failed_events);
    }

    size_t start = 0;
    size_t best_right = 0;
    size_t best_left = 0;

    while (start < collector->count) {

        size_t end = start + 1;

        while (end < collector->count && strcmp(collector->events[start].ip_address,
                                                collector->events[end].ip_address) == 0) {
            end++;
        }

        size_t ep_start = start;

        while (ep_start < end) {
            size_t ep_end = ep_start + 1;

            while (ep_end < end &&
                   difftime(collector->events[ep_end].timestamp,
                            collector->events[ep_end - 1].timestamp) <= window_seconds) {
                ep_end++;
            }

            if (ep_end - ep_start >= threshold) {

                FailureWindowPeak peak = {0};
                if (find_peak_burst_in_episode(collector->events, ep_start, ep_end, window_seconds,
                                               &peak, &best_left, &best_right) &&
                    peak.failed_attempts >= threshold) {

                    BurstAlert alert = {.ip_address = collector->events[start].ip_address,
                                        .window_start = peak.window_start,
                                        .window_end = peak.window_end,
                                        .failed_attempts = peak.failed_attempts
                                    };
                    size_t evidence_count = best_right - best_left + 1;

                    if (evidence_count > SIZE_MAX / sizeof(size_t)){
                        return false;
                    }

                    size_t *evidence = malloc(evidence_count * sizeof(*evidence));

                    if(evidence == NULL){
                        return false;
                    }

                    for (size_t k = 0; k < evidence_count; k++){
                        evidence[k] = collector->events[best_left + k].event_id;
                    }

                    alert.event_ids = evidence;
                    alert.event_id_count = evidence_count;

                    callback(&alert, context);
                    (*alerts_found)++;
                    free(evidence);
                }
            }
            ep_start = ep_end;
        }
        start = end;
    }

    return true;
}

bool detector_find_burst_alerts_in_store(const LogStore *store, size_t threshold,
                                         double window_seconds, BurstAlertsCallback callback,
                                         void *context, size_t *alerts_found) {

    if (store == NULL || threshold == 0 || !isfinite(window_seconds) || window_seconds <= 0.0 ||
        callback == NULL || alerts_found == NULL) {
        return false;
    }

    *alerts_found = 0;

    size_t failure_count = log_store_count_by_event(store, AUTH_FAILURE);

    if (failure_count == 0) {
        return true;
    }

    if (failure_count > SIZE_MAX / sizeof(FailedEvent)) {
        return false;
    }

    FailedEvent *events = malloc(failure_count * sizeof(*events));

    if (events == NULL) {
        return false;
    }

    FailureCollector collector = {.events = events, .count = 0, .capacity = failure_count};

    log_store_foreach(store, collect_failed_event, &collector);

    bool ok = analyze_collected_failures(&collector, threshold, window_seconds, callback, context,
                               alerts_found);

    free(events);
    return ok;
}

static void detect_ip(const char *ip_address, size_t failed_attempts, void *context) {
    DetectorContext *config = context;

    if (is_suspicious(failed_attempts, config->threshold)) {

        if(config->count < config->capacity){
            CountAlert alert = {
                .ip_address = ip_address, 
                .failed_attempts = failed_attempts,
                .event_ids = NULL,
                .event_id_count = 0
            };

            config->alerts[config->count++] = alert;
        }
    }
}

bool detector_find_count_alerts(const IpTable *table, size_t threshold, CountAlertCallback callback,
                                void *context, size_t *alerts_found) {

    if (table == NULL || threshold == 0 || callback == NULL || alerts_found == NULL) {
        return false;
    }

    *alerts_found = 0;

    size_t table_size = ip_table_size(table);

    if (table_size == 0){
        return true;
    }

    if (table_size > SIZE_MAX / sizeof(CountAlert)){
        return false;
    }

    CountAlert *alerts = malloc(table_size * sizeof(*alerts));

    if(alerts == NULL){
        return false;
    }

    DetectorContext config = {
        .threshold = threshold,
        .alerts = alerts,
        .count = 0,
        .capacity = table_size
    };

    ip_table_foreach(table, detect_ip, &config);

    if (config.count > 1){
        qsort(config.alerts, config.count, sizeof(config.alerts[0]), compare_count_alerts);
    }

    for (size_t i = 0; i < config.count; i++){
        callback(&config.alerts[i], context);
        (*alerts_found)++;
    }

    free(alerts);

    return true;
}

bool is_suspicious(size_t failed_attempts, size_t threshold) {

    if (threshold == 0) {
        return false;
    }

    return failed_attempts >= threshold;
}

bool has_failure_burst(const time_t *timestamps, size_t count, size_t threshold,
                       double window_seconds) {

    return threshold > 0 && max_failures_in_window(timestamps, count, window_seconds) >= threshold;
}

size_t max_failures_in_window(const time_t *timestamps, size_t count, double window_seconds) {

    if (timestamps == NULL || !isfinite(window_seconds) || window_seconds <= 0.0) {
        return 0;
    }

    FailureWindowPeak peak = {0};

    if (!find_peak_failure_window(timestamps, count, window_seconds, &peak)) {
        return 0;
    }

    return peak.failed_attempts;
}

bool find_peak_failure_window(const time_t *timestamps, size_t count, double window_seconds,
                              FailureWindowPeak *out_peak) {

    if (timestamps == NULL || count == 0 || !isfinite(window_seconds) || window_seconds <= 0.0 ||
        out_peak == NULL) {
        return false;
    }

    size_t left = 0;
    FailureWindowPeak best = {0};

    for (size_t right = 0; right < count; right++) {

        if (right > 0 && timestamps[right] < timestamps[right - 1]){
            return false;
        }

        while (difftime(timestamps[right], timestamps[left]) > window_seconds) {
            left++;
        }

        size_t attempts = right - left + 1;

        if (attempts > best.failed_attempts) {
            best.failed_attempts = attempts;
            best.window_start = timestamps[left];
            best.window_end = timestamps[right];
        }
    }

    *out_peak = best;
    return true;
}

DetectorConfig detector_config_default(void) {

    DetectorConfig config = {.burst_threshold = 3,
                             .burst_window_seconds = 60.0,
                             .count_threshold = 3,
                             .target_min_usernames = 3,
                             .target_window_seconds = 60.0,

                             .cross_host_min_hosts = 2,
                             .cross_host_window_seconds = 300.0,
                            
                             .distributed_min_ips = 3,
                             .distributed_window_seconds = 3600.0
                            };

    return config;
}

bool detector_config_is_valid(const DetectorConfig *config) {

    if (config == NULL || config->burst_threshold == 0 || config->count_threshold == 0 ||
        config->target_min_usernames == 0 || !isfinite(config->burst_window_seconds) ||
        !isfinite(config->target_window_seconds) || config->burst_window_seconds <= 0.0 ||
        config->target_window_seconds <= 0.0 || config->cross_host_min_hosts == 0 ||
        !isfinite(config->cross_host_window_seconds) || config->cross_host_window_seconds <= 0.0 ||
        config->distributed_min_ips == 0 || !isfinite(config->distributed_window_seconds) ||
        config->distributed_window_seconds <= 0.0
    ) {
        return false;
    }

    return true;
}

static bool analyze_cross_host_episode(const CrossHostEvent *events, size_t ep_start, size_t ep_end,
                                       size_t min_distinct_hosts, double window_seconds,
                                       CrossHostCallback callback, void *context,
                                       size_t *alerts_found) {
    StringFrequencyTable frequencies = {0};

    if (!string_freq_init(&frequencies, 16)) {
        return false;
    }

    bool found_peak = false;
    CrossHostAlert best = {0};
    size_t best_left = 0;
    size_t best_right = 0;
    size_t left = ep_start;

    for (size_t right = ep_start; right < ep_end; right++) {
        while (difftime(events[right].timestamp, events[left].timestamp) > window_seconds) {
            if (!string_freq_decrement(&frequencies, events[left].hostname)) {
                string_freq_destroy(&frequencies);
                return false;
            }
            left++;
        }

        if (!string_freq_increment(&frequencies, events[right].hostname)) {
            string_freq_destroy(&frequencies);
            return false;
        }

        if (frequencies.distinct_count >= min_distinct_hosts) {

            size_t attempts = right - left + 1;
            size_t distinct = frequencies.distinct_count;

            bool is_better = !found_peak || distinct > best.distinct_hosts ||
                             (distinct == best.distinct_hosts && attempts > best.failed_attempts);
            if (is_better) {

                best_left = left;
                best_right = right;

                best.ip_address = events[ep_start].ip_address;
                best.window_start = events[left].timestamp;
                best.window_end = events[right].timestamp;
                best.failed_attempts = attempts;
                best.distinct_hosts = distinct;

                found_peak = true;
            }
        }
    }
    string_freq_destroy(&frequencies);

    if (found_peak) {

        size_t evidence_count = best_right - best_left + 1;

        if (evidence_count > SIZE_MAX / sizeof(size_t)){
            return false;
        }

        size_t *evidence = malloc(evidence_count *sizeof(*evidence));

        if(evidence == NULL){
            return false;
        }

        for (size_t k = 0; k < evidence_count; k++){
            evidence[k] = events[best_left + k].event_id;
        }

        best.event_ids = evidence;
        best.event_id_count = evidence_count;

        callback(&best, context);
        (*alerts_found)++;
        free(evidence);
    }

    return true;
}

static bool analyze_cross_host_events(CrossHostCollector *collector, size_t min_distinct_hosts,
                                      double window_seconds, CrossHostCallback callback,
                                      void *context, size_t *alerts_found) {

    size_t start = 0;

    while (start < collector->count) {

        size_t end = start + 1;

        while (end < collector->count && strcmp(collector->events[start].ip_address,
                                                collector->events[end].ip_address) == 0) {

            end++;
        }

        size_t ep_start = start;
        while (ep_start < end) {
            size_t ep_end = ep_start + 1;
            while (ep_end < end &&
                   difftime(collector->events[ep_end].timestamp,
                            collector->events[ep_end - 1].timestamp) <= window_seconds) {

                ep_end++;
            }

            if (ep_end - ep_start >= min_distinct_hosts) {
                if (!analyze_cross_host_episode(collector->events, ep_start, ep_end,
                                                min_distinct_hosts, window_seconds, callback,
                                                context, alerts_found)) {
                    return false;
                }
            }

            ep_start = ep_end;
        }

        start = end;
    }

    return true;
}

static int compare_cross_host_events(const void *a, const void *b) {

    const CrossHostEvent *first = a;
    const CrossHostEvent *second = b;

    int result = strcmp(first->ip_address, second->ip_address);

    if (result == 0) {

        if (first->timestamp < second->timestamp) return -1;
        if (first->timestamp > second->timestamp) return 1;
        if (first->event_id < second->event_id) return -1;
        if (first->event_id > second->event_id) return 1;

        return 0;
    }

    return result;
}

static void collect_cross_host_event(const LogEventView *event, void *context) {
    CrossHostCollector *collector = context;

    if (collector->allocation_failed) {
        return;
    }

    if (event->result == AUTH_FAILURE && event->hostname != NULL && event->hostname[0] != '\0') {

        if (collector->count >= collector->capacity) {

            if (collector->capacity > SIZE_MAX / 2){
                collector->allocation_failed = true;
                return;
            }

            size_t new_capacity = collector->capacity == 0 ? 8 : collector->capacity * 2;

            if (new_capacity > SIZE_MAX / sizeof(*collector->events)){
                collector->allocation_failed = true;
                return;
            }

            CrossHostEvent *temp = realloc(collector->events, new_capacity * sizeof(*temp));

            if (temp == NULL) {
                collector->allocation_failed = true;
                return;
            }

            collector->events = temp;
            collector->capacity = new_capacity;
        }

        collector->events[collector->count].ip_address = event->ip_address;
        collector->events[collector->count].hostname = event->hostname;
        collector->events[collector->count].timestamp = event->timestamp;
        collector->events[collector->count].event_id = event->event_id;

        collector->count++;
    }
}

bool detector_find_cross_host_in_store(const LogStore *store, size_t min_distinct_hosts,
                                       double window_seconds, CrossHostCallback callback,
                                       void *context, size_t *alerts_found) {

    if (min_distinct_hosts == 0 || store == NULL || !isfinite(window_seconds) ||
        window_seconds <= 0.0 || alerts_found == NULL || callback == NULL) {
        return false;
    }

    *alerts_found = 0;
    CrossHostCollector collector = {0};

    log_store_foreach(store, collect_cross_host_event, &collector);

    if (collector.allocation_failed) {
        free(collector.events);
        return false;
    }

    if (collector.count > 1) {
        qsort(collector.events, collector.count, sizeof(*collector.events),
              compare_cross_host_events);
    }

    if (!analyze_cross_host_events(&collector, min_distinct_hosts, window_seconds, callback,
                                   context, alerts_found)) {
        free(collector.events);
        return false;
    }

    free(collector.events);

    return true;
}

static void collect_username_failure_callback(const LogEventView *event, void *context){

    UsernameIndexCollector *collector = context;

    if (collector->allocation_failed || event == NULL){
        return;
    }

    if (event->result == AUTH_FAILURE && event->username != NULL &&
        event->username[0] != '\0' && event->ip_address != NULL &&
        event->ip_address[0] != '\0' 
    ){
        if (!event_index_add(collector->index, event->username, event->event_id)){
            collector->allocation_failed = true;
        }
    }
}

static int compare_distributed_events(const void *a, const void *b){

    const DistributedEvent *e1 = a;
    const DistributedEvent *e2 = b;

    if (e1->timestamp > e2->timestamp) return 1;
    if (e1->timestamp < e2->timestamp) return -1;
    if (e1->event_id < e2->event_id) return -1;
    if (e1->event_id > e2->event_id) return 1;

    return 0;
}

static bool analyze_distributed_episode(const char *username, const DistributedEvent *events, size_t ep_start, size_t ep_end,
                                       DistributedAccountContext *context) {
    StringFrequencyTable frequencies = {0};

    if (!string_freq_init(&frequencies, 16)) {
        return false;
    }

    bool found_peak = false;
    DistributedAccountAlert best = {0};
    size_t best_left = 0;
    size_t best_right = 0;
    size_t left = ep_start;

    for (size_t right = ep_start; right < ep_end; right++) {
        while (difftime(events[right].timestamp, events[left].timestamp) > context->window_seconds) {
            if (!string_freq_decrement(&frequencies, events[left].ip_address)) {
                string_freq_destroy(&frequencies);
                return false;
            }
            left++;
        }

        if (!string_freq_increment(&frequencies, events[right].ip_address)) {
            string_freq_destroy(&frequencies);
            return false;
        }

        if (frequencies.distinct_count >= context->min_distinct_ips) {

            size_t attempts = right - left + 1;
            size_t distinct = frequencies.distinct_count;

            bool is_better = !found_peak || distinct > best.distinct_ips ||
                             (distinct == best.distinct_ips && attempts > best.failed_attempts);
            if (is_better) {

                best_left = left;
                best_right = right;

                best.username = username;
                best.window_start = events[left].timestamp;
                best.window_end = events[right].timestamp;
                best.failed_attempts = attempts;
                best.distinct_ips = distinct;

                found_peak = true;
            }
        }
    }

    string_freq_destroy(&frequencies);

    if (found_peak) {
        if(!append_distributed_alert(
            &best, events, best_left, best_right, context
        )){
            return false;
        }
    }

    return true;
}

static void analyze_distributed_username_callback(
    const char *username, const size_t *event_ids,
    size_t count, void *context
){

    (void)username;

    DistributedAccountContext *ctx = context;

    if(ctx->failed || count < ctx->min_distinct_ips){
        return;
    }

    if (count > SIZE_MAX / sizeof(DistributedEvent)){
        ctx->failed = true;
        return;
    }

    DistributedEvent *events = malloc(count * sizeof(*events));

    if(events == NULL){
        ctx->failed = true;
        return;
    }

    const char *store_username = NULL;

    for (size_t i = 0; i < count; i++){
        LogEventView view = {0};
        if (!log_store_get_event_by_id(ctx->store, event_ids[i], &view)){
            free(events);
            ctx->failed = true;
            return;
        }

        events[i].ip_address = view.ip_address;
        events[i].timestamp = view.timestamp;
        events[i].event_id = view.event_id;

        if (i == 0){
            store_username = view.username;
        }
    }

    if (count > 1){
        qsort(events, count, sizeof(*events), compare_distributed_events);
    }

    size_t ep_start = 0;

    while (ep_start < count){

        size_t ep_end = ep_start + 1;

        while(ep_end < count && 
            difftime(events[ep_end].timestamp, events[ep_end - 1].timestamp) <= ctx->window_seconds
        ){
            ep_end++;
        }

        if (ep_end - ep_start >= ctx->min_distinct_ips){
            if (!analyze_distributed_episode(
                store_username, events, ep_start, ep_end, ctx
            )){
                ctx->failed = true;
                break;
            }
        }
        ep_start = ep_end;
    }

    free(events);
}

bool detector_find_distributed_account_in_store(
    const LogStore *store, size_t min_distinct_ips,
    double window_seconds, DistributedAccountCallback callback,
    void *context, size_t *alerts_found
) {

    if (store == NULL || min_distinct_ips == 0 ||
        !isfinite(window_seconds) || window_seconds <= 0.0 || callback == NULL ||
        alerts_found == NULL
    ){
        return false;
    }

    *alerts_found = 0;
    EventIndex *index = event_index_create(16);
    if(index == NULL){
        return false;
    }

    UsernameIndexCollector collector = {0};

    collector.index = index;
    collector.allocation_failed = false;

    log_store_foreach(store, collect_username_failure_callback, &collector);

    if(collector.allocation_failed){
        event_index_destroy(index);
        return false;
    }

    DistributedAccountContext ctx = {
        .store = store,
        .min_distinct_ips = min_distinct_ips,
        .window_seconds = window_seconds,
        .alerts = NULL,
        .alert_capacity = 0,
        .alert_count = 0,
        .failed = false,
        .evidence_capacity = 0,
        .evidence_count = 0,
        .evidence_pool = NULL
    };

    event_index_foreach(index, analyze_distributed_username_callback, &ctx);

    event_index_destroy(index);

    if(ctx.failed){
        free(ctx.alerts);
        free(ctx.evidence_pool);
        return false;
    }

    if (ctx.alert_count > 1){
        qsort(ctx.alerts, ctx.alert_count, sizeof(ctx.alerts[0]), compare_distributed_alerts);
    }
    
    for (size_t i = 0; i < ctx.alert_count; i++){
        DistributedAccountAlert out = ctx.alerts[i].alert;

        out.event_ids = ctx.evidence_pool + ctx.alerts[i].evidence_offset;
        callback(&out, context);
        (*alerts_found)++;
    }

    free(ctx.alerts);
    free(ctx.evidence_pool);
    return true;
}
