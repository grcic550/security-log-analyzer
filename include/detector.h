#ifndef DETECTOR_H
#define DETECTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#include "entries.h"
#include "ip_table.h"

typedef struct {
    const char *ip_address;

    time_t window_start;
    time_t window_end;

    size_t failed_attempts;
    size_t distinct_usernames;

    const size_t *event_ids;
    size_t event_id_count;

} AccountTargetingAlert;

typedef struct FailureWindowPeak {
    time_t window_start;
    time_t window_end;
    size_t failed_attempts;
} FailureWindowPeak;

typedef struct {
    const char *ip_address;
    time_t window_start;
    time_t window_end;
    size_t failed_attempts;

    const size_t *event_ids;
    size_t event_id_count;
} BurstAlert;

typedef struct {
    const char *ip_address;
    size_t failed_attempts;

    const size_t *event_ids;
    size_t event_id_count;
} CountAlert;

typedef struct {
    size_t cross_host_min_hosts;
    double cross_host_window_seconds;

    size_t distributed_min_ips;
    double distributed_window_seconds;

    size_t count_threshold;
    size_t burst_threshold;
    double burst_window_seconds;
    size_t target_min_usernames;
    double target_window_seconds;
} DetectorConfig;

typedef struct {
    const char *username;
    time_t window_start;
    time_t window_end;
    size_t failed_attempts;
    size_t distinct_ips;

    const size_t *event_ids;
    size_t event_id_count;
} DistributedAccountAlert;

/*Note: ip_address/username are borrowed from LogStore whereas event_ids
 is valid only during the callback invocation*/

 /*Note: Timestamps must be sorted non-decreasing!!*/

typedef void (*DistributedAccountCallback)(const DistributedAccountAlert *alert, void *context);

bool detector_find_distributed_account_in_store(
    const LogStore *store, size_t min_distinct_ips,
    double window_seconds, DistributedAccountCallback callback,
    void *context, size_t *alerts_found
);

typedef struct {
    const char *ip_address;
    time_t window_end;
    time_t window_start;
    size_t failed_attempts;
    size_t distinct_hosts;

    const size_t *event_ids;
    size_t event_id_count;
} CrossHostAlert;

typedef void (*CrossHostCallback)(const CrossHostAlert *alert, void *context);

bool detector_find_cross_host_in_store(const LogStore *store, size_t min_distinct_hosts,
                                       double window_seconds, CrossHostCallback callback,
                                       void *context, size_t *alerts_found);

bool detector_populate_ip_table(IpTable *table, const LogStore *store);

DetectorConfig detector_config_default(void);
bool detector_config_is_valid(const DetectorConfig *config);

typedef void (*CountAlertCallback)(const CountAlert *alert, void *context);

typedef void (*BurstAlertsCallback)(const BurstAlert *alert, void *context);

typedef void (*AccountTargetingCallback)(const AccountTargetingAlert *alert, void *context);

bool detector_find_burst_alerts_in_store(const LogStore *store, size_t threshold,
                                         double window_seconds, BurstAlertsCallback callback,
                                         void *context, size_t *alerts_found);

bool find_peak_failure_window(const time_t *timestamps, size_t count, double window_seconds,
                              FailureWindowPeak *out_peak);

bool detector_find_account_targeting_in_store(const LogStore *store, size_t min_distinct_usernames,
                                              double window_seconds,
                                              AccountTargetingCallback callback, void *context,
                                              size_t *alerts_found);

bool is_suspicious(size_t failed_attempts, size_t threshold);
bool has_failure_burst(const time_t *timestamps, size_t count, size_t threshold,
                       double window_seconds);

size_t max_failures_in_window(const time_t *timestamps, size_t count, double window_seconds);
bool detector_find_count_alerts(const IpTable *table, size_t threshold, CountAlertCallback callback,
                                void *context, size_t *alerts_found);

#endif