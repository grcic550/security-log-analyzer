#define _POSIX_C_SOURCE 200809L
#define DEFAULT_MAX_LINE_BYTES 65536U

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <time.h>

#include "cli_utils.h"
#include "detector.h"
#include "entries.h"
#include "ip_heap.h"
#include "ip_table.h"

#define MAX_INPUT_FILES 64

typedef struct {
    const LogStore *store;
    TimestampMode timezone_mode;
    double window_seconds;

} AlertPrintContext;

static void print_alert_evidence(
    const LogStore *store, 
    const size_t *event_ids,
    size_t count
){
    if (store == NULL || event_ids == NULL || count == 0){
        return;
    }

    printf("\nEvidence (%zu events):\n", count);
    for (size_t i = 0; i < count; i++){
        LogEventView view = {0};

        if(!log_store_get_event_by_id(store, event_ids[i], &view)){
            printf("- event #%zu <unavailable>\n", i);
            continue;
        }

        printf("- event #%zu (%s:%zu)\n", view.event_id,
            view.source_file != NULL ? view.source_file : "<unknown>",
            view.line_number
        );
    }
}

static const char *parse_issue_message(ParseIssue issue) {

    switch (issue) {
    case PARSE_ISSUE_NONE:
        return "No parsing issue";

    case PARSE_ISSUE_FIELD_COUNT:
        return "Invalid number of fields";

    case PARSE_ISSUE_FIELD_TOO_LONG:
        return "A field exceeds its maximum length";

    case PARSE_ISSUE_INVALID_IP:
        return "Invalid IP address!";

    case PARSE_ISSUE_INVALID_STATUS:
        return "Invalid status!";

    case PARSE_ISSUE_INVALID_TIMESTAMP:
        return "Invalid timestamp!";

    case PARSE_ISSUE_STORAGE_FAILURE:
        return "Storage failure!";

    case PARSE_ISSUE_MALFORMED_SSH:
        return "Malformed SSH line!";

    case PARSE_ISSUE_INVALID_PORT:
        return "Invalid port!";

    case PARSE_ISSUE_INVALID_PROCESS:
        return "Invalid process!";

    default:
        return "Unknown parsing error!";
    }
}

static bool format_timestamp(time_t timestamp, TimestampMode mode, char *buffer,
                             size_t buffer_size) {
    struct tm time_info;

    if (mode == TIMESTAMP_LOCAL) {
        if (!localtime_r(&timestamp, &time_info)) {
            return false;
        }
    } else if (mode == TIMESTAMP_UTC) {
        if (!gmtime_r(&timestamp, &time_info)) {
            return false;
        }
    } else {
        return false;
    }

    return strftime(buffer, buffer_size, "%Y-%m-%d %H:%M:%S", &time_info) != 0;
}

static void print_account_targeting_alert(const AccountTargetingAlert *alert, void *context) {

    if (alert == NULL || context == NULL) {
        fprintf(stderr, "Missing timezone context!\n");
        return;
    }

    const AlertPrintContext *ctx = context;
    char start[64];
    char end[64];

    if (!format_timestamp(alert->window_start, ctx->timezone_mode, start, sizeof(start)) ||
        !format_timestamp(alert->window_end, ctx->timezone_mode, end, sizeof(end))) {

        fprintf(stderr, "Failed to format alert timestamp!\n");
        return;
    }

    printf("\n[ACCOUNT TARGETING]\n");
    printf("IP Address: %-21s\n", alert->ip_address);
    printf("Failed attempts: %-21zu\n", alert->failed_attempts);
    printf("Distinct usernames: %-21zu\n", alert->distinct_usernames);
    printf("Window start: %-21s\n", start);
    printf("Window end: %-21s\n", end);

    print_alert_evidence(ctx->store, alert->event_ids, alert->event_id_count);
}

static void print_burst_alert(const BurstAlert *alert, void *context) {

    if (alert == NULL || context == NULL) {
        fprintf(stderr, "Error! Either alert or timezone mode is not good!\n");
        return;
    }

    const AlertPrintContext *ctx = context;
    char start[64];
    char end[64];

    if (!format_timestamp(alert->window_start, ctx->timezone_mode, start, sizeof(start)) ||
        !format_timestamp(alert->window_end, ctx->timezone_mode, end, sizeof(end))) {

        fprintf(stderr, "Failed to format alert timestamp!\n");
        return;
    }

    printf("\n[BRUTE FORCE]\n");
    printf("IP Address: %-21s\n", alert->ip_address);
    printf("Failed attempts: %-21zu\n", alert->failed_attempts);
    printf("Window size: %g seconds \n", ctx->window_seconds);
    printf("Window start: %-21s\n", start);
    printf("Window end: %-21s\n", end);

    print_alert_evidence(ctx->store, alert->event_ids, alert->event_id_count);
}

static void print_count_alert(const CountAlert *alert, void *context) {
    (void)context;

    if (alert == NULL) {
        return;
    }

    printf("[ALERT] %-20s %zu failed attempts\n", alert->ip_address, alert->failed_attempts);
}

static void print_cross_host_alert(const CrossHostAlert *alert, void *context) {
    if (context == NULL || alert == NULL) {
        fprintf(stderr, "Missing timezone context!\n");
        return;
    }

    const AlertPrintContext *ctx = context;
    char start[64];
    char end[64];

    if (!format_timestamp(alert->window_start, ctx->timezone_mode, start, sizeof(start)) ||
        !format_timestamp(alert->window_end, ctx->timezone_mode, end, sizeof(end))) {

        fprintf(stderr, "Failed to format alert timestamp!\n");
        return;
    }

    printf("\n[CROSS-HOST ACTIVITY]\n");
    printf("IP Address: %-21s\n", alert->ip_address);
    printf("Failed attempts: %-21zu\n", alert->failed_attempts);
    printf("Distinct hosts: %-21zu\n", alert->distinct_hosts);
    printf("Window start: %-21s\n", start);
    printf("Window end: %-21s\n", end);

    print_alert_evidence(ctx->store, alert->event_ids, alert->event_id_count);
}

static void print_distributed_account_alert(const DistributedAccountAlert *alert, void *context){

    if (alert == NULL || context == NULL){
        fprintf(stderr, "Missing alert or timezone context!\n");
        return;
    }

    const AlertPrintContext *ctx = context;
    char start[64];
    char end[64];

    if (!format_timestamp(alert->window_start, ctx->timezone_mode, start, sizeof(start)) ||
        !format_timestamp(alert->window_end, ctx->timezone_mode, end, sizeof(end))
    ){
        fprintf(stderr, "Failed to format alert timestamp!\n");
        return;
    }

    printf("\n[DISTRIBUTED-ACCOUNT ACTIVITY]\n");
    printf("Username: %-21s\n", alert->username);
    printf("Failed attempts: %-21zu\n", alert->failed_attempts);
    printf("Distinct IPs: %-21zu\n", alert->distinct_ips);
    printf("Window start: %-21s\n", start);
    printf("Window end: %-21s\n", end);

    print_alert_evidence(ctx->store, alert->event_ids, alert->event_id_count);
}

static bool ingest_log_file(
    LogStore *store, const char *log_path, LogFormat format, int year,
    TimestampMode timezone_mode, SshParseStats *ssh_stats, size_t max_line_bytes,
    bool max_line_bytes_provided
) {

    char *line = NULL;

    ParseIssue issue = PARSE_ISSUE_NONE;
    SshYearState year_state = ssh_year_state_init(year);

    size_t capacity = 0;
    size_t line_number = 0;
    ssize_t nread = 0;

    FILE *file = fopen(log_path, "r");
    if (file == NULL) {
        fprintf(stderr, "Error while opening file '%s'!\n", log_path);
        return false;
    }

    size_t source_id = 0;

    if (!log_store_register_source(store, log_path, &source_id)) {
        fclose(file);
        return false;
    }

    while ((nread = getline(&line, &capacity, file)) != -1) {
        line_number++;

        if (max_line_bytes_provided && (size_t)nread > max_line_bytes){
            fprintf(stderr, "Line %zu exceeds maximum length!\n", line_number);
            continue;
        } else if (!max_line_bytes_provided && (size_t)nread > DEFAULT_MAX_LINE_BYTES){
            fprintf(stderr, "Line %zu exceeds maximum length! \n", line_number);
            continue;
        }

        if (memchr(line, '\0', (size_t)nread) != NULL){
            fprintf(stderr, "Line %zu contains embedded NUL byte!\n", line_number);
            continue;
        }

        if (format == LOG_FORMAT_SIMPLE) {

            if (!log_store_parse_simple_line(store, line, timezone_mode, source_id, line_number,
                                             &issue)) {
                if (issue == PARSE_ISSUE_STORAGE_FAILURE) {
                    fprintf(stderr, "Fatal: Storage failure with file %s at line %zu\n", log_path,
                            line_number);
                    free(line);
                    fclose(file);
                    return false;
                }
                fprintf(stderr, "[%s] Warning: Line %zu: %s\n", log_path, line_number,
                        parse_issue_message(issue));
            }
        } else {
            ParseStatus status = log_store_parse_ssh_line_ex(
                store, line, &year_state, timezone_mode, source_id, line_number, &issue, ssh_stats);

            if (status == PARSE_ERROR) {

                if (issue == PARSE_ISSUE_STORAGE_FAILURE) {
                    fprintf(stderr, "Fatal: Storage failure with file %s at line %zu\n", log_path,
                            line_number);
                    free(line);
                    fclose(file);
                    return false;
                }

                fprintf(stderr, "[%s] Warning! Line %zu: %s\n", log_path, line_number,
                        parse_issue_message(issue));
            }
        }
    }

    if (ferror(file)) {
        fprintf(stderr, "Error while reading the file!\n");
        free(line);
        fclose(file);
        return false;
    }

    free(line);
    fclose(file);

    return true;
}

int main(int argc, char *argv[]) {

    const char *log_paths[MAX_INPUT_FILES];
    size_t log_path_count = 0;

    DetectorConfig config = detector_config_default();
    size_t default_threshold = config.count_threshold;
    double default_window = config.burst_window_seconds;
    size_t max_line_bytes = 0;

    bool count_threshold_set = false;
    bool burst_threshold_set = false;
    bool burst_window_set = false;
    bool target_usernames_set = false;
    bool target_window_set = false;
    bool max_line_bytes_provided = false;
 
    int year = 2026;
    size_t top_k = 0;

    DetectorMode mode = DETECTOR_ALL;
    LogFormat format = LOG_FORMAT_SIMPLE;
    TimestampMode timezone_mode = TIMESTAMP_LOCAL;

    bool file_provided = false;
    bool format_provided = false;
    bool year_provided = false;
    bool top_provided = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "'%s' without value!\n", argv[i]);
                return EXIT_FAILURE;
            } else {

                if (log_path_count >= MAX_INPUT_FILES) {
                    fprintf(stderr, "Error! Maximum number of files reached!\n");
                    return EXIT_FAILURE;
                }
                log_paths[log_path_count++] = argv[++i];
                file_provided = true;
            }
        } else if (strcmp(argv[i], "--threshold") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing threshold value!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(argv[++i], &default_threshold)) {
                fprintf(stderr, "Invalid threshold!\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--window") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing window value!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_double(argv[++i], &default_window)) {
                fprintf(stderr, "Invalid window!\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--count-threshold") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing count-threshold value!!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(argv[++i], &config.count_threshold)) {
                fprintf(stderr, "Invalid count-threshold!!\n");
                return EXIT_FAILURE;
            }

            count_threshold_set = true;

        } else if (strcmp(argv[i], "--burst-threshold") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing burst-threshold value!!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(argv[++i], &config.burst_threshold)) {
                fprintf(stderr, "Invalid burst-threshold value!\n");
                return EXIT_FAILURE;
            }

            burst_threshold_set = true;

        } else if (strcmp(argv[i], "--burst-window") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing value for burst-window!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_double(argv[++i], &config.burst_window_seconds)) {
                fprintf(stderr, "Invalid burst-window value!\n");
                return EXIT_FAILURE;
            }

            burst_window_set = true;

        } else if (strcmp(argv[i], "--target-usernames") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing target-usernames value!!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(argv[++i], &config.target_min_usernames)) {
                fprintf(stderr, "Invalid target-usernames value!\n");
                return EXIT_FAILURE;
            }

            target_usernames_set = true;

        } else if (strcmp(argv[i], "--target-window") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing target-window value!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_double(argv[++i], &config.target_window_seconds)) {
                fprintf(stderr, "Invalid target-window value!\n");
                return EXIT_FAILURE;
            }

            target_window_set = true;

        } else if (strcmp(argv[i], "--detector") == 0) {

            const char *selected = argv[++i];

            if (selected == NULL) {
                fprintf(stderr, "Error!! Argument --detector empty!!!\n");
                return EXIT_FAILURE;
            }

            if (strcmp(selected, "all") == 0) {
                mode = DETECTOR_ALL;
            } else if (strcmp(selected, "burst") == 0) {
                mode = DETECTOR_BURST;
            } else if (strcmp(selected, "count") == 0) {
                mode = DETECTOR_COUNT;
            } else if (strcmp(selected, "account-targeting") == 0) {
                mode = DETECTOR_ACCOUNT_TARGETING;
            } else if (strcmp(selected, "cross-host") == 0) {
                mode = DETECTOR_CROSS_HOST;
            } else if (strcmp(selected, "distributed") == 0){
                mode = DETECTOR_DISTRIBUTED;
            } else {
                fprintf(stderr, "Unknown detector: %s\n", selected);
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--format") == 0) {
            const char *selected = argv[++i];

            if (selected == NULL) {
                fprintf(stderr, "Error!! Argument --format empty!\n");
                return EXIT_FAILURE;
            }

            if (strcmp(selected, "simple") == 0) {
                format = LOG_FORMAT_SIMPLE;
            } else if (strcmp(selected, "ssh") == 0) {
                format = LOG_FORMAT_SSH;
            } else {
                fprintf(stderr, "Unknown format: %s\n", selected);
                return EXIT_FAILURE;
            }

            format_provided = true;
        } else if (strcmp(argv[i], "--year") == 0) {

            const char *selected = argv[++i];
            size_t parsed_year;

            if (selected == NULL) {
                fprintf(stderr, "Error!! Argument --year empty!!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(selected, &parsed_year)) {
                fprintf(stderr, "Failed to parse the year!\n");
                return EXIT_FAILURE;
            }

            if (parsed_year < 1900 || parsed_year > 2100) {
                fprintf(stderr, "Parsed year is out of reasonable range!!\n");
                return EXIT_FAILURE;
            }

            year = (int)parsed_year;
            year_provided = true;
        } else if (strcmp(argv[i], "--timezone") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing timezone value!\n");
                return EXIT_FAILURE;
            }
            char *selected = argv[++i];

            if (strcasecmp(selected, "local") == 0) {
                timezone_mode = TIMESTAMP_LOCAL;
            } else if (strcasecmp(selected, "utc") == 0) {
                timezone_mode = TIMESTAMP_UTC;
            } else {
                fprintf(stderr, "Error! Invalid argument!\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--top") == 0) {

            if (i + 1 >= argc) {
                fprintf(stderr, "Missing top value!\n");
                return EXIT_FAILURE;
            }

            size_t parsed_top;

            if (!parse_positive_size(argv[++i], &parsed_top)) {
                fprintf(stderr, "Failed to parse --top value!\n");
                return EXIT_FAILURE;
            }

            top_k = parsed_top;
            top_provided = true;
        } else if (strcmp(argv[i], "--cross-host-min") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ERROR! Missing value for --cross-host-min!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(argv[++i], &config.cross_host_min_hosts)) {
                fprintf(stderr, "Invalid value for --cross-host-min!\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--cross-host-window") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ERROR! Missing value for --cross-host-window!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_double(argv[++i], &config.cross_host_window_seconds)) {
                fprintf(stderr, "Invalid value for --cross-host-window!\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--distributed-min-ips") == 0){
            if (i + 1 >= argc){
                fprintf(stderr, "ERROR! Missing value for --distributed-min-ips!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_size(argv[++i], &config.distributed_min_ips)){
                fprintf(stderr, "Invalid value for --distributed-min-ips!\n");
                return EXIT_FAILURE;
            }

        } else if (strcmp(argv[i], "--distributed-window") == 0){
            if (i + 1 >= argc){
                fprintf(stderr, "ERROR! Missing value for --distributed-window!\n");
                return EXIT_FAILURE;
            }

            if (!parse_positive_double(argv[++i], &config.distributed_window_seconds)){
                fprintf(stderr, "Invalid value for --distributed-window!\n");
                return EXIT_FAILURE;
            }

        } else if (strcmp(argv[i], "--max-line-bytes") == 0){
            if (i + i > argc){
                fprintf(stderr, "Missing value for --max-line-bytes!\n");
                return EXIT_FAILURE;
            }

            size_t parsed_max_line_bytes = 0;

            if (!parse_positive_size(argv[++i], &parsed_max_line_bytes)){
                fprintf(stderr, "Invalid value for --max-line-bytes!\n");
                return EXIT_FAILURE;
            }

            max_line_bytes = parsed_max_line_bytes;
            max_line_bytes_provided = true;
        } 
        else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return EXIT_FAILURE;
        }
    }

    if (log_path_count == 0) {
        log_paths[0] = "examples/sample.log";
        log_path_count = 1;
    }

    if (!count_threshold_set) {
        config.count_threshold = default_threshold;
    }
    if (!burst_threshold_set) {
        config.burst_threshold = default_threshold;
    }
    if (!burst_window_set) {
        config.burst_window_seconds = default_window;
    }
    if (!target_usernames_set) {
        config.target_min_usernames = default_threshold;
    }
    if (!target_window_set) {
        config.target_window_seconds = default_window;
    }

    if (!detector_config_is_valid(&config)) {
        fprintf(stderr, "Invalid detector configuration!\n");
        return EXIT_FAILURE;
    }

    if (file_provided && !format_provided) {
        fprintf(stderr, "Error: --format is required when --file is provided.\n");
        return EXIT_FAILURE;
    }

    if (format_provided && format == LOG_FORMAT_SSH && !year_provided) {
        fprintf(stderr, "Error: --year is required for SSH logs.\n");
        return EXIT_FAILURE;
    }

    if (format == LOG_FORMAT_SIMPLE && year_provided) {
        fprintf(stderr, "Error: --year is not required for simple logs.\n");
        return EXIT_FAILURE;
    }

    LogStore *store = NULL;
    IpTable *table = NULL;
    IpRankEntry *top_entries = NULL;

    int result = EXIT_FAILURE;

    store = log_store_create();

    if (store == NULL) {
        fprintf(stderr, "Failed to create log store!\n");
        goto cleanup;
    }

    AlertPrintContext context = {
        .store = store,
        .timezone_mode = timezone_mode,
        .window_seconds = config.burst_window_seconds
    };


    table = ip_table_create(100);

    if (table == NULL) {
        fprintf(stderr, "Failed to create IP table\n");
        goto cleanup;
    }

    SshParseStats ssh_stats = {0};

    for (size_t i = 0; i < log_path_count; i++) {
        if (!ingest_log_file(store, log_paths[i], format, year, 
            timezone_mode, &ssh_stats, max_line_bytes, max_line_bytes_provided
        )) {
            goto cleanup;
        }
    }

    if (format == LOG_FORMAT_SSH) {
        size_t total_ignored = ssh_stats.ignored_non_sshd + ssh_stats.ignored_unsupported_action +
                               ssh_stats.ignored_unsupported_method +
                               ssh_stats.ignored_repeated_non_auth;

        if (total_ignored > 0 || ssh_stats.repeated_messages_expanded > 0) {
            fprintf(stderr,
                    "[ssh-parse] expanded_repeated=%zu ignored_total=%zu "
                    "(non_sshd=%zu unsupported_action=%zu unsupported_method=%zu "
                    "repeated_non_auth=%zu) parse_errors=%zu\n",
                    ssh_stats.repeated_messages_expanded, total_ignored,
                    ssh_stats.ignored_non_sshd, ssh_stats.ignored_unsupported_action,
                    ssh_stats.ignored_unsupported_method, ssh_stats.ignored_repeated_non_auth,
                    ssh_stats.parse_errors);
        }
    }

    if (!detector_populate_ip_table(table, store)) {
        fprintf(stderr, "Failed to build IP failure table!\n");
        goto cleanup;
    }

    printf("\n");
    printf("========== LOG ANALYSIS ==========\n");
    printf("Total events:      %10zu\n", log_store_get_count(store));
    printf("Successful logins: %10zu\n", log_store_count_by_event(store, AUTH_SUCCESS));
    printf("Failed logins:     %10zu\n", log_store_count_by_event(store, AUTH_FAILURE));

    if (mode == DETECTOR_COUNT || mode == DETECTOR_ALL) {

        if (top_provided) {

            size_t table_size = ip_table_size(table);
            size_t effective_k = (top_k < table_size) ? top_k : table_size;
            size_t top_count = 0;

            if (effective_k > 0) {

                if (effective_k > SIZE_MAX / sizeof(*top_entries)) {
                    fprintf(stderr, "Too big of a K!\n");
                    goto cleanup;
                }

                top_entries = malloc(effective_k * sizeof(*top_entries));

                if (top_entries == NULL) {
                    fprintf(stderr, "Failed to allocate memory for top entries!\n");
                    goto cleanup;
                }

                if (!ip_heap_top_k_from_table(table, effective_k, top_entries, &top_count)) {
                    fprintf(stderr, "Failed to find top k from table!\n");
                    goto cleanup;
                }
            }

            printf("\n");
            printf("========== TOP %zu IP ADDRESSES BY FAILED LOGINS ==========\n", top_k);

            if (top_count == 0) {
                printf("No logins found!\n");

            } else {
                for (size_t i = 0; i < top_count; i++) {
                    printf("%zu. IP ADDRESS: %s -> Failed attempts: %zu\n", i + 1,
                           top_entries[i].ip_address, top_entries[i].failed_attempts);
                }
            }
        } else {
            printf("\n");
            ip_table_print_report(table);
        }

        size_t suspicious_count = 0;
        printf("\n========== SECURITY ALERTS ==========\n");

        if (!detector_find_count_alerts(table, config.count_threshold, print_count_alert, NULL,
                                        &suspicious_count)) {
            fprintf(stderr, "Failed to detect suspicious IP addresses!\n");
            goto cleanup;
        }

        if (suspicious_count == 0) {
            printf("No suspicious IP addresses found.\n");
        }

        printf("\nTotal suspicious IP addresses: %zu\n", suspicious_count);
    }

    if (mode == DETECTOR_BURST || mode == DETECTOR_ALL) {

        size_t window_alerts = 0;
        printf("\n========== TIME-WINDOW SECURITY ALERTS ==========\n");

        if (!detector_find_burst_alerts_in_store(store, config.burst_threshold,
                                                 config.burst_window_seconds, print_burst_alert,
                                                 &context, &window_alerts)) {
            fprintf(stderr, "Failed to collect context!\n");
            goto cleanup;
        }
        printf("\nIP addresses with suspicious bursts: %zu\n", window_alerts);
    }

    if (mode == DETECTOR_ACCOUNT_TARGETING || mode == DETECTOR_ALL) {
        size_t alerts_found = 0;
        printf("\n========== MULTI-ACCOUNT TARGETING ==========\n");

        if (!detector_find_account_targeting_in_store(
                store, config.target_min_usernames, config.target_window_seconds,
                print_account_targeting_alert, &context, &alerts_found)) {
            fprintf(stderr, "Failed to detect account targeting!\n");
            goto cleanup;
        }

        printf("\nTotal account-targeting alerts: %zu\n", alerts_found);
    }

    if (mode == DETECTOR_ALL || mode == DETECTOR_CROSS_HOST) {
        size_t cross_host_alert = 0;
        printf("\n========== CROSS-HOST ACTIVITY ==========\n");

        if (!detector_find_cross_host_in_store(
                store, config.cross_host_min_hosts, config.cross_host_window_seconds,
                print_cross_host_alert, &context, &cross_host_alert)) {
            fprintf(stderr, "Failed to detect cross-host activity!\n");
            goto cleanup;
        }

        printf("\nTotal cross-host alerts: %zu\n", cross_host_alert);
    }

    if (mode == DETECTOR_ALL || mode == DETECTOR_DISTRIBUTED){
        
        size_t distributed_ip_alert = 0;

        printf("\n========== DISTRIBUTED-IP ACTIVITY ==========\n");

        if (!detector_find_distributed_account_in_store(
            store, config.distributed_min_ips, config.distributed_window_seconds,
            print_distributed_account_alert, &context, &distributed_ip_alert 
        )){
            fprintf(stderr, "Failed to detect distributed-ip activity!\n");
            goto cleanup;
        }

        printf("\nTotal distributed-ip alerts: %zu\n", distributed_ip_alert);
    }

    result = EXIT_SUCCESS;

cleanup:
    free(top_entries);

    log_store_destroy(store);
    ip_table_destroy(table);

    return result;
}