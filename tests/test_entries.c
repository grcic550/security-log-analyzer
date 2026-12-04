#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "entries.h"

typedef struct {
    size_t visited;
    size_t failed;
} TestLogContext;

typedef struct {
    size_t checked;
} MetadataTestContext;

static void count_log_callback(const LogEventView *event, void *context) {

    TestLogContext *config = context;

    config->visited++;

    if (event->result == AUTH_FAILURE) {
        config->failed++;
    }

    (void)event->timestamp;
    (void)event->ip_address;
}

static void test_log_foreach(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", NULL, NULL, AUTH_SUCCESS));
    assert(log_store_add(store, (time_t)1020, "192.168.1.40", NULL, NULL, AUTH_FAILURE));
    assert(log_store_add(store, (time_t)1050, "192.168.1.60", NULL, NULL, AUTH_FAILURE));

    TestLogContext context = {0};

    log_store_foreach(store, count_log_callback, &context);

    assert(context.visited == 3);
    assert(context.failed == 2);

    log_store_destroy(store);
}

static void test_parse_auth_result(void) {

    AuthResult result = AUTH_SUCCESS;

    assert(parse_auth_result("LOGIN_FAILED", &result));
    assert(result == AUTH_FAILURE);

    assert(!parse_auth_result("INVALID", &result));
    assert(result == AUTH_FAILURE);

    assert(!parse_auth_result(NULL, &result));
    assert(result == AUTH_FAILURE);

    assert(!parse_auth_result("LOGIN_SUCCESS", NULL));
    assert(result == AUTH_FAILURE);

    assert(!parse_auth_result("", &result));
    assert(result == AUTH_FAILURE);

    assert(parse_auth_result("LOGIN_SUCCESS", &result));
    assert(result == AUTH_SUCCESS);
}

static void test_parse_log_line(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *valid_failed = "2026-11-10T14:30:00 192.168.1.20 LOGIN_FAILED";
    const char *valid_success = "2026-11-10T14:31:00 192.168.1.30 LOGIN_SUCCESS";
    const char *another_failed = "2026-11-10T14:32:00 192.168.1.20 LOGIN_FAILED";

    assert(log_store_parse_simple_line(store, valid_failed, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(log_store_parse_simple_line(store, valid_success, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(log_store_parse_simple_line(store, another_failed, TIMESTAMP_LOCAL, 0, 0, NULL));

    assert(log_store_get_count(store) == 3);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 2);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 1);

    const char *invalid_event = "2026-11-10T14:33:00 192.168.1.40 LOGIN_UNKNOWN";
    const char *invalid_timestamp = "INVALID_DATE 192.168.1.40 LOGIN_FAILED";
    const char *missing_status = "2026-11-10T14:34:00 192.168.1.40";

    assert(!log_store_parse_simple_line(store, invalid_event, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(!log_store_parse_simple_line(store, invalid_timestamp, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(!log_store_parse_simple_line(store, missing_status, TIMESTAMP_LOCAL, 0, 0, NULL));

    assert(log_store_get_count(store) == 3);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 2);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 1);

    const char *extra_field = "2026-11-10T14:30:00 192.168.1.20 LOGIN_FAILED EXTRA";
    const char *long_status =
        "2026-11-10T14:30:00 192.168.1.20 LOGIN_FAILEDXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";

    assert(!log_store_parse_simple_line(store, extra_field, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(!log_store_parse_simple_line(store, long_status, TIMESTAMP_LOCAL, 0, 0, NULL));

    log_store_destroy(store);
}

static void verify_log_metadata(const LogEventView *event, void *context) {

    MetadataTestContext *config = context;

    if (strcmp(event->ip_address, "192.168.1.20") == 0 && event->username != NULL &&
        event->hostname != NULL) {

        assert(strcmp(event->username, "ante") == 0);
        assert(strcmp(event->hostname, "server1") == 0);

    } else if (strcmp(event->ip_address, "192.168.1.30") == 0) {
        assert(event->username == NULL);
        assert(event->hostname == NULL);
    } else {
        assert(0 && "Unexpected event");
    }

    config->checked++;
}

static void test_log_metadata(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    char username[] = "ante";
    char hostname[] = "server1";

    assert(log_store_add(store, (time_t)1000, "192.168.1.20", username, hostname, AUTH_FAILURE));

    username[0] = 'X';
    hostname[0] = 'X';

    assert(log_store_add(store, (time_t)1020, "192.168.1.30", NULL, NULL, AUTH_SUCCESS));

    MetadataTestContext context = {0};

    log_store_foreach(store, verify_log_metadata, &context);

    assert(context.checked == 2);

    log_store_destroy(store);
}

static void verify_ssh_log_metadata(const LogEventView *event, void *context) {

    MetadataTestContext *config = context;

    if (event->username != NULL && event->hostname != NULL) {
        assert(strcmp(event->username, "root") == 0);
        assert(strcmp(event->hostname, "server1") == 0);
    } else {
        assert(0 && "Unexpected event");
    }

    assert(event->ip_address != NULL);
    assert(strcmp(event->ip_address, "192.168.1.20") == 0);
    assert(event->result == AUTH_FAILURE);

    config->checked++;
}

static void verify_ssh_invalid_user(const LogEventView *event, void *context) {
    MetadataTestContext *config = context;

    if (event->username != NULL && event->hostname != NULL) {
        assert(strcmp(event->username, "admin") == 0);
        assert(strcmp(event->hostname, "server1") == 0);
    } else {
        assert(0 && "Unexpected event");
    }

    assert(event->ip_address != NULL);
    assert(strcmp(event->ip_address, "192.168.1.20") == 0);
    assert(event->result == AUTH_FAILURE);

    config->checked++;
}

static void verify_ssh_log_success(const LogEventView *event, void *context) {
    MetadataTestContext *config = context;

    if (event->username != NULL && event->hostname != NULL) {
        assert(strcmp(event->username, "ante") == 0);
        assert(strcmp(event->hostname, "server1") == 0);
    } else {
        assert(0 && "Unexpected event");
    }

    assert(event->ip_address != NULL);
    assert(strcmp(event->ip_address, "192.168.1.30") == 0);
    assert(event->result == AUTH_SUCCESS);

    config->checked++;
}

static void test_parse_ssh_log_line(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "Nov 10 14:30:15 server1 sshd[1234]: "
                       "Failed password for root from "
                       "192.168.1.20 port 52341 ssh2";

    assert(log_store_parse_ssh_line(store, line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) == PARSE_OK);
    assert(log_store_get_count(store) == 1);

    MetadataTestContext context = {0};

    log_store_foreach(store, verify_ssh_log_metadata, &context);

    assert(context.checked == 1);

    const char *valid_newline = "Nov 10 14:30:15 server1 sshd[1234]: "
                                "Failed password for root from "
                                "192.168.1.20 port 52341 ssh2\n";

    assert(log_store_parse_ssh_line(store, valid_newline, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_OK);
    assert(log_store_get_count(store) == 2);

    const char *missing_ssh2 = "Nov 10 14:30:15 server1 sshd[1234]: "
                               "Failed password for root from "
                               "192.168.1.20 port 52341";

    assert(log_store_parse_ssh_line(store, missing_ssh2, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 2);

    const char *unsupported = "Nov 10 14:30:15 server1 sshd[1234]: "
                              "Connection closed by 192.168.1.20 port 52341";

    assert(log_store_parse_ssh_line(store, unsupported, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_IGNORED);
    assert(log_store_get_count(store) == 2);

    log_store_destroy(store);
}

static void test_parse_ssh_invalid_user(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "Nov 10 14:31:00 server1 sshd[1235]: "
                       "Failed password for invalid user admin from "
                       "192.168.1.20 port 52342 ssh2\n";

    assert(log_store_parse_ssh_line(store, line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) == PARSE_OK);
    assert(log_store_get_count(store) == 1);

    MetadataTestContext context = {0};

    log_store_foreach(store, verify_ssh_invalid_user, &context);

    assert(context.checked == 1);

    log_store_destroy(store);
}

static void test_parse_ssh_success(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "Nov 10 14:32:00 server1 sshd[1236]: "
                       "Accepted password for ante from "
                       "192.168.1.30 port 52343 ssh2\n";

    assert(log_store_parse_ssh_line(store, line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) == PARSE_OK);
    assert(log_store_get_count(store) == 1);

    MetadataTestContext context = {0};

    log_store_foreach(store, verify_ssh_log_success, &context);

    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 0);
    assert(context.checked == 1);

    const char *invalid_suffix = "Nov 10 14:32:00 server1 sshd[1236]: "
                                 "Accepted password for ante from "
                                 "192.168.1.30 port 52343 ssh2JUNK";

    assert(log_store_parse_ssh_line(store, invalid_suffix, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 1);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 0);

    const char *invalid_extra_line = "Nov 10 14:32:00 server1 sshd[1236]: "
                                     "Accepted password for ante from "
                                     "192.168.1.30 port 52343 ssh2\n"
                                     "UNEXPECTED DATA";

    assert(log_store_parse_ssh_line(store, invalid_extra_line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 1);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 0);

    const char *invalid_missing_port = "Nov 10 14:32:00 server1 sshd[1236]: "
                                       "Accepted password for ante from "
                                       "192.168.1.30 ssh2";

    assert(log_store_parse_ssh_line(store, invalid_missing_port, 2026, TIMESTAMP_LOCAL, 0, 0,
                                    NULL) == PARSE_ERROR);
    assert(log_store_get_count(store) == 1);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 0);

    const char *invalid_sshd_part = "Nov 10 14:32:00 server1 sshd[abc]: "
                                    "Accepted password for ante from "
                                    "192.168.1.30 port 52343 ssh2\n";

    assert(log_store_parse_ssh_line(store, invalid_sshd_part, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 1);

    const char *invalid_ip = "2026-11-10T14:30:00 999.999.999.999 LOGIN_FAILED";

    assert(!log_store_parse_simple_line(store, invalid_ip, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(log_store_get_count(store) == 1);

    const char *cron_event = "Nov 10 14:30:15 server1 cron[1234]: (root) CMD (date)";

    assert(log_store_parse_ssh_line(store, cron_event, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_IGNORED);
    assert(log_store_get_count(store) == 1);

    log_store_destroy(store);
}

static void test_ssh_parse_status(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "Nov 14 10:15:00 server1 sshd[1234]: Failed password for root from "
                       "192.168.1.20 port 54321 ssh2";

    assert(log_store_parse_ssh_line(store, line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) == PARSE_OK);
    assert(log_store_get_count(store) == 1);

    const char *connection_closed_event =
        "Nov 14 10:15:05 server1 sshd[1235]: Connection closed by 192.168.1.30 port 54322";

    assert(log_store_parse_ssh_line(store, connection_closed_event, 2026, TIMESTAMP_LOCAL, 0, 0,
                                    NULL) == PARSE_IGNORED);
    assert(log_store_get_count(store) == 1);

    const char *failed_password_event =
        "Nov 14 10:15:05 server1 sshd[1235]: Failed password for root from";

    assert(log_store_parse_ssh_line(store, failed_password_event, 2026, TIMESTAMP_LOCAL, 0, 0,
                                    NULL) == PARSE_ERROR);
    assert(log_store_get_count(store) == 1);

    log_store_destroy(store);
}

static void test_ssh_parse_with_year_and_time_normalization(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *normal_line = "Nov 14 10:15:00 server1 sshd[1234]: Failed password for root from "
                              "192.168.1.20 port 54321 ssh2";

    assert(log_store_parse_ssh_line(store, normal_line, 2025, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_OK);
    assert(log_store_get_count(store) == 1);

    const char *leap_year = "Feb 29 10:15:00 server1 sshd[1234]: Failed password for root from "
                            "192.168.1.20 port 54321 ssh2";

    assert(log_store_parse_ssh_line(store, leap_year, 2024, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_OK);
    assert(log_store_get_count(store) == 2);

    assert(log_store_parse_ssh_line(store, leap_year, 2025, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 2);

    const char *invalid_date = "Feb 30 10:15:00 server1 sshd[1234]: Failed password for root from "
                               "192.168.1.20 port 54321 ssh2";

    assert(log_store_parse_ssh_line(store, invalid_date, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 2);

    char hostname[129];
    memset(hostname, 'a', 128);
    hostname[128] = '\0';

    char line[512];

    snprintf(line, sizeof(line),
             "Nov 10 14:30:15 %s sshd[1234]: "
             "Failed password for root from "
             "192.168.1.20 port 52341 ssh2",
             hostname);

    assert(log_store_parse_ssh_line(store, line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) == PARSE_ERROR);
    assert(log_store_get_count(store) == 2);

    log_store_destroy(store);
}

static void test_log_store_lifecycle(void) {

    LogStore *store1 = log_store_create();
    LogStore *store2 = log_store_create();

    assert(store1 != NULL);
    assert(store2 != NULL);

    log_store_destroy(store1);
    log_store_destroy(store2);
}

static void test_independant_log_stores(void) {

    LogStore *store1 = log_store_create();
    LogStore *store2 = log_store_create();

    assert(store1 != NULL);
    assert(store2 != NULL);

    assert(log_store_add(store1, (time_t)1000, "192.168.1.20", "root", "server1", AUTH_FAILURE));

    assert(log_store_add(store1, (time_t)1010, "192.168.1.20", "test", "server1", AUTH_FAILURE));

    assert(log_store_add(store1, (time_t)1020, "192.168.1.20", "support", "server1", AUTH_SUCCESS));

    assert(log_store_add(store2, (time_t)1375, "192.168.1.20", "root", "server5", AUTH_FAILURE));

    assert(log_store_get_count(store1) == 3);
    assert(log_store_get_count(store2) == 1);

    assert(log_store_count_by_event(store1, AUTH_FAILURE) == 2);
    assert(log_store_count_by_event(store2, AUTH_FAILURE) == 1);

    assert(log_store_count_by_event(store1, AUTH_SUCCESS) == 1);
    assert(log_store_count_by_event(store2, AUTH_SUCCESS) == 0);

    log_store_destroy(store1);
    log_store_destroy(store2);
}
static void verify_simple_log_metadata(const LogEventView *event, void *context) {
    MetadataTestContext *test = context;

    assert(event != NULL);

    assert(strcmp(event->ip_address, "192.168.1.20") == 0);
    assert(event->username == 0);
    assert(event->hostname == 0);

    assert(event->result == AUTH_FAILURE);

    test->checked++;
}

static void test_log_store_parse_simple_line(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line = "2026-11-16T10:30:00 192.168.1.20 LOGIN_FAILED";

    assert(log_store_parse_simple_line(store, line, TIMESTAMP_LOCAL, 0, 0, NULL));
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 1);
    assert(log_store_get_count(store) == 1);

    MetadataTestContext context = {0};

    log_store_foreach(store, verify_simple_log_metadata, &context);

    assert(context.checked == 1);

    log_store_destroy(store);
}

static void test_log_store_parse_ssh_line(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *failed_line = "Nov 14 10:15:00 server1 sshd[1234]: Failed password for root from "
                              "192.168.1.20 port 54321 ssh2";

    assert(log_store_parse_ssh_line(store, failed_line, 2026, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_OK);

    assert(log_store_get_count(store) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 1);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 0);

    const char *line_ignored =
        "Nov 14 10:15:05 server1 sshd[1235]: Connection closed by 192.168.1.30 port 54322";

    assert(log_store_parse_ssh_line(store, line_ignored, 2025, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_IGNORED);

    assert(log_store_get_count(store) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 1);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 0);

    const char *malformed_line =
        "Nov 14 10:15:15 server1 sshd[1237]: Failed password for root from";

    assert(log_store_parse_ssh_line(store, malformed_line, 2025, TIMESTAMP_LOCAL, 0, 0, NULL) ==
           PARSE_ERROR);
    assert(log_store_get_count(store) == 1);
    assert(log_store_count_by_event(store, AUTH_FAILURE) == 1);
    assert(log_store_count_by_event(store, AUTH_SUCCESS) == 0);

    log_store_destroy(store);
}

static void verify_timezone(const LogEventView *event, void *context) {
    (void)context;

    assert(event != NULL);

    assert(event->timestamp == (time_t)0);
}

static void test_utc_timezone_parsing(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *utc_timezone_line = "1970-01-01T00:00:00 192.168.1.20 LOGIN_FAILED";

    assert(log_store_parse_simple_line(store, utc_timezone_line, TIMESTAMP_UTC, 0, 0, NULL));

    log_store_foreach(store, verify_timezone, NULL);

    log_store_destroy(store);
}

static void test_error_response_description(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    ParseIssue issue = PARSE_ISSUE_NONE;

    const char *invalid_ip = "2026-11-14T10:15:00 banana LOGIN_FAILED";

    assert(!log_store_parse_simple_line(store, invalid_ip, TIMESTAMP_UTC, 0, 0, &issue));

    assert(issue == PARSE_ISSUE_INVALID_IP);
    assert(log_store_get_count(store) == 0);

    issue = PARSE_ISSUE_NONE;

    const char *invalid_port = "Nov 14 10:15:00 server1 sshd[1234]: "
                               "Failed password for root from "
                               "192.168.1.20 port abc ssh2";

    ParseStatus status =
        log_store_parse_ssh_line(store, invalid_port, 2026, TIMESTAMP_UTC, 0, 0, &issue);

    assert(status == PARSE_ERROR);
    assert(issue == PARSE_ISSUE_INVALID_PORT);

    assert(log_store_get_count(store) == 0);

    issue = PARSE_ISSUE_INVALID_PORT;

    const char *unsupported_login = "Nov 14 10:15:00 server1 sshd[1234]: "
                                    "Accepted gssapi-with-mic for ante from "
                                    "192.168.1.30 port 52342 ssh2";

    status = log_store_parse_ssh_line(store, unsupported_login, 2026, TIMESTAMP_UTC, 0, 0, &issue);

    assert(status == PARSE_IGNORED);
    assert(issue == PARSE_ISSUE_NONE);

    assert(log_store_get_count(store) == 0);

    issue = PARSE_ISSUE_NONE;

    const char *invalid_date = "INVALID server1 sshd[1234]: "
                               "Failed password for root from 192.168.1.20 port 52341 ssh2";

    assert(log_store_parse_ssh_line(store, invalid_date, 2026, TIMESTAMP_UTC, 0, 0, &issue) ==
           PARSE_ERROR);

    assert(issue == PARSE_ISSUE_INVALID_TIMESTAMP);

    issue = PARSE_ISSUE_NONE;

    const char *missing_hostname = "Nov 14 10:15:00";

    assert(log_store_parse_ssh_line(store, missing_hostname, 2026, TIMESTAMP_UTC, 0, 0, &issue) ==
           PARSE_ERROR);

    assert(issue == PARSE_ISSUE_MALFORMED_SSH);

    log_store_destroy(store);
}

static void test_log_store_source_registry(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    size_t id1 = 0;
    size_t id2 = 0;
    size_t id3 = 0;
    size_t id4 = 0;
    size_t id5 = 0;
    size_t id6 = 0;
    size_t id_dup = 0;
    assert(log_store_register_source(store, "web1.log", &id1));
    assert(log_store_register_source(store, "db2.log", &id2));

    assert(id1 == 1);
    assert(id2 == 2);

    assert(strcmp(log_store_get_source(store, 1), "web1.log") == 0);
    assert(strcmp(log_store_get_source(store, 2), "db2.log") == 0);

    assert(log_store_register_source(store, "web1.log", &id_dup));

    assert(id_dup == 1);

    assert(log_store_register_source(store, "s3.log", &id3));

    assert(log_store_register_source(store, "s4.log", &id4));

    assert(log_store_register_source(store, "s5.log", &id5));

    assert(log_store_register_source(store, "s6.log", &id6));

    assert(id3 == 3);
    assert(id4 == 4);
    assert(id5 == 5);
    assert(id6 == 6);

    assert(!log_store_register_source(NULL, "web1.log", &id1));
    assert(!log_store_register_source(store, NULL, &id1));
    assert(!log_store_register_source(store, "", &id1));
    assert(!log_store_register_source(store, "web1.log", NULL));

    assert(log_store_get_source(store, 0) == NULL);
    assert(log_store_get_source(store, 99) == NULL);

    log_store_destroy(store);
}

static void test_store_event_provenance_and_lookup(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    size_t id_s1 = 0;
    size_t id_s2 = 0;

    assert(log_store_register_source(store, "web1.log", &id_s1));
    assert(log_store_register_source(store, "db1.log", &id_s2));

    assert(log_store_add_with_source(store, (time_t)1000, "192.168.1.20", "root", "server1",
                                     AUTH_FAILURE, id_s1, 14));

    assert(log_store_add(store, (time_t)1010, "192.168.1.20", "backup", "server1", AUTH_FAILURE));

    assert(log_store_add_with_source(store, (time_t)1020, "192.168.1.20", "admin", "server1",
                                     AUTH_FAILURE, id_s2, 99));

    assert(!log_store_add_with_source(store, (time_t)2000, "192.168.1.20", "test", "server1",
                                      AUTH_FAILURE, 999, 1));

    assert(log_store_get_count(store) == 3);

    LogEventView view1 = {0};
    LogEventView view2 = {0};
    LogEventView view3 = {0};
    assert(log_store_get_event_by_id(store, 1, &view1));

    assert(view1.event_id == 1);
    assert(strcmp(view1.source_file, "web1.log") == 0);
    assert(view1.line_number == 14);

    assert(log_store_get_event_by_id(store, 2, &view2));

    assert(view2.event_id == 2);
    assert(view2.source_file == NULL);
    assert(view2.line_number == 0);

    assert(log_store_get_event_by_id(store, 3, &view3));

    assert(view3.event_id == 3);
    assert(strcmp(view3.source_file, "db1.log") == 0);
    assert(view3.line_number == 99);

    assert(!log_store_get_event_by_id(store, 0, &view1));
    assert(!log_store_get_event_by_id(store, 4, &view1));
    assert(!log_store_get_event_by_id(NULL, 2, &view2));
    assert(!log_store_get_event_by_id(store, 2, NULL));

    log_store_destroy(store);
}

static void test_openssh_98_process_tokens(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    const char *line1 = "Nov 10 14:30:15 server1 sshd-session[4321]: Failed password for root from "
                        "192.168.1.20 port 52341 ssh2";
    const char *line2 = "Nov 10 14:31:00 server1 sshd-auth[5678]: Accepted password for admin from "
                        "192.168.1.21 port 52342 ssh2";
    const char *line3 = "Nov 10 14:32:00 server1 sshd-evil[123]: Failed password for root from "
                        "192.168.1.20 port 52341 ssh2";
    const char *line4 = "Nov 10 14:33:00 server1 sshd[]: Failed password for root from "
                        "192.168.1.20 port 52341 ssh2";

    ParseIssue issue1 = PARSE_ISSUE_NONE;

    assert(log_store_parse_ssh_line(store, line1, 2026, TIMESTAMP_UTC, 0, 10, &issue1) == PARSE_OK);

    assert(issue1 == PARSE_ISSUE_NONE);

    ParseIssue issue2 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(store, line2, 2026, TIMESTAMP_UTC, 0, 11, &issue2) == PARSE_OK);

    assert(issue2 == PARSE_ISSUE_NONE);

    ParseIssue issue3 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(store, line3, 2026, TIMESTAMP_UTC, 0, 12, &issue3) ==
           PARSE_ERROR);
    assert(issue3 == PARSE_ISSUE_INVALID_PROCESS);

    ParseIssue issue4 = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(store, line4, 2026, TIMESTAMP_UTC, 0, 13, &issue4) ==
           PARSE_ERROR);
    assert(issue4 == PARSE_ISSUE_INVALID_PROCESS);

    assert(log_store_get_count(store) == 2);

    log_store_destroy(store);
}

static void test_dst_gap_and_fallbacK_local(void) {

    LogStore *store = log_store_create();
    assert(store != NULL);

    assert(setenv("TZ", "Europe/Zagreb", 1) == 0);
    tzset();

    const char *invalid_line1 = "2026-03-29T02:30:00 192.168.1.20 LOGIN_FAILED";
    ParseIssue issue = PARSE_ISSUE_NONE;

    assert(!log_store_parse_simple_line(store, invalid_line1, TIMESTAMP_LOCAL, 0, 0, &issue));

    assert(issue == PARSE_ISSUE_INVALID_TIMESTAMP);

    const char *invalid_line2 = "Mar 29 02:30:00 server1 cron[100]: CMD (/usr/bin/backup)";

    assert(log_store_parse_ssh_line(store, invalid_line2, 2026, TIMESTAMP_LOCAL, 0, 0, &issue) ==
           PARSE_IGNORED);

    const char *valid_line1 = "2026-10-25T02:30:00 192.168.1.20 LOGIN_FAILED";
    const char *valid_line2 = "2026-10-25T00:30:00 192.168.1.20 LOGIN_FAILED";

    assert(log_store_parse_simple_line(store, valid_line1, TIMESTAMP_LOCAL, 0, 0, &issue));

    assert(log_store_parse_simple_line(store, valid_line2, TIMESTAMP_UTC, 0, 0, &issue));

    LogEventView view1 = {0};
    LogEventView view2 = {0};

    assert(log_store_get_event_by_id(store, 1, &view1));

    assert(log_store_get_event_by_id(store, 2, &view2));

    assert(view1.timestamp == view2.timestamp);

    assert(unsetenv("TZ") == 0);
    tzset();

    log_store_destroy(store);
}

static void test_same_ipv6_ips_in_different_format(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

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

    LogEventView view1 = {0};

    assert(log_store_get_event_by_id(store, 1, &view1));
    assert(strcmp(view1.ip_address, "2001:db8::1") == 0);

    LogEventView view2 = {0};

    assert(log_store_get_event_by_id(store, 2, &view2));
    assert(strcmp(view2.ip_address, "2001:db8::1") == 0);

    LogEventView view3 = {0};

    assert(log_store_get_event_by_id(store, 3, &view3));
    assert(strcmp(view3.ip_address, "2001:db8::1") == 0);

    const char *line4 = "Nov 10 14:30:25 server1 sshd[1236]: Failed password for root from ::FFFF:c000:0201 port 52343 ssh2";

    ParseIssue issue4 = PARSE_ISSUE_NONE;

    assert(log_store_parse_ssh_line(
        store, line4, 2026, TIMESTAMP_UTC, 0, 20, &issue4 
    ) == PARSE_OK);

    LogEventView view4 = {0};

    assert(log_store_get_event_by_id(store, 4, &view4));
    assert(strcmp(view4.ip_address, "::ffff:192.0.2.1") == 0);

    const char *valid_line1 = "2026-10-25T02:30:00 2001:db8::1 LOGIN_FAILED";
    const char *valid_line2 = "2026-10-25T00:30:00 2001:0db8::0001 LOGIN_FAILED";
    const char *valid_line3 = "2026-10-25T02:30:00 2001:DB8:0:0:0:0:0:1 LOGIN_FAILED";
    const char *valid_line4 = "2026-10-25T00:30:00 ::FFFF:c000:0201 LOGIN_FAILED";

    LogStore *simple_store = log_store_create();
    assert(simple_store != NULL);

    ParseIssue simple_issue1 = PARSE_ISSUE_NONE;

    assert(log_store_parse_simple_line(
        simple_store, valid_line1, TIMESTAMP_UTC, 0, 10, &simple_issue1
    ));

    ParseIssue simple_issue2 = PARSE_ISSUE_NONE;

    assert(log_store_parse_simple_line(
        simple_store, valid_line2, TIMESTAMP_UTC, 0, 20, &simple_issue2
    ));

    ParseIssue simple_issue3 = PARSE_ISSUE_NONE;

    assert(log_store_parse_simple_line(
        simple_store, valid_line3, TIMESTAMP_UTC, 0, 30, &simple_issue3
    ));

    LogEventView simple_view1 = {0};

    assert(log_store_get_event_by_id(simple_store, 1, &simple_view1));
    assert(strcmp(simple_view1.ip_address, "2001:db8::1") == 0);

    LogEventView simple_view2 = {0};

    assert(log_store_get_event_by_id(simple_store, 2, &simple_view2));
    assert(strcmp(simple_view2.ip_address, "2001:db8::1") == 0);

    LogEventView simple_view3 = {0};

    assert(log_store_get_event_by_id(simple_store, 3, &simple_view3));
    assert(strcmp(simple_view3.ip_address, "2001:db8::1") == 0);

    ParseIssue simple_issue4 = PARSE_ISSUE_NONE;
    assert(log_store_parse_simple_line(
        simple_store, valid_line4, TIMESTAMP_UTC, 0, 40, &simple_issue4
    ));

    LogEventView simple_view4 = {0};

    assert(log_store_get_event_by_id(simple_store, 4, &simple_view4));
    assert(strcmp(simple_view4.ip_address, "::ffff:192.0.2.1") == 0);

    const char *invalid_line = "2026-10-25T00:30:00 2001:db8:::1 LOGIN_FAILED";
    ParseIssue issue5 = PARSE_ISSUE_NONE;

    assert(!log_store_parse_simple_line(
        simple_store, invalid_line, TIMESTAMP_UTC, 0, 50, &issue5
    ));

    assert(issue5 == PARSE_ISSUE_INVALID_IP);

    const char *invalid_ssh_line = "Nov 10 14:30:15 server1 sshd[1234]: Failed password for root from 2001:db8:::1 port 52341 ssh2";
    
    ParseIssue ssh_issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line(
        store, invalid_ssh_line, 2026, TIMESTAMP_UTC, 0, 60, 
        &ssh_issue
    ) == PARSE_ERROR);

    assert(ssh_issue == PARSE_ISSUE_INVALID_IP);

    log_store_destroy(simple_store);
    log_store_destroy(store);
}

static void test_ssh_pam_and_publickey_auth_methods(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    ParseIssue issue = PARSE_ISSUE_NONE;
    LogEventView view;
    size_t expected_count = 0;

    const char *pam_line1 = "Nov 10 02:00:01 server1 sshd[6000]: Failed keyboard-interactive/pam for root from 203.0.113.66 port 50122 ssh2";
    const char *pam_line2 = "Nov 10 02:00:05 server1 sshd[6002]: Accepted keyboard-interactive/pam for root from 203.0.113.66 port 50124 ssh2";
    
    const char *publickey_failed1 = "Nov 10 02:00:02 server1 sshd[6001]: Failed publickey for invalid user ghost from 203.0.113.66 port 50123 ssh2: RSA SHA256:abc123";
    const char *publickey_failed2 = "Nov 10 02:00:02 server1 sshd[6001]: Failed publickey for invalid user ghost from 203.0.113.66 port 50123 ssh2";
    const char *publickey_accepted1 = "Nov 10 02:00:02 server1 sshd[6001]: Accepted publickey for alice from 203.0.113.66 port 50123 ssh2: RSA SHA256:abc123";
    const char *publickey_accepted2 = "Nov 10 02:00:02 server1 sshd[6001]: Accepted publickey for alice from 203.0.113.66 port 50123 ssh2";

    const char *malformed_protocol_tails1 = "Nov 10 02:00:02 server1 sshd[6001]: Failed publickey for root from 203.0.113.66 port 50123 ssh2:";
    const char *malformed_protocol_tails2 = "Nov 10 02:00:02 server1 sshd[6001]: Failed password for root from 203.0.113.66 port 50123 ssh2: RSA";
    const char *non_sshd_exporter = "Nov 10 14:31:10 server1 sshd_exporter[99]: scrape ok";
    const char *unsupported_method = "Nov 10 14:31:11 server1 sshd[6003]: Failed gssapi-with-mic for root from 203.0.113.66 port 50125 ssh2";
    const char *repeated_auth = "Nov 10 02:00:40 server1 sshd[6100]: message repeated 5 times: [ Failed password for root from 203.0.113.66 port 50999 ssh2]";
    const char *repeated_non_auth = "Nov 10 02:00:41 server1 sshd[6100]: message repeated 3 times: [ Connection closed by 203.0.113.66 port 50999]";
    const char *repeated_bad_count = "Nov 10 02:00:42 server1 sshd[6100]: message repeated 0 times: [ Failed password for root from 203.0.113.66 port 50999 ssh2]";
    const char *literal_invalid_user = "Nov 10 02:00:43 server1 sshd[6101]: Failed password for invalid from 203.0.113.66 port 50999 ssh2";

    SshParseStats stats = {0};

    assert(log_store_parse_ssh_line_with_stats(
        store, pam_line1, 2026, TIMESTAMP_UTC,
        0, 10, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_count(store) == expected_count);
    assert(log_store_get_event_by_id(store, 1, &view));
    assert(view.auth_method == AUTH_METHOD_KEYBOARD_INTERACTIVE_PAM);
    assert(view.invalid_user == false);

    assert(log_store_parse_ssh_line_with_stats(
        store, pam_line2, 2026, TIMESTAMP_UTC,
        0, 11, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_count(store) == expected_count);
    assert(log_store_get_event_by_id(store, 2, &view));
    assert(view.auth_method == AUTH_METHOD_KEYBOARD_INTERACTIVE_PAM);
    assert(view.invalid_user == false);

    assert(log_store_parse_ssh_line_with_stats(
        store, publickey_failed1, 2026, TIMESTAMP_UTC,
        0, 12, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_count(store) == expected_count);
    assert(log_store_get_event_by_id(store, 3, &view));
    assert(view.auth_method == AUTH_METHOD_PUBLICKEY);
    assert(view.invalid_user == true);

    assert(log_store_parse_ssh_line_with_stats(
        store, publickey_failed2, 2026, TIMESTAMP_UTC,
        0, 13, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_count(store) == expected_count);
    assert(log_store_get_event_by_id(store, 4, &view));
    assert(view.auth_method == AUTH_METHOD_PUBLICKEY);
    assert(view.invalid_user == true);

    assert(log_store_parse_ssh_line_with_stats(
        store, publickey_accepted1, 2026, TIMESTAMP_UTC,
        0, 14, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_count(store) == expected_count);
    assert(log_store_get_event_by_id(store, 5, &view));
    assert(view.auth_method == AUTH_METHOD_PUBLICKEY);
    assert(view.invalid_user == false);

    assert(log_store_parse_ssh_line_with_stats(
        store, publickey_accepted2, 2026, TIMESTAMP_UTC,
        0, 15, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_count(store) == expected_count);
    assert(log_store_get_event_by_id(store, 6, &view));
    assert(view.auth_method == AUTH_METHOD_PUBLICKEY);
    assert(view.invalid_user == false);

    assert(log_store_parse_ssh_line_with_stats(
        store, literal_invalid_user, 2026, TIMESTAMP_UTC,
        0, 16, &issue, &stats
    ) == PARSE_OK);
    expected_count++;
    assert(log_store_get_event_by_id(store, expected_count, &view));
    assert(strcmp(view.username, "invalid") == 0);
    assert(view.invalid_user == false);
    assert(view.auth_method == AUTH_METHOD_PASSWORD);

    issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line_with_stats(
        store, malformed_protocol_tails1, 2026, TIMESTAMP_UTC,
        0, 17, &issue, &stats
    ) == PARSE_ERROR);
    assert(issue == PARSE_ISSUE_MALFORMED_SSH);
    assert(log_store_get_count(store) == expected_count);

    issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line_with_stats(
        store, malformed_protocol_tails2, 2026, TIMESTAMP_UTC,
        0, 18, &issue, &stats
    ) == PARSE_ERROR);
    assert(issue == PARSE_ISSUE_MALFORMED_SSH);
    assert(log_store_get_count(store) == expected_count);

    issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line_with_stats(
        store, non_sshd_exporter, 2026, TIMESTAMP_UTC,
        0, 19, &issue, &stats
    ) == PARSE_IGNORED);
    assert(issue == PARSE_ISSUE_NONE);

    issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line_with_stats(
        store, unsupported_method, 2026, TIMESTAMP_UTC,
        0, 20, &issue, &stats
    ) == PARSE_IGNORED);

    issue = PARSE_ISSUE_NONE;
    assert(log_store_parse_ssh_line_with_stats(
        store, repeated_auth, 2026, TIMESTAMP_UTC,
        0, 21, &issue, &stats
    ) == PARSE_OK);
    expected_count += 5;
    assert(log_store_get_count(store) == expected_count);
    for (size_t id = expected_count - 4; id <= expected_count; id++) {
        assert(log_store_get_event_by_id(store, id, &view));
        assert(strcmp(view.username, "root") == 0);
        assert(strcmp(view.ip_address, "203.0.113.66") == 0);
        assert(view.auth_method == AUTH_METHOD_PASSWORD);
        assert(view.line_number == 21);
    }

    assert(log_store_parse_ssh_line_with_stats(
        store, repeated_non_auth, 2026, TIMESTAMP_UTC,
        0, 22, &issue, &stats
    ) == PARSE_IGNORED);

    assert(log_store_parse_ssh_line_with_stats(
        store, repeated_bad_count, 2026, TIMESTAMP_UTC,
        0, 23, &issue, &stats
    ) == PARSE_ERROR);
    assert(issue == PARSE_ISSUE_MALFORMED_SSH);

    assert(stats.parsed_events == 12);
    assert(stats.repeated_messages_expanded == 5);
    assert(stats.ignored_non_sshd == 1);
    assert(stats.ignored_unsupported_method == 1);
    assert(stats.ignored_repeated_non_auth == 1);
    assert(stats.parse_errors == 3);

    assert(log_store_add(
        store, (time_t)1000, "10.0.0.1", "root", "server1",
        AUTH_FAILURE
    ));
    expected_count++;
    assert(log_store_get_event_by_id(store, expected_count, &view));
    assert(view.auth_method == AUTH_METHOD_UNKNOWN);
    assert(view.invalid_user == false);

    log_store_destroy(store);
}

static void test_ssh_year_rollover(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    SshYearState year_state = ssh_year_state_init(2023);
    ParseIssue issue = PARSE_ISSUE_NONE;
    LogEventView v_dec31, v_jan1, v_feb29;
    SshParseStats s1 = {0}, s2 = {0}, s3 = {0};

    assert(log_store_parse_ssh_line_ex(
        store,
        "Dec 31 23:59:59 server1 sshd[1001]: Failed password for root from 203.0.113.10 port 50001 ssh2",
        &year_state, TIMESTAMP_UTC, 0, 10, &issue, &s1
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line_ex(
        store,
        "Jan 1 00:00:01 server1 sshd[1002]: Failed password for root from 203.0.113.10 port 50002 ssh2",
        &year_state, TIMESTAMP_UTC, 0, 11, &issue, &s2
    ) == PARSE_OK);

    assert(log_store_parse_ssh_line_ex(
        store,
        "Feb 29 12:00:00 server1 sshd[1003]: Failed password for root from 203.0.113.10 port 50003 ssh2",
        &year_state, TIMESTAMP_UTC, 0, 12, &issue, &s3
    ) == PARSE_OK);

    assert(log_store_get_count(store) == 3);
    assert(log_store_get_event_by_id(store, 1, &v_dec31));
    assert(log_store_get_event_by_id(store, 2, &v_jan1));
    assert(log_store_get_event_by_id(store, 3, &v_feb29));

    assert(difftime(v_jan1.timestamp, v_dec31.timestamp) == 2.0);
    assert(difftime(v_feb29.timestamp, v_jan1.timestamp) > 0.0);

    struct tm utc_tm;
    assert(gmtime_r(&v_feb29.timestamp, &utc_tm) != NULL);
    assert(utc_tm.tm_year == 2024 - 1900);
    assert(utc_tm.tm_mon == 1);
    assert(utc_tm.tm_mday == 29);
    assert(utc_tm.tm_hour == 12);
    assert(utc_tm.tm_min == 0);
    assert(utc_tm.tm_sec == 0);

    log_store_destroy(store);
}

static void test_simple_log_epoch_minus_one(void){

    LogStore *store = log_store_create();
    assert(store != NULL);

    LogEventView view;
    ParseIssue issue = PARSE_ISSUE_NONE;

    assert(log_store_parse_simple_line(
        store,
        "1969-12-31T23:59:59 192.168.1.20 LOGIN_FAILED",
        TIMESTAMP_UTC, 0, 10, &issue
    ));
    assert(log_store_get_count(store) == 1);
    assert(log_store_get_event_by_id(store, 1, &view));

    assert(view.timestamp == (time_t)-1);
    assert(strcmp(view.ip_address, "192.168.1.20") == 0);
    assert(view.auth_method == AUTH_METHOD_UNKNOWN);
    assert(view.invalid_user == false);

    log_store_destroy(store);
}

int main(void) {

    test_log_foreach();
    test_parse_auth_result();
    test_parse_log_line();
    test_log_metadata();
    test_parse_ssh_log_line();
    test_parse_ssh_invalid_user();
    test_parse_ssh_success();
    test_ssh_parse_status();
    test_ssh_parse_with_year_and_time_normalization();
    test_log_store_lifecycle();
    test_independant_log_stores();
    test_log_store_parse_simple_line();
    test_log_store_parse_ssh_line();
    test_utc_timezone_parsing();
    test_error_response_description();
    test_log_store_source_registry();
    test_store_event_provenance_and_lookup();
    test_openssh_98_process_tokens();
    test_dst_gap_and_fallbacK_local();
    test_same_ipv6_ips_in_different_format();
    test_ssh_pam_and_publickey_auth_methods();
    test_ssh_year_rollover();
    test_simple_log_epoch_minus_one();

    printf("All entries test pass!!\n\n");

    return 0;
}