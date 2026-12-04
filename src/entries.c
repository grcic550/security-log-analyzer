#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>

#include "entries.h"

struct LogEntry {
    size_t event_id;
    size_t source_id;
    size_t line_number;

    time_t timestamp;
    char *ip_address;
    char *username;
    char *hostname;
    AuthResult result;

    AuthMethod auth_method;
    bool invalid_user;
};

typedef struct {
    time_t timestamp;
    char ip_address[64];
    char username[64];
    char hostname[128];

    bool has_username;
    bool has_hostname;

    AuthResult result;
    AuthMethod auth_method;
    bool invalid_user;
} ParsedLog;

struct LogStore {
    char **source_files;
    size_t source_count;
    size_t source_capacity;

    LogEntry **entries;
    size_t count;
    size_t capacity;
    size_t successful_logins;
    size_t failed_logins;
};

typedef struct {
    const char *start;
    size_t length;
} TokenSpan;

SshYearState ssh_year_state_init(int initial_year){

    SshYearState default_year_state = {
        .current_year = initial_year,
        .has_last_month = false,
        .last_month = -1
    };

    return default_year_state;
}

static void set_parse_issue(ParseIssue *issue, ParseIssue value) {
    if (issue != NULL) {
        *issue = value;
    }
}

static bool same_calendar_fields(const struct tm *a, const struct tm *b) {

    if (a == NULL || b == NULL) {
        return false;
    }

    return a->tm_year == b->tm_year && a->tm_mon == b->tm_mon && a->tm_mday == b->tm_mday &&
           a->tm_hour == b->tm_hour && a->tm_min == b->tm_min && a->tm_sec == b->tm_sec;
}

static bool is_ambiguous_local_time(const struct tm *calendar) {

    if (calendar == NULL) {
        return false;
    }

    struct tm standard = *calendar;
    struct tm daylight = *calendar;

    standard.tm_isdst = 0;
    daylight.tm_isdst = 1;

    standard.tm_wday = -1;
    daylight.tm_wday = -1;

    time_t standard_time = mktime(&standard);
    time_t daylight_time = mktime(&daylight);

    if (standard_time == (time_t)-1 || daylight_time == (time_t)-1 ||
        standard.tm_wday == -1
    ) {
        return false;
    }

    if (standard.tm_isdst != 0 || !same_calendar_fields(calendar, &standard)) {
        return false;
    }

    if (daylight.tm_isdst <= 0 || !same_calendar_fields(calendar, &daylight) ||
        daylight.tm_wday == -1
    ) {
        return false;
    }

    return standard_time != daylight_time;
}

static bool convert_calendar_time(struct tm *calendar, TimestampMode mode, time_t *result) {

    if (calendar == NULL || result == NULL) {
        return false;
    }

    struct tm original = *calendar;

    calendar->tm_isdst = -1;
    calendar->tm_wday = -1;

    time_t converted;

    if (mode == TIMESTAMP_LOCAL) {
        if (is_ambiguous_local_time(&original)) {
            calendar->tm_isdst = 1;
        }

        converted = mktime(calendar);
    } else if (mode == TIMESTAMP_UTC) {
        converted = timegm(calendar);
    } else {
        return false;
    }

    if (converted == (time_t)-1 &&
        calendar->tm_wday == -1
    ) {
        return false;
    }

    if (!same_calendar_fields(calendar, &original)) {
        return false;
    }

    *result = converted;

    return true;
}

static bool next_token(const char **cursor, TokenSpan *token) {

    if (cursor == NULL || *cursor == NULL || token == NULL) {
        return false;
    }

    const char *p = *cursor;

    while (isspace((unsigned char)*p)) {
        p++;
    }

    if (*p == '\0') {
        *cursor = p;
        return false;
    }

    const char *start = p;

    while (*p != '\0' && !isspace((unsigned char)*p)) {
        p++;
    }

    token->start = start;
    token->length = (size_t)(p - start);

    *cursor = p;

    return true;
}

static bool copy_token(TokenSpan token, char *destination, size_t capacity) {

    if (destination == NULL || token.length == 0 || token.length >= capacity) {
        return false;
    }

    memcpy(destination, token.start, token.length);

    destination[token.length] = '\0';

    return true;
}

static bool token_equals(TokenSpan token, const char *literal) {

    if (token.start == NULL || literal == NULL) {
        return false;
    }

    size_t literal_length = strlen(literal);

    return token.length == literal_length && memcmp(token.start, literal, literal_length) == 0;
}

static bool parse_auth_span(TokenSpan token, AuthResult *result) {

    if (result == NULL) {
        return false;
    }

    if (token_equals(token, "LOGIN_FAILED")) {
        *result = AUTH_FAILURE;
        return true;
    }

    if (token_equals(token, "LOGIN_SUCCESS")) {
        *result = AUTH_SUCCESS;
        return true;
    }

    return false;
}

static bool is_sshd_process_token(TokenSpan token) {

    if (token.length < 8) {
        return false;
    }

    size_t prefix_length = 0;

    if (token.length >= 8 && memcmp(token.start, "sshd[", 5) == 0) {
        prefix_length = 5;
    } else if (token.length >= 16 && memcmp(token.start, "sshd-session[", 13) == 0) {
        prefix_length = 13;
    } else if (token.length >= 13 && memcmp(token.start, "sshd-auth[", 10) == 0) {
        prefix_length = 10;
    } else {
        return false;
    }

    if (token.start[token.length - 2] != ']' || token.start[token.length - 1] != ':') {
        return false;
    }

    for (size_t i = prefix_length; i < token.length - 2; i++) {
        if (!isdigit((unsigned char)token.start[i])) {
            return false;
        }
    }

    return true;
}

static bool valid_ssh_port(TokenSpan token) {

    if (token.start == NULL || token.length == 0) {
        return false;
    }

    unsigned int value = 0;

    for (size_t i = 0; i < token.length; i++) {

        unsigned char c = (unsigned char)token.start[i];

        if (!isdigit(c)) {
            return false;
        }

        unsigned int digit = c - '0';

        if (value > (65535U - digit) / 10U) {
            return false;
        }

        value = value * 10U + digit;
    }

    return value != 0;
}

static bool canonicalize_ip_address(const char *ip_address, char *out_canonical, size_t out_size){

    if(ip_address == NULL || out_canonical == NULL || ip_address[0] == '\0' ||
        out_size < INET6_ADDRSTRLEN
    ){
        return false;
    }

    struct in_addr ipv4;
    struct in6_addr ipv6;

    if (inet_pton(AF_INET, ip_address, &ipv4) == 1){
        return inet_ntop(AF_INET, &ipv4, out_canonical, (socklen_t)INET6_ADDRSTRLEN) != NULL;
    } else if (inet_pton(AF_INET6, ip_address, &ipv6) == 1){
        return inet_ntop(AF_INET6, &ipv6, out_canonical, (socklen_t)INET6_ADDRSTRLEN) != NULL;
    } else {
        return false;
    }
}

static bool token_starts_with(TokenSpan token, const char *prefix) {

    if (token.start == NULL || prefix == NULL) {
        return false;
    }

    size_t prefix_length = strlen(prefix);

    return token.length >= prefix_length && memcmp(token.start, prefix, prefix_length) == 0;
}

static void free_log_entry(LogEntry *entry) {

    if (entry == NULL) {
        return;
    }

    free(entry->ip_address);
    free(entry->username);
    free(entry->hostname);
    free(entry);
}

static LogEntry *create_log_entry(const char *ip_address, const char *username,
                                  const char *hostname, time_t timestamp, AuthResult result) {
    LogEntry *new_log = malloc(sizeof(*new_log));

    if (new_log == NULL) {
        return NULL;
    }

    new_log->ip_address = NULL;
    new_log->username = NULL;
    new_log->hostname = NULL;
    new_log->auth_method = AUTH_METHOD_UNKNOWN;
    new_log->invalid_user = false;

    new_log->ip_address = malloc(strlen(ip_address) + 1);

    if (new_log->ip_address == NULL) {
        fprintf(stderr, "Failed to allocate memory for IP address!\n");
        free_log_entry(new_log);
        return NULL;
    }

    if (username != NULL) {
        new_log->username = malloc(strlen(username) + 1);

        if (new_log->username == NULL) {
            fprintf(stderr, "Failed to allocate memory for username!\n");
            free_log_entry(new_log);
            return NULL;
        }
        strcpy(new_log->username, username);
    }

    if (hostname != NULL) {
        new_log->hostname = malloc(strlen(hostname) + 1);

        if (new_log->hostname == NULL) {
            fprintf(stderr, "Failed to allocate memory for hostname!\n");
            free_log_entry(new_log);
            return NULL;
        }
        strcpy(new_log->hostname, hostname);
    }

    strcpy(new_log->ip_address, ip_address);

    new_log->result = result;
    new_log->timestamp = timestamp;

    return new_log;
}

static bool resize_log_store(LogStore *store) {

    if (store->capacity > SIZE_MAX / 2){
        return false;
    }

    size_t new_capacity = store->capacity == 0 ? 8 : store->capacity * 2;

    if (new_capacity > SIZE_MAX / sizeof(*store->entries)){
        return false;
    }

    LogEntry **temp = realloc(store->entries, new_capacity * sizeof(*store->entries));

    if (temp == NULL) {
        fprintf(stderr, "Failed to reallocate memory for store!\n");
        return false;
    }

    store->entries = temp;
    store->capacity = new_capacity;

    return true;
}

LogStore *log_store_create(void) {

    LogStore *new_store = calloc(1, sizeof(*new_store));

    if (new_store == NULL) {
        fprintf(stderr, "Failed to allocate memory for new store!\n");
        return NULL;
    }

    new_store->capacity = 8;
    new_store->entries = calloc(new_store->capacity, sizeof(*new_store->entries));

    if (new_store->entries == NULL) {
        fprintf(stderr, "Failed to allocate memory for entries in store!\n");
        free(new_store);
        return NULL;
    }

    return new_store;
}

static bool log_store_add_internal(LogStore *store, time_t timestamp, const char *ip_address,
                                   const char *username, const char *hostname, AuthResult result,
                                   AuthMethod auth_method, bool invalid_user, size_t source_id,
                                   size_t line_number) {

    if (store == NULL || ip_address == NULL || ip_address[0] == '\0') {
        return false;
    }

    if (source_id > store->source_count) {
        return false;
    }

    if (result != AUTH_FAILURE && result != AUTH_SUCCESS) {
        return false;
    }

    LogEntry *new_log = create_log_entry(ip_address, username, hostname, timestamp, result);

    if (new_log == NULL) {
        return false;
    }

    new_log->auth_method = auth_method;
    new_log->invalid_user = invalid_user;

    if (store->count >= store->capacity) {
        if (!resize_log_store(store)) {
            free_log_entry(new_log);
            return false;
        }
    }

    if (result == AUTH_SUCCESS) {
        store->successful_logins++;
    } else if (result == AUTH_FAILURE) {
        store->failed_logins++;
    }

    new_log->event_id = store->count + 1;
    new_log->source_id = source_id;
    new_log->line_number = line_number;

    store->entries[store->count++] = new_log;

    return true;
}

bool log_store_add_with_source(LogStore *store, time_t timestamp, const char *ip_address,
                               const char *username, const char *hostname, AuthResult result,
                               size_t source_id, size_t line_number) {
    return log_store_add_internal(store, timestamp, ip_address, username, hostname, result,
                                  AUTH_METHOD_UNKNOWN, false, source_id, line_number);
}

bool log_store_add(LogStore *store, time_t timestamp, const char *ip_address, const char *username,
                   const char *hostname, AuthResult result) {
    return log_store_add_with_source(store, timestamp, ip_address, username, hostname, result, 0,
                                     0);
}

size_t log_store_get_count(const LogStore *store) {

    if (store == NULL) {
        return 0;
    }

    return store->count;
}

size_t log_store_count_by_event(const LogStore *store, AuthResult result) {

    if (store == NULL) {
        return 0;
    }

    if (result != AUTH_FAILURE && result != AUTH_SUCCESS) {
        return 0;
    }

    if (result == AUTH_FAILURE) {
        return store->failed_logins;
    }

    return store->successful_logins;
}

const char *log_store_get_source(const LogStore *store, size_t source_id) {

    if (store == NULL || store->source_files == NULL || source_id == 0 ||
        source_id > store->source_count) {
        return NULL;
    }

    return store->source_files[source_id - 1];
}

static LogEventView build_event_view(const LogStore *store, const LogEntry *entry) {

    LogEventView view = {.event_id = entry->event_id,
                         .hostname = entry->hostname,
                         .ip_address = entry->ip_address,
                         .line_number = entry->line_number,
                         .result = entry->result,
                         .source_file = log_store_get_source(store, entry->source_id),
                         .timestamp = entry->timestamp,
                         .username = entry->username,
                         .auth_method = entry->auth_method,
                         .invalid_user = entry->invalid_user
                        };

    return view;
}

void log_store_foreach(const LogStore *store, LogCallback callback, void *context) {

    if (store == NULL || callback == NULL) {
        return;
    }

    for (size_t i = 0; i < store->count; i++) {
        LogEventView view = build_event_view(store, store->entries[i]);

        callback(&view, context);
    }
}

#define MAX_SSH_REPEAT_COUNT 10000U

static bool parse_ssh_repeat_count(TokenSpan token, size_t *out_count) {

    if (token.start == NULL || token.length == 0 || out_count == NULL) {
        return false;
    }

    size_t value = 0;

    for (size_t i = 0; i < token.length; i++) {
        if (!isdigit((unsigned char)token.start[i])) {
            return false;
        }

        size_t digit = (size_t)(token.start[i] - '0');

        if (value > ((size_t)MAX_SSH_REPEAT_COUNT - digit) / 10U) {
            return false;
        }

        value = value * 10U + digit;
    }

    if (value == 0) {
        return false;
    }

    *out_count = value;
    return true;
}

static ParseStatus parse_ssh_auth_body(const char *body, AuthResult *out_result,
                                       AuthMethod *out_method, bool *out_invalid_user,
                                       char *out_username, size_t username_size,
                                       char *out_canonical_ip, size_t canonical_ip_size,
                                       ParseIssue *issue, SshParseStats *stats) {
    char ip_address[64];
    const char *cursor = body;
    AuthResult auth_result;
    AuthMethod auth_method = AUTH_METHOD_UNKNOWN;
    bool invalid_user = false;

    TokenSpan action_token;

    if (!next_token(&cursor, &action_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (token_equals(action_token, "Failed")) {
        auth_result = AUTH_FAILURE;
    } else if (token_equals(action_token, "Accepted")) {
        auth_result = AUTH_SUCCESS;
    } else {
        if (stats != NULL) {
            stats->ignored_unsupported_action++;
        }
        return PARSE_IGNORED;
    }

    TokenSpan method_token;
    TokenSpan for_token;

    if (!next_token(&cursor, &method_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (token_equals(method_token, "password")) {
        auth_method = AUTH_METHOD_PASSWORD;
    } else if (token_equals(method_token, "keyboard-interactive/pam")) {
        auth_method = AUTH_METHOD_KEYBOARD_INTERACTIVE_PAM;
    } else if (token_equals(method_token, "publickey")) {
        auth_method = AUTH_METHOD_PUBLICKEY;
    } else {
        if (stats != NULL) {
            stats->ignored_unsupported_method++;
        }
        return PARSE_IGNORED;
    }

    if (!next_token(&cursor, &for_token) || !token_equals(for_token, "for")) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    TokenSpan username_token;

    if (!next_token(&cursor, &username_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (auth_result == AUTH_FAILURE && token_equals(username_token, "invalid")) {
        const char *lookahead = cursor;
        TokenSpan next;

        if (next_token(&lookahead, &next) && token_equals(next, "user")) {
            invalid_user = true;
            if (!next_token(&lookahead, &username_token)) {
                set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
                return PARSE_ERROR;
            }

            cursor = lookahead;
        }
    }

    if (!copy_token(username_token, out_username, username_size)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    TokenSpan from_token;

    if (!next_token(&cursor, &from_token) || !token_equals(from_token, "from")) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    TokenSpan ip_token;

    if (!next_token(&cursor, &ip_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (!copy_token(ip_token, ip_address, sizeof(ip_address)) ||
        !canonicalize_ip_address(ip_address, out_canonical_ip, canonical_ip_size)) {
        set_parse_issue(issue, PARSE_ISSUE_INVALID_IP);
        return PARSE_ERROR;
    }

    TokenSpan port_keyword;

    if (!next_token(&cursor, &port_keyword) || !token_equals(port_keyword, "port")) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    TokenSpan port_token;

    if (!next_token(&cursor, &port_token) || !valid_ssh_port(port_token)) {
        set_parse_issue(issue, PARSE_ISSUE_INVALID_PORT);
        return PARSE_ERROR;
    }

    TokenSpan protocol_token;

    if (!next_token(&cursor, &protocol_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (auth_method == AUTH_METHOD_PUBLICKEY && token_equals(protocol_token, "ssh2:")) {
        TokenSpan key_token;

        if (!next_token(&cursor, &key_token)) {
            set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
            return PARSE_ERROR;
        }
    } else if (token_equals(protocol_token, "ssh2")) {
        TokenSpan extra_token;

        if (next_token(&cursor, &extra_token)) {
            set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
            return PARSE_ERROR;
        }
    } else {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    *out_result = auth_result;
    *out_method = auth_method;
    *out_invalid_user = invalid_user;
    return PARSE_OK;
}

static ParseStatus parse_ssh_fields(const char *line, SshYearState *year_state, TimestampMode mode, ParsedLog *out,
                                    size_t *out_repeat_count, bool *out_was_repeated,
                                    ParseIssue *issue, SshParseStats *stats) {
    char hostname[128];
    char username[64];
    char canonical_ip[INET6_ADDRSTRLEN];
    struct tm date_time = {0};
    time_t final_timestamp;
    AuthResult auth_result = AUTH_FAILURE;
    AuthMethod auth_method = AUTH_METHOD_UNKNOWN;
    bool invalid_user = false;
    size_t repeat_count = 1;
    bool was_repeated = false;

    set_parse_issue(issue, PARSE_ISSUE_NONE);

    char *end = strptime(line, "%b %e %H:%M:%S", &date_time);

    if (end == NULL) {
        set_parse_issue(issue, PARSE_ISSUE_INVALID_TIMESTAMP);
        return PARSE_ERROR;
    }

    int effective_year = year_state->current_year;

    if (year_state->has_last_month && year_state->last_month == 11 &&
        date_time.tm_mon == 0
    ){
        if (effective_year > INT_MAX - 2){
            set_parse_issue(issue, PARSE_ISSUE_INVALID_TIMESTAMP);
            return PARSE_ERROR;
        }
        effective_year++;
    }

    date_time.tm_year = effective_year - 1900;

    if (!isspace((unsigned char)*end)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    const char *cursor = end;

    TokenSpan hostname_token;

    if (!next_token(&cursor, &hostname_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (!copy_token(hostname_token, hostname, sizeof(hostname))) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    TokenSpan process_token;

    if (!next_token(&cursor, &process_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    if (!token_starts_with(process_token, "sshd[") &&
        !token_starts_with(process_token, "sshd:") &&
        !token_starts_with(process_token, "sshd-")) {
        if (stats != NULL) {
            stats->ignored_non_sshd++;
        }
        return PARSE_IGNORED;
    }

    if (!is_sshd_process_token(process_token)) {
        set_parse_issue(issue, PARSE_ISSUE_INVALID_PROCESS);
        return PARSE_ERROR;
    }

    if (!convert_calendar_time(&date_time, mode, &final_timestamp)) {
        set_parse_issue(issue, PARSE_ISSUE_INVALID_TIMESTAMP);
        return PARSE_ERROR;
    }

    year_state->current_year = effective_year;
    year_state->last_month = date_time.tm_mon;
    year_state->has_last_month = true;

    const char *body_start = cursor;
    TokenSpan first_body_token;

    if (!next_token(&cursor, &first_body_token)) {
        set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
        return PARSE_ERROR;
    }

    ParseStatus body_status;

    if (token_equals(first_body_token, "message")) {
        const char *lookahead = cursor;
        TokenSpan repeated_token;

        if (next_token(&lookahead, &repeated_token) && token_equals(repeated_token, "repeated")) {
            TokenSpan count_token;
            TokenSpan times_token;

            if (!next_token(&lookahead, &count_token) ||
                !parse_ssh_repeat_count(count_token, &repeat_count) ||
                !next_token(&lookahead, &times_token) || !token_equals(times_token, "times:")) {
                set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
                return PARSE_ERROR;
            }

            while (*lookahead != '\0' && isspace((unsigned char)*lookahead)) {
                lookahead++;
            }

            if (*lookahead != '[') {
                set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
                return PARSE_ERROR;
            }

            const char *inner_start = lookahead + 1;
            const char *closing = strrchr(inner_start, ']');

            if (closing == NULL) {
                set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
                return PARSE_ERROR;
            }

            const char *after_close = closing + 1;
            while (*after_close != '\0' && isspace((unsigned char)*after_close)) {
                after_close++;
            }

            if (*after_close != '\0') {
                set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
                return PARSE_ERROR;
            }

            size_t inner_len = (size_t)(closing - inner_start);
            char inner_body[512];

            if (inner_len == 0 || inner_len >= sizeof(inner_body)) {
                set_parse_issue(issue, PARSE_ISSUE_MALFORMED_SSH);
                return PARSE_ERROR;
            }

            memcpy(inner_body, inner_start, inner_len);
            inner_body[inner_len] = '\0';

            body_status = parse_ssh_auth_body(inner_body, &auth_result, &auth_method, &invalid_user,
                                              username, sizeof(username), canonical_ip,
                                              sizeof(canonical_ip), issue, NULL);

            if (body_status == PARSE_IGNORED) {
                if (stats != NULL) {
                    stats->ignored_repeated_non_auth++;
                }
                return PARSE_IGNORED;
            }

            if (body_status != PARSE_OK) {
                return body_status;
            }

            was_repeated = true;
        } else {
            if (stats != NULL) {
                stats->ignored_unsupported_action++;
            }
            return PARSE_IGNORED;
        }
    } else {
        body_status = parse_ssh_auth_body(body_start, &auth_result, &auth_method, &invalid_user,
                                          username, sizeof(username), canonical_ip,
                                          sizeof(canonical_ip), issue, stats);
        if (body_status != PARSE_OK) {
            return body_status;
        }
    }

    ParsedLog temp = {0};

    temp.timestamp = final_timestamp;
    strcpy(temp.hostname, hostname);
    temp.has_hostname = true;

    strcpy(temp.username, username);
    temp.has_username = true;

    strcpy(temp.ip_address, canonical_ip);
    temp.result = auth_result;
    temp.auth_method = auth_method;
    temp.invalid_user = invalid_user;

    *out = temp;
    *out_repeat_count = repeat_count;
    *out_was_repeated = was_repeated;

    return PARSE_OK;
}
ParseStatus log_store_parse_ssh_line_ex(
    LogStore *store, const char *line, SshYearState *year_state,
    TimestampMode mode, size_t source_id, size_t line_number, ParseIssue *issue,
    SshParseStats *stats
){
    if (store == NULL || line == NULL || 
        year_state == NULL) {
        if (stats != NULL) {
            stats->parse_errors++;
        }
        return PARSE_ERROR;
    }

    if (year_state->current_year < 1900){
        set_parse_issue(issue, PARSE_ISSUE_INVALID_TIMESTAMP);
        return PARSE_ERROR;
    }

    ParsedLog parsed = {0};
    size_t repeat_count = 1;
    bool was_repeated = false;

    ParseStatus status = parse_ssh_fields(line, year_state, mode, &parsed, &repeat_count, &was_repeated,
                                          issue, stats);

    if (status != PARSE_OK) {
        if (status == PARSE_ERROR && stats != NULL) {
            stats->parse_errors++;
        }
        return status;
    }

    for (size_t i = 0; i < repeat_count; i++) {
        if (!log_store_add_internal(store, parsed.timestamp, parsed.ip_address,
                                    parsed.has_username ? parsed.username : NULL,
                                    parsed.has_hostname ? parsed.hostname : NULL, parsed.result,
                                    parsed.auth_method, parsed.invalid_user, source_id,
                                    line_number)) {

            set_parse_issue(issue, PARSE_ISSUE_STORAGE_FAILURE);
            if (stats != NULL) {
                stats->parse_errors++;
            }
            return PARSE_ERROR;
        }
    }

    if (stats != NULL) {
        stats->parsed_events += repeat_count;
        if (was_repeated) {
            stats->repeated_messages_expanded += repeat_count;
        }
    }

    return PARSE_OK;

}

ParseStatus log_store_parse_ssh_line_with_stats(LogStore *store, const char *line, int year,
                                                TimestampMode mode, size_t source_id,
                                                size_t line_number, ParseIssue *issue,
                                                SshParseStats *stats) {
   
    SshYearState state = ssh_year_state_init(year);

    return log_store_parse_ssh_line_ex(
        store, line, &state, mode, source_id, line_number, issue, stats
    );
}

ParseStatus log_store_parse_ssh_line(LogStore *store, const char *line, int year,
                                     TimestampMode mode, size_t source_id, size_t line_number,
                                     ParseIssue *issue) {
    return log_store_parse_ssh_line_with_stats(store, line, year, mode, source_id, line_number,
                                               issue, NULL);
}

static bool parse_simple_log_line(const char *line, TimestampMode mode, ParsedLog *result,
                                  ParseIssue *issue) {

    if (issue != NULL) {
        *issue = PARSE_ISSUE_NONE;
    }

    if (line == NULL || result == NULL) {
        return false;
    }

    char date[64];
    char ip_address[64];

    const char *cursor = line;

    TokenSpan date_token;
    TokenSpan ip_token;
    TokenSpan status_token;
    TokenSpan extra_token;

    if (!next_token(&cursor, &date_token) || !next_token(&cursor, &ip_token) ||
        !next_token(&cursor, &status_token) || next_token(&cursor, &extra_token)) {

        if (issue != NULL) {
            *issue = PARSE_ISSUE_FIELD_COUNT;
        }

        return false;
    }

    if (!copy_token(date_token, date, sizeof(date)) ||
        !copy_token(ip_token, ip_address, sizeof(ip_address))) {
        if (issue != NULL) {
            *issue = PARSE_ISSUE_FIELD_TOO_LONG;
        }

        return false;
    }

    char canonical_ip[INET6_ADDRSTRLEN];

    if (!canonicalize_ip_address(ip_address, canonical_ip, sizeof(canonical_ip))) {
        if (issue != NULL) {
            *issue = PARSE_ISSUE_INVALID_IP;
        }
        return false;
    }

    struct tm date_time = {0};
    time_t final_time;

    char *end = strptime(date, "%Y-%m-%dT%H:%M:%S", &date_time);

    if (end == NULL || *end != '\0') {

        if (issue != NULL) {
            *issue = PARSE_ISSUE_INVALID_TIMESTAMP;
        }
        return false;
    }

    if (!convert_calendar_time(&date_time, mode, &final_time)) {

        if (issue != NULL) {
            *issue = PARSE_ISSUE_INVALID_TIMESTAMP;
        }
        return false;
    }

    ParsedLog temp = {0};

    temp.timestamp = final_time;

    if (!parse_auth_span(status_token, &temp.result)) {
        if (issue != NULL) {
            *issue = PARSE_ISSUE_INVALID_STATUS;
        }

        return false;
    }

    strcpy(temp.ip_address, canonical_ip);
    *result = temp;

    return true;
}

bool parse_auth_result(const char *text, AuthResult *result) {

    if (text == NULL || result == NULL) {
        return false;
    }

    TokenSpan token = {.start = text, .length = strlen(text)};

    return parse_auth_span(token, result);
}

bool log_store_parse_simple_line(LogStore *store, const char *line, TimestampMode mode,
                                 size_t source_id, size_t line_number, ParseIssue *issue) {

    if (store == NULL || line == NULL) {
        return false;
    }

    ParsedLog parsed = {0};

    if (!parse_simple_log_line(line, mode, &parsed, issue)) {
        return false;
    }

    if (!log_store_add_with_source(store, parsed.timestamp, parsed.ip_address,
                                   parsed.has_username ? parsed.username : NULL,
                                   parsed.has_hostname ? parsed.hostname : NULL, parsed.result,
                                   source_id, line_number)) {

        set_parse_issue(issue, PARSE_ISSUE_STORAGE_FAILURE);

        return false;
    }

    return true;
}

void log_store_destroy(LogStore *store) {

    if (store == NULL) {
        return;
    }

    for (size_t i = 0; i < store->count; i++) {
        free_log_entry(store->entries[i]);
    }

    for (size_t i = 0; i < store->source_count; i++) {
        free(store->source_files[i]);
    }

    free(store->source_files);
    free(store->entries);
    free(store);
}

static bool resize_source_storage(LogStore *store) {

    if (store->source_capacity > SIZE_MAX / 2) {
        return false;
    }

    size_t new_capacity = store->source_capacity == 0 ? 4 : store->source_capacity * 2;

    if (new_capacity > SIZE_MAX / sizeof(*store->source_files)) {
        return false;
    }

    char **temp = realloc(store->source_files, new_capacity * sizeof(*temp));

    if (temp == NULL) {
        return false;
    }

    store->source_files = temp;
    store->source_capacity = new_capacity;

    return true;
}

bool log_store_register_source(LogStore *store, const char *source_name, size_t *out_source_id) {

    if (store == NULL || source_name == NULL || out_source_id == NULL || source_name[0] == '\0') {
        return false;
    }

    for (size_t i = 0; i < store->source_count; i++) {
        if (strcmp(store->source_files[i], source_name) == 0) {
            *out_source_id = i + 1;
            return true;
        }
    }

    if (store->source_count >= store->source_capacity) {
        if (!resize_source_storage(store)) {
            return false;
        }
    }

    char *copy = malloc(strlen(source_name) + 1);
    if (copy == NULL) {
        return false;
    }

    strcpy(copy, source_name);

    store->source_files[store->source_count++] = copy;
    *out_source_id = store->source_count;

    return true;
}

bool log_store_get_event_by_id(const LogStore *store, size_t event_id, LogEventView *out_view) {

    if (store == NULL || out_view == NULL || event_id == 0 || event_id > store->count) {
        return false;
    }

    *out_view = build_event_view(store, store->entries[event_id - 1]);

    return true;
}