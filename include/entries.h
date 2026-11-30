#ifndef ENTRIES_H
#define ENTRIES_H

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

typedef struct LogEntry LogEntry;
typedef enum { AUTH_SUCCESS, AUTH_FAILURE } AuthResult;
typedef enum { TIMESTAMP_LOCAL, TIMESTAMP_UTC } TimestampMode;
typedef enum {
    PARSE_ISSUE_NONE,
    PARSE_ISSUE_FIELD_COUNT,
    PARSE_ISSUE_FIELD_TOO_LONG,
    PARSE_ISSUE_INVALID_IP,
    PARSE_ISSUE_INVALID_TIMESTAMP,
    PARSE_ISSUE_INVALID_STATUS,
    PARSE_ISSUE_STORAGE_FAILURE,
    PARSE_ISSUE_INVALID_PROCESS,
    PARSE_ISSUE_INVALID_PORT,
    PARSE_ISSUE_MALFORMED_SSH
} ParseIssue;

typedef struct {
    size_t event_id;
    const char *source_file;
    size_t line_number;
    time_t timestamp;
    const char *ip_address;
    const char *username;
    const char *hostname;
    AuthResult result;
} LogEventView;

typedef struct LogStore LogStore;
typedef void (*LogCallback)(const LogEventView *event, void *context);
typedef enum { PARSE_OK, PARSE_IGNORED, PARSE_ERROR } ParseStatus;

bool log_store_register_source(LogStore *store, const char *source_name, size_t *out_source_id);

const char *log_store_get_source(const LogStore *store, size_t source_id);

bool log_store_add_with_source(LogStore *store, time_t timestamp, const char *ip_address,
                               const char *username, const char *hostname, AuthResult result,
                               size_t source_id, size_t line_number);

bool log_store_get_event_by_id(const LogStore *store, size_t event_id, LogEventView *out_view);

LogStore *log_store_create(void);
bool log_store_add(LogStore *store, time_t timestamp, const char *ip_address, const char *username,
                   const char *hostname, AuthResult result);

bool log_store_parse_simple_line(LogStore *store, const char *line, TimestampMode mode,
                                 size_t source_id, size_t line_number, ParseIssue *issue);

ParseStatus log_store_parse_ssh_line(LogStore *store, const char *line, int year,
                                     TimestampMode mode, size_t source_id, size_t line_number,
                                     ParseIssue *issue);

size_t log_store_get_count(const LogStore *store);
size_t log_store_count_by_event(const LogStore *store, AuthResult result);
void log_store_foreach(const LogStore *store, LogCallback callback, void *context);

bool parse_auth_result(const char *text, AuthResult *result);

void log_store_destroy(LogStore *store);

#endif