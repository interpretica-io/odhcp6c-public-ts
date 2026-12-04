/** @file
 * @brief odhcp6c-ts: what a traced usign run may and may not do
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "tsapi_trace"

#include "te_config.h"

#include <fnmatch.h>
#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "logger_api.h"

#include "tsapi_trace.h"

static bool
match_any(const char *path, const char **patterns)
{
    for (; patterns != NULL && *patterns != NULL; patterns++)
    {
        if (fnmatch(*patterns, path, 0) == 0)
            return true;
    }
    return false;
}

/** First quoted string of a line, into @p dest. */
static bool
first_quoted(const char *line, te_string *dest)
{
    const char *b = strchr(line, '"');
    const char *e;

    if (b == NULL)
        return false;
    e = strchr(b + 1, '"');
    if (e == NULL)
        return false;
    te_string_reset(dest);
    te_string_append(dest, "%.*s", (int)(e - b - 1), b + 1);
    return true;
}

/** The call failed (its result is -1). */
static bool
failed(const char *line)
{
    return strstr(line, " = -1 ") != NULL;
}

/** The call's result is on a later line (strace -f interleaving). */
static bool
unfinished(const char *line)
{
    return strstr(line, "<unfinished") != NULL;
}

/** Every number among the arguments of a set*id call is one of ours. */
static bool
ids_are_own(const char *line, unsigned int uid, unsigned int gid)
{
    const char *p = strchr(line, '(');

    if (p == NULL)
        return true;
    for (p++; *p != '\0' && *p != ')'; )
    {
        char         *end;
        long          v = strtol(p, &end, 10);

        if (end == p)
        {
            p++;
            continue;
        }
        if (v != -1 && (unsigned long)v != uid && (unsigned long)v != gid)
            return false;
        p = end;
    }
    return true;
}

te_errno
tsapi_trace_check(const char *text, const tsapi_trace_expect *expect,
                  tapi_cybersec_report *report)
{
    te_string   line = TE_STRING_INIT;
    te_string   path = TE_STRING_INIT;
    te_string   abs = TE_STRING_INIT;
    const char *p = text;

    while (p != NULL && *p != '\0')
    {
        const char *e = strchr(p, '\n');
        const char *l;

        te_string_reset(&line);
        te_string_append(&line, "%.*s",
                         (int)(e != NULL ? (size_t)(e - p) : strlen(p)), p);
        p = (e != NULL) ? e + 1 : NULL;
        l = line.ptr;
        if (l == NULL || strstr(l, "resumed>") != NULL)
            continue;

        if (strstr(l, "execve(") != NULL && first_quoted(l, &path))
        {
            /* A failed lookup along PATH is not an execution. */
            if (failed(l) || (unfinished(l) && strstr(l, "ENOENT") != NULL))
                continue;
            if (!match_any(path.ptr, expect->exec_allow))
                tapi_cybersec_report_add(report, TAPI_CYBERSEC_SEV_HIGH,
                                         "trace.unexpected-exec", path.ptr,
                                         "%s", l);
            if (expect->secret != NULL && *expect->secret != '\0' &&
                strstr(l, expect->secret) != NULL)
                tapi_cybersec_report_add(report, TAPI_CYBERSEC_SEV_HIGH,
                                         "trace.secret-in-argv", path.ptr,
                                         "secret key material on a "
                                         "command line");
        }
        else if (strstr(l, "socket(AF_INET") != NULL ||
                 strstr(l, "connect(") != NULL)
        {
            tapi_cybersec_report_add(report, TAPI_CYBERSEC_SEV_HIGH,
                                     "trace.unexpected-egress", "network",
                                     "%s", l);
        }
        else if (strstr(l, "setuid(") != NULL || strstr(l, "setgid(") != NULL ||
                 strstr(l, "setresuid(") != NULL ||
                 strstr(l, "setresgid(") != NULL ||
                 strstr(l, "setfsuid(") != NULL ||
                 strstr(l, "setfsgid(") != NULL)
        {
            /* BusyBox drops to its own IDs on start: no change. */
            if (!failed(l) && !ids_are_own(l, expect->uid, expect->gid))
                tapi_cybersec_report_add(report, TAPI_CYBERSEC_SEV_HIGH,
                                         "trace.privilege-change",
                                         "credentials", "%s", l);
        }
        else if ((strstr(l, "open(") != NULL || strstr(l, "openat(") != NULL ||
                  strstr(l, "creat(") != NULL) &&
                 (strstr(l, "O_WRONLY") != NULL || strstr(l, "O_RDWR") != NULL ||
                  strstr(l, "O_CREAT") != NULL || strstr(l, "creat(") != NULL) &&
                 !failed(l) && first_quoted(l, &path))
        {
            te_string_reset(&abs);
            if (path.ptr[0] == '/')
                te_string_append(&abs, "%s", path.ptr);
            else
                te_string_append(&abs, "%s/%s", expect->workdir, path.ptr);

            if (strncmp(abs.ptr, expect->workdir,
                        strlen(expect->workdir)) == 0 ||
                strcmp(abs.ptr, "/dev/null") == 0 ||
                strcmp(abs.ptr, "/dev/tty") == 0 ||
                match_any(abs.ptr, expect->write_allow))
                continue;
            tapi_cybersec_report_add(report, TAPI_CYBERSEC_SEV_MEDIUM,
                                     "trace.write-outside-workdir", abs.ptr,
                                     "%s", l);
        }
    }

    te_string_free(&line);
    te_string_free(&path);
    te_string_free(&abs);
    return 0;
}
