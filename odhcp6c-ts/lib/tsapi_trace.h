/** @file
 * @brief odhcp6c-ts: what a traced usign run may and may not do
 *
 * A strace of the scenario is checked against expectations every usign
 * run must meet (Step 9): no unexpected program executed, no socket,
 * no change to another user or group, no file written outside the
 * case's working directory, no secret key material on a command line.
 * Each deviation is a finding with a stable @c trace.* check id.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_TRACE_H__
#define __TSAPI_TRACE_H__

#include "te_defs.h"
#include "te_errno.h"
#include "tapi_cybersec.h"

#ifdef __cplusplus
extern "C" {
#endif

/** What a trace is allowed to contain. */
typedef struct tsapi_trace_expect {
    /** Working directory: relative paths are under it, writes are allowed. */
    const char *workdir;
    /** Shell patterns of programs that may be executed (NULL terminated). */
    const char **exec_allow;
    /** Shell patterns of other paths that may be written (NULL terminated). */
    const char **write_allow;
    /** Text that must never appear on a command line (may be @c NULL). */
    const char *secret;
    /** The run's own user ID. */
    unsigned int uid;
    /** The run's own group ID. */
    unsigned int gid;
} tsapi_trace_expect;

/**
 * Check one strace output against the expectations.
 *
 * @param[in]     text      strace -f output.
 * @param[in]     expect    Expectations.
 * @param[in,out] report    Report the findings are added to.
 *
 * @return Status code.
 */
extern te_errno tsapi_trace_check(const char *text,
                                  const tsapi_trace_expect *expect,
                                  tapi_cybersec_report *report);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_TRACE_H__ */
