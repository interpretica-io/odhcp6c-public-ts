/** @file
 * @brief odhcp6c-ts: the IUT agent as the tests use it
 *
 * Everything a test does on the agent goes through TE: the agent is
 * resolved by role, files are written and read with tapi_file and RPC,
 * modes come from tapi_fs, and programs are started with
 * tapi_devtool_run (a program and its arguments, never a shell command
 * line).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_AGENT_H__
#define __TSAPI_AGENT_H__

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "te_vector.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_devtool_run.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Role of the agent the DUT is on. */
#define TSAPI_ROLE_IUT "IUT"

/** Default timeout of one program run, ms. */
#define TSAPI_RUN_TIMEOUT_MS 60000

/** The IUT agent and what a test needs to act on it. */
typedef struct tsapi_ctx {
    /** Agent name. */
    te_string ta;
    /** RPC server on the agent. */
    rcf_rpc_server *rpcs;
    /** Job factory bound to @a rpcs. */
    tapi_job_factory_t *factory;
    /** The suite tree as the agent sees it. */
    te_string top;
    /** Where the DUT is built on the agent (@a top/build-dut). */
    te_string dut;
    /** UID the jobs run with. */
    unsigned int uid;
    /** GID the jobs run with. */
    unsigned int gid;
} tsapi_ctx;

/** Static initializer for #tsapi_ctx. */
#define TSAPI_CTX_INIT \
    { .ta = TE_STRING_INIT, .top = TE_STRING_INIT, .dut = TE_STRING_INIT }

/**
 * Resolve an agent role: @c TE_ODHCP6C_TA_<role> names it, and it must be
 * running. Tests never name an agent.
 *
 * @param[in]  role     Role, e.g. #TSAPI_ROLE_IUT.
 * @param[out] ta       Agent name.
 *
 * @return Status code; @c TE_ENOENT when the role has no running agent.
 */
extern te_errno tsapi_role_agent(const char *role, te_string *ta);

/**
 * Open the IUT agent: an RPC server, a job factory on it, the suite
 * directory on the agent (@c TE_ODHCP6C_AGENT_DIR, else @c TS_TOPDIR), and
 * the IDs the jobs run with.
 *
 * @param[out] ctx      Context, initialized with #TSAPI_CTX_INIT.
 * @param[in]  pco      RPC server name.
 *
 * @return Status code.
 */
extern te_errno tsapi_ctx_open(tsapi_ctx *ctx, const char *pco);

/**
 * Release what tsapi_ctx_open() created.
 *
 * @param ctx           Context.
 */
extern void tsapi_ctx_close(tsapi_ctx *ctx);

/**
 * Create a fresh working directory on the agent.
 *
 * @param[in]  ctx      Context.
 * @param[out] wd       Its path.
 *
 * @return Status code.
 */
extern te_errno tsapi_wd_create(tsapi_ctx *ctx, te_string *wd);

/**
 * Remove a directory tree on the agent (opendir/readdir/unlink/rmdir
 * over RPC). Only paths under the temporary directory are removed.
 *
 * @param ctx           Context.
 * @param path          Directory.
 */
extern void tsapi_tree_remove(tsapi_ctx *ctx, const char *path);

/**
 * Get the mode (type and permission bits) of a path on the agent,
 * without following a symbolic link.
 *
 * @param[in]  ctx      Context.
 * @param[in]  path     Path.
 * @param[out] mode     Mode.
 *
 * @return Status code; @c TE_ENOENT when there is no such path.
 */
extern te_errno tsapi_mode(tsapi_ctx *ctx, const char *path, uint32_t *mode);

/**
 * Set the permission bits of a path on the agent.
 *
 * @param ctx           Context.
 * @param path          Path.
 * @param mode          Permission bits, e.g. @c 0644.
 *
 * @return Status code.
 */
extern te_errno tsapi_chmod(tsapi_ctx *ctx, const char *path,
                            unsigned int mode);

/**
 * Check whether a path exists on the agent.
 *
 * @param ctx           Context.
 * @param path          Path.
 *
 * @return @c true if it does.
 */
extern bool tsapi_exists(tsapi_ctx *ctx, const char *path);

/**
 * Find the first of several candidate paths that exists on the agent.
 *
 * @param ctx           Context.
 * @param candidates    @c NULL terminated list.
 *
 * @return The path, or @c NULL.
 */
extern const char *tsapi_which(tsapi_ctx *ctx, const char **candidates);

/** What a program run produced. */
typedef struct tsapi_run_res {
    /** It exited (rather than being killed or timing out). */
    bool exited;
    /** Exit status, valid if @a exited. */
    int status;
    /** It was still running at the timeout and was killed. */
    bool timed_out;
    /** Standard output. */
    te_string out;
    /** Standard error. */
    te_string err;
} tsapi_run_res;

/** Static initializer for #tsapi_run_res. */
#define TSAPI_RUN_RES_INIT { .out = TE_STRING_INIT, .err = TE_STRING_INIT }

/**
 * Release the strings of a result.
 *
 * @param res           Result.
 */
extern void tsapi_run_res_free(tsapi_run_res *res);

/**
 * Run a program on the agent with tapi_devtool_run and wait for it.
 *
 * @param[in]  ctx          Context.
 * @param[in]  name         Name for the log.
 * @param[in]  argv         Program (argv[0], a path or a name) and its
 *                          arguments, @c NULL terminated.
 * @param[in]  env          @c NULL terminated environment, or @c NULL to
 *                          run with the agent's.
 * @param[in]  workdir      Working directory (may be @c NULL).
 * @param[in]  timeout_ms   Timeout; a program still running is killed.
 * @param[out] res          Result.
 *
 * @return Status code; a program that ran and failed is not an error.
 */
extern te_errno tsapi_run(tsapi_ctx *ctx, const char *name,
                          const char **argv, const char **env,
                          const char *workdir, int timeout_ms,
                          tsapi_run_res *res);

/**
 * Start a program on the agent and leave it running.
 *
 * @param[in]  ctx      Context.
 * @param[in]  name     Name for the log.
 * @param[in]  argv     Program and arguments, @c NULL terminated.
 * @param[out] run      Run handle, #TAPI_DEVTOOL_RUN_INIT initialized;
 *                      stop it with tapi_devtool_run_kill() and release
 *                      it with tapi_devtool_run_fini().
 *
 * @return Status code.
 */
extern te_errno tsapi_start(tsapi_ctx *ctx, const char *name,
                            const char **argv, tapi_devtool_run *run);

/**
 * Start a long-running program on the agent with an environment.
 *
 * @param[in]  ctx      Agent context.
 * @param[in]  name     Name for the log.
 * @param[in]  argv     Program and arguments, @c NULL terminated.
 * @param[in]  env      @c NULL terminated environment, or @c NULL.
 * @param[out] run      Run handle, #TAPI_DEVTOOL_RUN_INIT initialized.
 *
 * @return Status code.
 */
extern te_errno tsapi_start_env(tsapi_ctx *ctx, const char *name,
                                const char **argv, const char **env,
                                tapi_devtool_run *run);

/**
 * Read a text file of the agent.
 *
 * @param[in]  ctx      Context.
 * @param[in]  path     Path.
 * @param[out] dest     String to append the contents to.
 *
 * @return Status code.
 */
extern te_errno tsapi_read(tsapi_ctx *ctx, const char *path, te_string *dest);

/**
 * Write a text file on the agent (created or truncated).
 *
 * @param ctx           Context.
 * @param path          Path.
 * @param text          Contents.
 *
 * @return Status code.
 */
extern te_errno tsapi_write(tsapi_ctx *ctx, const char *path,
                            const char *text);

/**
 * Copy a file on the agent and set its mode.
 *
 * @param ctx           Context.
 * @param src           Source.
 * @param dst           Destination.
 * @param mode          Permission bits of the copy.
 *
 * @return Status code.
 */
extern te_errno tsapi_install(tsapi_ctx *ctx, const char *src,
                              const char *dst, unsigned int mode);

/**
 * Create a directory on the agent with its parents, and set its mode.
 *
 * @param ctx           Context.
 * @param path          Directory.
 * @param mode          Permission bits.
 *
 * @return Status code.
 */
extern te_errno tsapi_mkdir(tsapi_ctx *ctx, const char *path,
                            unsigned int mode);

/**
 * Join path components, like te_string_append(dest, "%s/%s", ...).
 *
 * @param dest          String to reset and fill.
 * @param fmt           Format.
 *
 * @return @p dest->ptr.
 */
extern const char *tsapi_path(te_string *dest, const char *fmt, ...)
    TE_LIKE_PRINTF(2, 3);

/**
 * Check whether an issue list has an issue of a check.
 *
 * @param issues    Issue list.
 * @param check     Check identifier, e.g. @c "fs.world-writable".
 * @param subject   Subject to match, or @c NULL for any.
 *
 * @return @c true if it has.
 */
extern bool tsapi_issues_has(const tapi_kernel_issues *issues,
                             const char *check, const char *subject);

/**
 * Log every issue as an artifact and build the verdict.
 *
 * @param issues    Issue list.
 * @param verdict   String to append the verdict to.
 *
 * @return @c true if the test must fail.
 */
extern bool tsapi_issues_verdict(const tapi_kernel_issues *issues,
                                 te_string *verdict);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_AGENT_H__ */
