/** @file
 * @brief odhcp6c-ts: the IUT agent as the tests use it
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_LGR_USER "tsapi_agent"

#include "te_config.h"

#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "rcf_rpc.h"
#include "tapi_rpc_unistd.h"
#include "tapi_rpc_dirent.h"
#include "tapi_file.h"
#include "tapi_job_opt.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_fs.h"
#include "tapi_test_log.h"

#include "tsapi_agent.h"

/** Temporary directories this suite creates, and may remove. */
#define TSAPI_WD_PREFIX "/tmp/odhcp6c-ts."

te_errno
tsapi_role_agent(const char *role, te_string *ta)
{
    te_string   var = TE_STRING_INIT;
    char        list[4096] = { 0 };
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    te_string_append(&var, "TE_ODHCP6C_TA_%s", role);
    name = getenv(var.ptr);
    te_string_free(&var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: TE_ODHCP6C_TA_%s is not set", role, role);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }

    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;

    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_string_append(ta, "%s", name);
            return 0;
        }
    }

    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

/** Read a numeric field ("Uid:", "Gid:") of /proc/<pid>/status. */
static unsigned int
status_field(const char *status, const char *field)
{
    const char *p = strstr(status, field);

    return p == NULL ? 0 : (unsigned int)strtoul(p + strlen(field), NULL, 10);
}

te_errno
tsapi_ctx_open(tsapi_ctx *ctx, const char *pco)
{
    const char *top = getenv("TE_ODHCP6C_AGENT_DIR");
    te_string   path = TE_STRING_INIT;
    te_string   status = TE_STRING_INIT;
    te_errno    rc;

    if (top == NULL || *top == '\0')
        top = getenv("TS_TOPDIR");
    if (top == NULL)
        return TE_RC(TE_TAPI, TE_ENOENT);

    rc = tsapi_role_agent(TSAPI_ROLE_IUT, &ctx->ta);
    if (rc != 0)
        return rc;

    rc = rcf_rpc_server_create(ctx->ta.ptr, pco, &ctx->rpcs);
    if (rc != 0)
        return rc;
    rc = tapi_job_factory_rpc_create(ctx->rpcs, &ctx->factory);
    if (rc != 0)
        return rc;

    te_string_append(&ctx->top, "%s", top);
    te_string_append(&ctx->dut, "%s/build-dut", top);

    /* The IDs every job of this RPC server runs with. */
    te_string_append(&path, "/proc/%d/status", (int)rpc_getpid(ctx->rpcs));
    rc = tsapi_read(ctx, path.ptr, &status);
    if (rc == 0)
    {
        ctx->uid = status_field(status.ptr, "Uid:");
        ctx->gid = status_field(status.ptr, "Gid:");
    }
    te_string_free(&path);
    te_string_free(&status);
    return rc;
}

void
tsapi_ctx_close(tsapi_ctx *ctx)
{
    if (ctx->factory != NULL)
        tapi_job_factory_destroy(ctx->factory);
    ctx->factory = NULL;
    if (ctx->rpcs != NULL)
        (void)rcf_rpc_server_destroy(ctx->rpcs);
    ctx->rpcs = NULL;
    te_string_free(&ctx->ta);
    te_string_free(&ctx->top);
    te_string_free(&ctx->dut);
}

/** Octal permission bits to the RPC mode flags. */
static rpc_file_mode_flags
mode2rpc(unsigned int mode)
{
    static const struct { unsigned int bit; rpc_file_mode_flags flag; } map[] = {
        { 04000, RPC_S_ISUID }, { 02000, RPC_S_ISGID },
        { 0400, RPC_S_IRUSR }, { 0200, RPC_S_IWUSR }, { 0100, RPC_S_IXUSR },
        { 0040, RPC_S_IRGRP }, { 0020, RPC_S_IWGRP }, { 0010, RPC_S_IXGRP },
        { 0004, RPC_S_IROTH }, { 0002, RPC_S_IWOTH }, { 0001, RPC_S_IXOTH },
    };
    rpc_file_mode_flags flags = 0;
    size_t              i;

    for (i = 0; i < TE_ARRAY_LEN(map); i++)
    {
        if ((mode & map[i].bit) != 0)
            flags |= map[i].flag;
    }
    return flags;
}

te_errno
tsapi_mkdir(tsapi_ctx *ctx, const char *path, unsigned int mode)
{
    int ret;

    if (!tsapi_exists(ctx, path))
    {
        RPC_AWAIT_ERROR(ctx->rpcs);
        ret = rpc_mkdirp(ctx->rpcs, path, mode2rpc(0755));
        if (ret != 0)
            return TE_RC(TE_TAPI, RPC_ERRNO(ctx->rpcs));
    }
    return tsapi_chmod(ctx, path, mode);
}

te_errno
tsapi_wd_create(tsapi_ctx *ctx, te_string *wd)
{
    te_string name = TE_STRING_INIT;
    te_errno  rc;

    tapi_file_make_name(&name);
    te_string_reset(wd);
    te_string_append(wd, TSAPI_WD_PREFIX "%s", name.ptr);
    te_string_free(&name);

    rc = tsapi_mkdir(ctx, wd->ptr, 0755);
    if (rc != 0)
        ERROR("Cannot create %s on %s: %r", wd->ptr, ctx->ta.ptr, rc);
    return rc;
}

static void
tree_remove(tsapi_ctx *ctx, const char *path)
{
    rpc_dir_p   dir;
    rpc_dirent *e;
    te_vec      names = TE_VEC_INIT_AUTOPTR(char *);
    char      **n;

    RPC_AWAIT_ERROR(ctx->rpcs);
    dir = rpc_opendir(ctx->rpcs, path);
    if (dir == RPC_NULL)
        return;

    while (true)
    {
        RPC_AWAIT_ERROR(ctx->rpcs);
        e = rpc_readdir(ctx->rpcs, dir);
        if (e == NULL)
            break;
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            TE_VEC_APPEND_RVALUE(&names, char *, TE_STRDUP(e->d_name));
        free(e->d_name);
        free(e);
    }
    RPC_AWAIT_ERROR(ctx->rpcs);
    (void)rpc_closedir(ctx->rpcs, dir);

    TE_VEC_FOREACH(&names, n)
    {
        te_string child = TE_STRING_INIT;
        uint32_t  mode = 0;

        te_string_append(&child, "%s/%s", path, *n);
        if (tsapi_mode(ctx, child.ptr, &mode) == 0 &&
            TAPI_FS_TYPE(mode) == TAPI_FS_TYPE_DIR)
        {
            tree_remove(ctx, child.ptr);
        }
        else
        {
            RPC_AWAIT_ERROR(ctx->rpcs);
            (void)rpc_unlink(ctx->rpcs, child.ptr);
        }
        te_string_free(&child);
    }
    te_vec_free(&names);

    RPC_AWAIT_ERROR(ctx->rpcs);
    (void)rpc_rmdir(ctx->rpcs, path);
}

void
tsapi_tree_remove(tsapi_ctx *ctx, const char *path)
{
    if (path == NULL || strncmp(path, TSAPI_WD_PREFIX,
                                strlen(TSAPI_WD_PREFIX)) != 0)
    {
        ERROR("Refusing to remove %s: not a odhcp6c-ts work directory",
              path != NULL ? path : "(null)");
        return;
    }
    tree_remove(ctx, path);
}

te_errno
tsapi_mode(tsapi_ctx *ctx, const char *path, uint32_t *mode)
{
    tapi_fs_entry entry = { 0 };
    te_errno      rc;

    rc = tapi_fs_stat(ctx->factory, path, &entry);
    if (rc == 0)
        *mode = entry.mode;
    tapi_fs_entry_free(&entry);
    return rc;
}

te_errno
tsapi_chmod(tsapi_ctx *ctx, const char *path, unsigned int mode)
{
    /*
     * TE exposes no chmod RPC, so the mode of an existing path is set by
     * running chmod(1) on the agent with an argv array (no shell). This is
     * a provisioning helper used by tsapi_install()/tsapi_mkdir(), not test
     * logic, so the "APIs not programs" rule's provisioning carve-out
     * applies (see docs/decisions.md D6).
     */
    char          octal[8];
    const char   *argv[] = { "/bin/chmod", octal, path, NULL };
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    te_errno      rc;

    snprintf(octal, sizeof(octal), "%04o", mode & 07777);
    rc = tsapi_run(ctx, "chmod", argv, NULL, NULL, TSAPI_RUN_TIMEOUT_MS, &res);
    if (rc == 0 && !(res.exited && res.status == 0))
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    tsapi_run_res_free(&res);
    return rc;
}

bool
tsapi_exists(tsapi_ctx *ctx, const char *path)
{
    uint32_t mode;

    return tsapi_mode(ctx, path, &mode) == 0;
}

const char *
tsapi_which(tsapi_ctx *ctx, const char **candidates)
{
    for (; *candidates != NULL; candidates++)
    {
        if (tsapi_exists(ctx, *candidates))
            return *candidates;
    }
    return NULL;
}

void
tsapi_run_res_free(tsapi_run_res *res)
{
    te_string_free(&res->out);
    te_string_free(&res->err);
}

/** Arguments of a program, after argv[0]. */
typedef struct tsapi_argv_opt {
    size_t       n_args;
    const char **args;
} tsapi_argv_opt;

static const tapi_job_opt_bind argv_binds[] = TAPI_JOB_OPT_SET(
    TAPI_JOB_OPT_ARRAY_PTR(tsapi_argv_opt, n_args, args,
        TAPI_JOB_OPT_CONTENT(TAPI_JOB_OPT_STRING, NULL, false))
);

static te_errno
run_init(tsapi_ctx *ctx, const char *name, const char **argv,
         const char **env, const char *workdir, tapi_devtool_run *run)
{
    tsapi_argv_opt opt = { .args = argv + 1 };

    while (opt.args[opt.n_args] != NULL)
        opt.n_args++;

    if (env == NULL)
        return tapi_devtool_run_init(run, ctx->factory, name, argv[0],
                                     argv_binds, &opt, workdir);
    return tapi_devtool_run_init_env(run, ctx->factory, name, argv[0],
                                     argv_binds, &opt, workdir, env);
}

te_errno
tsapi_run(tsapi_ctx *ctx, const char *name, const char **argv,
          const char **env, const char *workdir, int timeout_ms,
          tsapi_run_res *res)
{
    tapi_devtool_run run = TAPI_DEVTOOL_RUN_INIT;
    te_errno         rc;

    res->exited = false;
    res->status = -1;
    res->timed_out = false;
    te_string_reset(&res->out);
    te_string_reset(&res->err);

    rc = run_init(ctx, name, argv, env, workdir, &run);
    if (rc != 0)
        goto out;
    rc = tapi_devtool_run_start(&run);
    if (rc != 0)
        goto out;

    rc = tapi_devtool_run_wait(&run, timeout_ms);
    if (TE_RC_GET_ERROR(rc) == TE_EINPROGRESS)
    {
        res->timed_out = true;
        /* the whole group: a traced program dies with its tracer */
        (void)tapi_job_killpg(run.job, SIGKILL);
        rc = tapi_devtool_run_wait(&run, TSAPI_RUN_TIMEOUT_MS);
    }
    if (rc != 0)
        goto out;

    if (run.completed && run.status.type == TAPI_JOB_STATUS_EXITED)
    {
        res->exited = !res->timed_out;
        res->status = run.status.value;
    }
    te_string_append(&res->out, "%s", te_string_value(&run.out));
    te_string_append(&res->err, "%s", te_string_value(&run.err));

out:
    (void)tapi_devtool_run_fini(&run);
    return rc;
}

te_errno
tsapi_start(tsapi_ctx *ctx, const char *name, const char **argv,
            tapi_devtool_run *run)
{
    te_errno rc;

    rc = run_init(ctx, name, argv, NULL, NULL, run);
    if (rc == 0)
        rc = tapi_devtool_run_start(run);
    return rc;
}

te_errno
tsapi_start_env(tsapi_ctx *ctx, const char *name, const char **argv,
                const char **env, tapi_devtool_run *run)
{
    te_errno rc;

    rc = run_init(ctx, name, argv, env, ctx->top.ptr, run);
    if (rc == 0)
        rc = tapi_devtool_run_start(run);
    return rc;
}

te_errno
tsapi_read(tsapi_ctx *ctx, const char *path, te_string *dest)
{
    char    *buf = NULL;
    te_errno rc;

    rc = tapi_file_read_ta(ctx->ta.ptr, path, &buf);
    if (rc == 0)
        te_string_append(dest, "%s", buf != NULL ? buf : "");
    free(buf);
    return rc;
}

te_errno
tsapi_write(tsapi_ctx *ctx, const char *path, const char *text)
{
    return tapi_file_create_ta(ctx->ta.ptr, path, "%s", text);
}

te_errno
tsapi_install(tsapi_ctx *ctx, const char *src, const char *dst,
              unsigned int mode)
{
    te_errno rc;

    rc = tapi_file_copy_ta(ctx->ta.ptr, src, ctx->ta.ptr, dst);
    if (rc == 0)
        rc = tsapi_chmod(ctx, dst, mode);
    return rc;
}

const char *
tsapi_path(te_string *dest, const char *fmt, ...)
{
    va_list ap;

    te_string_reset(dest);
    va_start(ap, fmt);
    te_string_append_va(dest, fmt, ap);
    va_end(ap);
    return dest->ptr;
}

bool
tsapi_issues_has(const tapi_kernel_issues *issues, const char *check,
                 const char *subject)
{
    const tapi_kernel_issue *it;

    TE_VEC_FOREACH(&issues->items, it)
    {
        if (strcmp(it->check, check) == 0 &&
            (subject == NULL ||
             (it->subject != NULL && strcmp(it->subject, subject) == 0)))
            return true;
    }
    return false;
}

bool
tsapi_issues_verdict(const tapi_kernel_issues *issues, te_string *verdict)
{
    const tapi_kernel_issue *it;

    TE_VEC_FOREACH(&issues->items, it)
    {
        ERROR_ARTIFACT("%s: %s: %s", it->check,
                       it->subject != NULL ? it->subject : "",
                       it->detail != NULL ? it->detail : "");
    }
    return tapi_kernel_issues_verdict(issues, verdict);
}
