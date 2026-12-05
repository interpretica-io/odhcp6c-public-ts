/** @file
 * @brief odhcp6c-ts: bring the odhcp6c DUT up on a Test Agent
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_LGR_USER "tsapi_odhcp6c"

#include "te_config.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include "te_defs.h"
#include "te_string.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_job.h"
#include "tapi_devtool_run.h"
#include "te_sleep.h"

#include "tsapi_odhcp6c.h"

#define BUILD_TIMEOUT_MS 900000

/** Prefix directory of a variant. */
static const char *
variant_dir(tsapi_odhcp6c_variant v)
{
    return v == TSAPI_ODHCP6C_FIXES ? "master-fixes" : "master-asan";
}

te_errno
tsapi_odhcp6c_build(tsapi_ctx *ctx, tsapi_odhcp6c_variant variant)
{
    te_string     script = TE_STRING_INIT;
    te_string     bin = TE_STRING_INIT;
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    const char   *argv[4];
    te_errno      rc;

    tsapi_path(&bin, "%s/build-dut/dut-prefix/%s/sbin/odhcp6c", ctx->top.ptr,
               variant_dir(variant));
    if (tsapi_exists(ctx, bin.ptr))
        goto out;

    tsapi_path(&script, "%s/scripts/build-dut.sh", ctx->top.ptr);
    argv[0] = "bash";
    argv[1] = script.ptr;
    argv[2] = variant == TSAPI_ODHCP6C_FIXES ? "master-fixes" : "master-asan";
    argv[3] = NULL;
    rc = tsapi_run(ctx, "build-dut", argv, NULL, NULL, BUILD_TIMEOUT_MS, &res);
    if (rc == 0 && !(res.exited && res.status == 0)) {
        ERROR("build-dut.sh failed:\n%s", te_string_value(&res.err));
        rc = TE_RC(TE_TAPI, TE_ESHCMD);
    }
    tsapi_run_res_free(&res);
    if (rc != 0) {
        te_string_free(&script);
        te_string_free(&bin);
        return rc;
    }
out:
    te_string_free(&script);
    te_string_free(&bin);
    return 0;
}

/*
 * The two veth ends must live in *different* network namespaces: on this
 * kernel a link-scoped multicast (odhcp6c's SOLICIT to ff02::1:2) sent out one
 * veth end is not delivered to a socket joined on the peer end when both ends
 * share a namespace -- it does not even egress the sending interface (see
 * scripts/abuse/mctest.sh and docs/decisions.md D8). So the client stays in the
 * agent's namespace on odh-c and the rogue server runs in namespace "srv6" on
 * odh-s. The Configurator cannot model a veth end that moves into a foreign
 * namespace, so the link is provisioned with a small idempotent script
 * (provisioning carve-out, like tsapi_chmod); it is torn down in the epilogue.
 */
#define TSAPI_ODHCP6C_NS "srv6"

/** The link provisioning script: "<path> up|down <client-if> <server-if>". */
static const char tsapi_odhcp6c_link_sh[] =
    "#!/bin/sh\n"
    "set -e\n"
    "PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH\n"
    "act=\"$1\"; c=\"$2\"; s=\"$3\"; ns=" TSAPI_ODHCP6C_NS "\n"
    "ip netns del \"$ns\" 2>/dev/null || true\n"
    "ip link del \"$c\" 2>/dev/null || true\n"
    "if [ \"$act\" = down ]; then exit 0; fi\n"
    "ip netns add \"$ns\"\n"
    "ip link add \"$c\" type veth peer name \"$s\"\n"
    "ip link set \"$s\" netns \"$ns\"\n"
    "sysctl -qw \"net.ipv6.conf.$c.accept_dad=0\"\n"
    "ip link set \"$c\" up\n"
    "ip -6 addr add fe80::2/64 dev \"$c\" nodad\n"
    "ip netns exec \"$ns\" sysctl -qw \"net.ipv6.conf.$s.accept_dad=0\"\n"
    "ip netns exec \"$ns\" sysctl -qw \"net.ipv6.conf.$s.forwarding=1\"\n"
    "ip netns exec \"$ns\" ip link set lo up\n"
    "ip netns exec \"$ns\" ip link set \"$s\" up\n"
    "ip netns exec \"$ns\" ip -6 addr add fe80::1/64 dev \"$s\" nodad\n"
    "ip netns exec \"$ns\" ip -6 addr add 2001:db8:1::1/64 dev \"$s\" nodad\n"
    "exit 0\n";

/** Write the provisioning script to the agent and run one action on it. */
static te_errno
link_script(tsapi_ctx *ctx, const char *action)
{
    te_string     path = TE_STRING_INIT;
    tsapi_run_res res = TSAPI_RUN_RES_INIT;
    te_errno      rc;

    tsapi_path(&path, "%s/build-dut/netns-link.sh", ctx->top.ptr);
    if ((rc = tsapi_write(ctx, path.ptr, tsapi_odhcp6c_link_sh)) != 0)
        goto out;
    (void)tsapi_chmod(ctx, path.ptr, 0755);
    {
        const char *argv[] = { "bash", path.ptr, action,
                               TSAPI_ODHCP6C_CLIENT_IF,
                               TSAPI_ODHCP6C_SERVER_IF, NULL };

        rc = tsapi_run(ctx, "netns-link", argv, NULL, NULL, 30000, &res);
        if (rc == 0 && !(res.exited && res.status == 0)) {
            ERROR("netns-link.sh %s failed:\n%s", action,
                  te_string_value(&res.err));
            rc = TE_RC(TE_TAPI, TE_ESHCMD);
        }
    }
    tsapi_run_res_free(&res);
out:
    te_string_free(&path);
    return rc;
}

te_errno
tsapi_odhcp6c_link_up(tsapi_ctx *ctx)
{
    return link_script(ctx, "up");
}

te_errno
tsapi_odhcp6c_link_down(tsapi_ctx *ctx)
{
    return link_script(ctx, "down");
}

te_errno
tsapi_odhcp6c_start(tsapi_ctx *ctx, tsapi_odhcp6c_variant variant,
                    const char *scenario, tsapi_odhcp6c *dut)
{
    te_string   bin = TE_STRING_INIT;
    te_string   rogue = TE_STRING_INIT;
    te_string   ld = TE_STRING_INIT;
    te_string   script = TE_STRING_INIT;
    te_string   scriptbody = TE_STRING_INIT;
    const char *odh_env[4];
    te_errno    rc;

    dut->ctx = ctx;
    dut->odhcp6c = (tapi_devtool_run)TAPI_DEVTOOL_RUN_INIT;
    dut->rogue = (tapi_devtool_run)TAPI_DEVTOOL_RUN_INIT;

    tsapi_path(&dut->deps_lib, "%s/build-dut/deps/lib", ctx->top.ptr);
    if ((rc = tsapi_wd_create(ctx, &dut->workdir)) != 0)
        goto out;

    /* a state-script that records what odhcp6c learned from each event */
    tsapi_path(&dut->scriptenv, "%s/env.log", dut->workdir.ptr);
    tsapi_path(&script, "%s/script.sh", dut->workdir.ptr);
    te_string_append(&scriptbody,
        "#!/bin/sh\n"
        "{ echo \"=== action=$2 iface=$1 ===\"; "
        "env | grep -E '^(ADDRESSES|PREFIXES|RDNSS|DOMAINS|AFTR|MAPE|MAPT|"
        "LW4O6|SERVER|SNTP|SIP|NTP|CAPTIVE|PASSTHRU)' | sort; } >> %s\n",
        dut->scriptenv.ptr);
    if ((rc = tsapi_write(ctx, script.ptr, scriptbody.ptr)) != 0)
        goto out;
    (void)tsapi_chmod(ctx, script.ptr, 0755);

    /*
     * The rogue DHCPv6 server on the server side, in namespace srv6 (see
     * link_up). "env" runs it there with a known PATH so "ip" resolves, with no
     * shell; its stdout (the observation lines) still flows back to dut->rogue.
     */
    tsapi_path(&rogue, "%s/build-dut/rogue-dhcpv6", ctx->top.ptr);
    {
        const char *rargv[] = { "env", "PATH=/usr/sbin:/sbin:/usr/bin:/bin",
                                "ip", "netns", "exec", TSAPI_ODHCP6C_NS,
                                rogue.ptr, TSAPI_ODHCP6C_SERVER_IF,
                                scenario, NULL };

        if ((rc = tsapi_start(ctx, "rogue-dhcpv6", rargv, &dut->rogue)) != 0)
            goto out;
    }
    te_motivated_sleep(1, "let the rogue server bind 547 and join the group");

    /* odhcp6c on the client side, stderr captured, sanitizers set not to
     * abort so their reports can be read. Request a PD (-P 0) and an address
     * (default), run in the foreground (-e logs to stderr). */
    tsapi_path(&bin, "%s/build-dut/dut-prefix/%s/sbin/odhcp6c",
               ctx->top.ptr, variant_dir(variant));
    te_string_append(&ld, "LD_LIBRARY_PATH=%s", dut->deps_lib.ptr);
    odh_env[0] = ld.ptr;
    odh_env[1] = "ASAN_OPTIONS=abort_on_error=0:detect_leaks=0:halt_on_error=0";
    odh_env[2] = "UBSAN_OPTIONS=halt_on_error=0:print_stacktrace=1";
    odh_env[3] = NULL;
    {
        const char *argv[] = { bin.ptr, "-e", "-l", "7", "-N", "try",
                               "-P", "0", "-t", "3", "-s", script.ptr,
                               TSAPI_ODHCP6C_CLIENT_IF, NULL };

        if ((rc = tsapi_start_env(ctx, "odhcp6c", argv, odh_env,
                                  &dut->odhcp6c)) != 0)
            goto out;
    }
    /*
     * odhcp6c calls its state script for "bound"/"informed" only after a fixed
     * script_sync_delay (10 s, no CLI override): script_call() forks a child
     * that sleep()s that long before dumping the environment, so it can report
     * the DHCP lease and a router advertisement together. Wait past it so the
     * lease shows up in the dump; the SOLICIT/REQUEST the safety tests observe
     * has long since happened by then.
     */
    te_motivated_sleep(13, "let odhcp6c bind and fire the delayed state script");
    dut->started = true;

out:
    te_string_free(&bin);
    te_string_free(&rogue);
    te_string_free(&ld);
    te_string_free(&script);
    te_string_free(&scriptbody);
    return rc;
}

bool
tsapi_odhcp6c_alive(tsapi_odhcp6c *dut)
{
    te_errno rc = tapi_devtool_run_wait(&dut->odhcp6c, 0);

    /* still running: wait returns EINPROGRESS */
    return TE_RC_GET_ERROR(rc) == TE_EINPROGRESS;
}

void
tsapi_odhcp6c_stderr(tsapi_odhcp6c *dut, te_string *err)
{
    te_string_append(err, "%s", te_string_value(&dut->odhcp6c.err));
}

void
tsapi_odhcp6c_rogue_out(tsapi_odhcp6c *dut, te_string *out)
{
    te_string_append(out, "%s", te_string_value(&dut->rogue.out));
}

bool
tsapi_odhcp6c_saw_rejected_rerequest(tsapi_odhcp6c *dut)
{
    const char *o = te_string_value(&dut->rogue.out);

    return o != NULL &&
           strstr(o, "observed=rejected-prefix-rerequested") != NULL;
}

bool
tsapi_odhcp6c_saw_iana_leak(tsapi_odhcp6c *dut)
{
    const char *o = te_string_value(&dut->rogue.out);

    return o != NULL &&
           strstr(o, "observed=iana-solicit-nonempty") != NULL;
}

bool
tsapi_odhcp6c_sanitizer_fired(tsapi_odhcp6c *dut)
{
    const char *e = te_string_value(&dut->odhcp6c.err);

    if (e == NULL)
        return false;
    return strstr(e, "AddressSanitizer") != NULL ||
           strstr(e, "runtime error") != NULL ||
           strstr(e, "UndefinedBehaviorSanitizer") != NULL ||
           strstr(e, "SUMMARY:") != NULL ||
           strstr(e, "buffer-overflow") != NULL ||
           strstr(e, "SEGV") != NULL;
}

void
tsapi_odhcp6c_stop(tsapi_odhcp6c *dut)
{
    if (dut->odhcp6c.job != NULL)
        (void)tapi_job_killpg(dut->odhcp6c.job, SIGKILL);
    if (dut->rogue.job != NULL)
        (void)tapi_job_killpg(dut->rogue.job, SIGKILL);
    (void)tapi_devtool_run_fini(&dut->odhcp6c);
    (void)tapi_devtool_run_fini(&dut->rogue);
    if (dut->workdir.len > 0)
        tsapi_tree_remove(dut->ctx, dut->workdir.ptr);
    te_string_free(&dut->workdir);
    te_string_free(&dut->deps_lib);
    te_string_free(&dut->scriptenv);
}
