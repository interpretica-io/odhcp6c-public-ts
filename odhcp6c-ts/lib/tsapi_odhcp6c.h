/** @file
 * @brief odhcp6c-ts: bring the odhcp6c DUT up on a Test Agent
 *
 * Builds the DUT (upstream odhcp6c master, optionally sanitized or patched),
 * sets up an isolated veth link through the Configurator, runs odhcp6c on the
 * client side with a state-script that records what it learned, and runs the
 * rogue DHCPv6 server (test equipment) on the server side with a chosen
 * scenario. All as tapi_job processes on the agent, never through a shell.
 * odhcp6c's stderr is captured so a sanitizer report can be read back, and the
 * rogue server's stdout is captured so the test can read its observations.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#ifndef __TSAPI_ODHCP6C_H__
#define __TSAPI_ODHCP6C_H__

#include "te_errno.h"
#include "te_string.h"
#include "tapi_devtool_run.h"
#include "tsapi_agent.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Client side of the test link: odhcp6c (the DUT) runs here. */
#define TSAPI_ODHCP6C_CLIENT_IF "odh-c"
/** Server side of the test link: the rogue DHCPv6 server runs here. */
#define TSAPI_ODHCP6C_SERVER_IF "odh-s"

/** Which build of odhcp6c the DUT is. */
typedef enum tsapi_odhcp6c_variant {
    TSAPI_ODHCP6C_ASAN = 0,  /**< master, AddressSanitizer+UBSan */
    TSAPI_ODHCP6C_FIXES,     /**< master + dut/master-fixes/patches, sanitized */
} tsapi_odhcp6c_variant;

/** A running odhcp6c DUT and the rogue server driving it. */
typedef struct tsapi_odhcp6c {
    tsapi_ctx        *ctx;
    tapi_devtool_run  odhcp6c;   /**< the client under test (odh-c) */
    tapi_devtool_run  rogue;     /**< the hostile server (odh-s) */
    te_string         workdir;   /**< script and run files on the agent */
    te_string         deps_lib;  /**< dependency library path */
    te_string         scriptenv; /**< path the state-script dumps env into */
    bool              started;
} tsapi_odhcp6c;

/** Static initializer. */
#define TSAPI_ODHCP6C_INIT { .workdir = TE_STRING_INIT, \
    .deps_lib = TE_STRING_INIT, .scriptenv = TE_STRING_INIT }

/**
 * Build the DUT and the rogue server on the agent (idempotent).
 *
 * @param ctx           Agent context.
 * @param variant       Which build to produce and use.
 *
 * @return Status code.
 */
extern te_errno tsapi_odhcp6c_build(tsapi_ctx *ctx,
                                    tsapi_odhcp6c_variant variant);

/**
 * Create and address the isolated veth link: the client end (odh-c) in the
 * agent's namespace, the server end (odh-s) in namespace "srv6". The two ends
 * must be in different namespaces or the client's multicast SOLICIT is not
 * delivered (see the source and docs/decisions.md D8). Idempotent. Torn down
 * by tsapi_odhcp6c_link_down() in the epilogue.
 *
 * @param ctx           Agent context.
 *
 * @return Status code.
 */
extern te_errno tsapi_odhcp6c_link_up(tsapi_ctx *ctx);

/**
 * Tear down the veth link and the "srv6" namespace created by
 * tsapi_odhcp6c_link_up(). Idempotent.
 *
 * @param ctx           Agent context.
 *
 * @return Status code.
 */
extern te_errno tsapi_odhcp6c_link_down(tsapi_ctx *ctx);

/**
 * Start the rogue DHCPv6 server (of @p scenario) on the server side, then
 * odhcp6c (of @p variant) on the client side.
 *
 * @param[in]  ctx      Agent context.
 * @param[in]  variant  Build to run.
 * @param[in]  scenario Rogue-server scenario (e.g. "pd_status_install").
 * @param[out] dut      Handle, #TSAPI_ODHCP6C_INIT initialized.
 *
 * @return Status code.
 */
extern te_errno tsapi_odhcp6c_start(tsapi_ctx *ctx,
                                    tsapi_odhcp6c_variant variant,
                                    const char *scenario, tsapi_odhcp6c *dut);

/**
 * Is odhcp6c still running?
 *
 * @param dut           Handle.
 *
 * @return @c true if the odhcp6c process is alive.
 */
extern bool tsapi_odhcp6c_alive(tsapi_odhcp6c *dut);

/**
 * Read odhcp6c's captured stderr (for sanitizer reports).
 *
 * @param[in]  dut      Handle.
 * @param[out] err      String to append the stderr to.
 */
extern void tsapi_odhcp6c_stderr(tsapi_odhcp6c *dut, te_string *err);

/**
 * Read the rogue server's captured stdout (its observation lines).
 *
 * @param[in]  dut      Handle.
 * @param[out] out      String to append the stdout to.
 */
extern void tsapi_odhcp6c_rogue_out(tsapi_odhcp6c *dut, te_string *out);

/**
 * Did the rogue server observe odhcp6c re-requesting the prefix the server
 * rejected (the F-PD-STATUS finding)?
 *
 * @param dut           Handle.
 *
 * @return @c true if the rogue logged "observed=rejected-prefix-rerequested".
 */
extern bool tsapi_odhcp6c_saw_rejected_rerequest(tsapi_odhcp6c *dut);

/**
 * Did the rogue server observe odhcp6c emit a non-empty IA_NA in a SOLICIT
 * while it holds no address (the F3 uninitialised-stack disclosure)?
 *
 * @param dut           Handle.
 *
 * @return @c true if the rogue logged "observed=iana-solicit-nonempty".
 */
extern bool tsapi_odhcp6c_saw_iana_leak(tsapi_odhcp6c *dut);

/**
 * Does odhcp6c's stderr contain a sanitizer report (ASan/UBSan)?
 *
 * @param dut           Handle.
 *
 * @return @c true if a sanitizer diagnostic was captured.
 */
extern bool tsapi_odhcp6c_sanitizer_fired(tsapi_odhcp6c *dut);

/**
 * Stop odhcp6c and the rogue server and release the handle.
 *
 * @param dut           Handle.
 */
extern void tsapi_odhcp6c_stop(tsapi_odhcp6c *dut);

#ifdef __cplusplus
}
#endif
#endif /* __TSAPI_ODHCP6C_H__ */
