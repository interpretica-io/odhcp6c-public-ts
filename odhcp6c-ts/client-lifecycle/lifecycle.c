/** @file
 * @brief odhcp6c acquires an address and a prefix from a well-formed server
 *
 * The functional smoke test of the client: a well-behaved rogue server offers
 * an IA_NA address and an IA_PD prefix; odhcp6c must solicit, request, reach
 * the bound state and report the learned address and prefix to its state
 * script. The test reads the script's environment dump and checks that
 * ADDRESSES and PREFIXES were populated.
 *
 * This is a functional check, not a safety one: it does not assert a clean
 * sanitizer, so it passes on both the master and the fixed build.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "client-lifecycle/lifecycle"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_odhcp6c.h"

int
main(int argc, char **argv)
{
    const char           *mode = getenv("TE_ODHCP6C_VARIANT");
    tsapi_odhcp6c_variant  variant = (mode != NULL && strcmp(mode, "fixes") == 0)
                                     ? TSAPI_ODHCP6C_FIXES : TSAPI_ODHCP6C_ASAN;
    tsapi_ctx             ctx = TSAPI_CTX_INIT;
    tsapi_odhcp6c         dut = TSAPI_ODHCP6C_INIT;
    te_string             env = TE_STRING_INIT;
    const char           *envstr;
    bool                  got_addr;
    bool                  got_prefix;

    TEST_START;

    tsapi_evo_analysis_hint("client-lifecycle/lifecycle: odhcp6c must acquire "
                            "an address and a prefix from a well-formed server "
                            "and report them to its state script.");

    TEST_STEP("Open the IUT agent and build odhcp6c (%s)",
              variant == TSAPI_ODHCP6C_FIXES ? "fixes" : "master");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcp6c"));
    CHECK_RC(tsapi_odhcp6c_build(&ctx, variant));

    TEST_STEP("Bring up the isolated veth link (idempotent; prologue did it)");
    CHECK_RC(tsapi_odhcp6c_link_up(&ctx));

    TEST_STEP("Run odhcp6c against a well-formed server");
    CHECK_RC(tsapi_odhcp6c_start(&ctx, variant, "valid", &dut));
    if (!tsapi_odhcp6c_alive(&dut))
        TEST_VERDICT("odhcp6c exited before it could bind");

    TEST_STEP("Read the state-script environment dump");
    CHECK_RC(tsapi_read(&ctx, dut.scriptenv.ptr, &env));
    envstr = te_string_value(&env);
    RING("state-script env:\n%s", envstr);

    got_addr = strstr(envstr, "ADDRESSES=2001:db8:1::1000") != NULL;
    got_prefix = strstr(envstr, "PREFIXES=2001:db8:aa00::") != NULL;

    TEST_STEP("Verdict");
    if (!got_addr)
        TEST_VERDICT("odhcp6c did not report the offered address");
    if (!got_prefix)
        TEST_VERDICT("odhcp6c did not report the offered prefix");

    TEST_SUCCESS;

cleanup:
    tsapi_odhcp6c_stop(&dut);
    tsapi_ctx_close(&ctx);
    te_string_free(&env);
    TEST_END;
}
