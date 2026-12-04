/** @file
 * @brief Test suite prologue
 *
 * Resolves the IUT agent, builds the odhcp6c DUT (and the rogue DHCPv6 server
 * that drives it) for the active mode, and brings up the isolated veth link
 * the tests run on.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "prologue"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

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

    TEST_START;
    tsapi_evo_analysis_hint("Suite prologue: build odhcp6c and the rogue "
                            "server, and bring up the test link.");

    TEST_STEP("Resolve the IUT agent");
    if (tsapi_ctx_open(&ctx, "pco_prologue") != 0)
        TEST_VERDICT("required role IUT has no running agent");
    TEST_ARTIFACT("odhcp6c variant: %s",
                  variant == TSAPI_ODHCP6C_FIXES ? "master+fixes" : "master");

    TEST_STEP("Build the DUT and the rogue server");
    if (tsapi_odhcp6c_build(&ctx, variant) != 0)
        TEST_VERDICT("odhcp6c build failed on the IUT agent");

    TEST_STEP("Bring up the isolated veth link");
    CHECK_RC(tsapi_odhcp6c_link_up(&ctx));

    TEST_SUCCESS;

cleanup:
    tsapi_ctx_close(&ctx);
    TEST_END;
}
