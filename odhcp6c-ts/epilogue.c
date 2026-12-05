/** @file
 * @brief Test suite epilogue
 *
 * Tears down the veth link and the "srv6" namespace the prologue created (they
 * are provisioned outside the Configurator, so they are not rolled back
 * automatically; see tsapi_odhcp6c_link_up).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "epilogue"

#include "te_config.h"

#include "tapi_test.h"
#include "tsapi_agent.h"
#include "tsapi_odhcp6c.h"

int
main(int argc, char **argv)
{
    tsapi_ctx ctx = TSAPI_CTX_INIT;

    TEST_START;
    TEST_STEP("Tear down the test link and its namespace");
    if (tsapi_ctx_open(&ctx, "pco_epilogue") == 0)
        (void)tsapi_odhcp6c_link_down(&ctx);

    TEST_SUCCESS;
cleanup:
    tsapi_ctx_close(&ctx);
    TEST_END;
}
