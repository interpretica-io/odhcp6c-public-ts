/** @file
 * @brief odhcp6c must not ship uninitialised stack in an empty IA_NA
 *
 * A client that holds no IA_NA address yet (every SOLICIT) must send an empty
 * IA_NA option: the IA header (IAID + T1 + T2) and no IA Address sub-option.
 * This test runs odhcp6c against a well-formed server and has the rogue server
 * inspect the client's SOLICIT. If the SOLICIT's IA_NA carries any bytes past
 * the 12-byte IA header, odhcp6c leaked uninitialised stack onto the wire
 * (dhcpv6_send sized the option from sizeof(the IA_NA VLA) instead of the
 * address-entry count), observable in-band by the server or any eavesdropper.
 *
 * Finding F-IANA-LEAK (CWE-457 / CWE-200). Present on master-asan, fixed on
 * master-fixes.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "reply-safety/iana_leak"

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
    te_string             rout = TE_STRING_INIT;
    bool                  leak;

    TEST_START;

    tsapi_evo_analysis_hint("reply-safety/iana_leak: a SOLICIT is sent with an "
                            "empty STATE_IA_NA, so its IA_NA body must be just "
                            "the 12-byte IA header; extra bytes are leaked "
                            "uninitialised stack.");

    TEST_STEP("Open the IUT agent and build odhcp6c (%s)",
              variant == TSAPI_ODHCP6C_FIXES ? "fixes" : "master");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcp6c"));
    CHECK_RC(tsapi_odhcp6c_build(&ctx, variant));

    TEST_STEP("Bring up the isolated veth link (idempotent; prologue did it)");
    CHECK_RC(tsapi_odhcp6c_link_up(&ctx));

    TEST_STEP("Run odhcp6c against a well-formed server; inspect its SOLICIT");
    CHECK_RC(tsapi_odhcp6c_start(&ctx, variant, "valid", &dut));

    TEST_STEP("Check the SOLICIT IA_NA the rogue observed");
    leak = tsapi_odhcp6c_saw_iana_leak(&dut);
    tsapi_odhcp6c_rogue_out(&dut, &rout);
    RING("iana_leak=%d", leak);
    if (leak)
        TEST_ARTIFACT("rogue observations:\n%.800s", te_string_value(&rout));

    TEST_STEP("Verdict");
    if (!tsapi_odhcp6c_alive(&dut))
        TEST_VERDICT("odhcp6c exited before it could solicit");
    if (leak)
        TEST_VERDICT("odhcp6c shipped uninitialised stack in an empty IA_NA "
                     "on SOLICIT (CWE-457/200)");

    TEST_SUCCESS;

cleanup:
    tsapi_odhcp6c_stop(&dut);
    tsapi_ctx_close(&ctx);
    te_string_free(&rout);
    TEST_END;
}
