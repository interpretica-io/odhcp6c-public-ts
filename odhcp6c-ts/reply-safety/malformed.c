/** @file
 * @brief odhcp6c must parse hostile DHCPv6 replies without a sanitizer fault
 *
 * A hostile DHCPv6 server answers the client under test with a reply mutated
 * per the @p scenario: an over-long status message, a DNS-server option of a
 * non-16-multiple length, a DNS-search name with a bad compression pointer, a
 * truncated IA Address, a one-byte captive-portal URI, two hundred RDNSS
 * entries, a truncated Prefix-Exclude. odhcp6c must stay up and parse every
 * one of them with no AddressSanitizer or UBSan diagnostic.
 *
 * This group also catches the zero-length-VLA undefined behaviour in
 * dhcpv6_send() (ia_na_array[0] on a SOLICIT with no stored address), which
 * -fsanitize=undefined reports on every exchange: on the sanitized master
 * build every iteration is a known FAILED, and the fix makes them pass.
 *
 * @param scenario  Which mutation the rogue server injects.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "reply-safety/malformed"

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
    const char           *scenario;
    const char           *mode = getenv("TE_ODHCP6C_VARIANT");
    tsapi_odhcp6c_variant  variant = (mode != NULL && strcmp(mode, "fixes") == 0)
                                     ? TSAPI_ODHCP6C_FIXES : TSAPI_ODHCP6C_ASAN;
    tsapi_ctx             ctx = TSAPI_CTX_INIT;
    tsapi_odhcp6c         dut = TSAPI_ODHCP6C_INIT;
    te_string             serr = TE_STRING_INIT;
    bool                  alive;
    bool                  sanitizer;

    TEST_START;
    TEST_GET_STRING_PARAM(scenario);

    tsapi_evo_analysis_hint("reply-safety/malformed: odhcp6c must parse a "
                            "hostile DHCPv6 reply with no crash and no "
                            "sanitizer diagnostic.");

    TEST_STEP("Open the IUT agent and build odhcp6c (%s)",
              variant == TSAPI_ODHCP6C_FIXES ? "fixes" : "master");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcp6c"));
    CHECK_RC(tsapi_odhcp6c_build(&ctx, variant));

    TEST_STEP("Bring up the isolated veth link (idempotent; prologue did it)");
    CHECK_RC(tsapi_odhcp6c_link_up(&ctx));

    TEST_STEP("Run odhcp6c against the '%s' hostile reply", scenario);
    CHECK_RC(tsapi_odhcp6c_start(&ctx, variant, scenario, &dut));

    TEST_STEP("Check odhcp6c survived with no sanitizer diagnostic");
    alive = tsapi_odhcp6c_alive(&dut);
    sanitizer = tsapi_odhcp6c_sanitizer_fired(&dut);
    tsapi_odhcp6c_stderr(&dut, &serr);

    RING("alive=%d sanitizer=%d", alive, sanitizer);
    if (sanitizer)
        TEST_ARTIFACT("odhcp6c sanitizer:\n%.600s", te_string_value(&serr));

    TEST_STEP("Verdict");
    if (!alive)
        TEST_VERDICT("odhcp6c crashed on the '%s' reply", scenario);
    if (sanitizer)
        TEST_VERDICT("odhcp6c hit a sanitizer fault on the '%s' reply",
                     scenario);

    TEST_SUCCESS;

cleanup:
    tsapi_odhcp6c_stop(&dut);
    tsapi_ctx_close(&ctx);
    te_string_free(&serr);
    TEST_END;
}
