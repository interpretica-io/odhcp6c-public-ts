/** @file
 * @brief odhcp6c installs a prefix the server rejected (RFC 8415 21.13)
 *
 * A hostile DHCPv6 server answers the client's solicitation with an IA_PD
 * whose IA_PREFIX carries both a well-formed prefix and a Status Code option
 * of NoPrefixAvail. RFC 8415 21.13 says the client must not use a prefix the
 * server rejected. odhcp6c's dhcpv6_parse_ia() logs the error but - unlike the
 * symmetric IA_ADDR path - leaves update_state true, so it installs the
 * rejected prefix in STATE_IA_PD and then re-requests it, in its own IA_PD, in
 * the next REQUEST. A spoofing server can use this to push a prefix of its
 * choosing onto the client.
 *
 * The test runs odhcp6c on the client veth and the rogue server (scenario
 * pd_status_install) on the server veth, then checks the rogue's observation:
 * if the client ever re-requested the rejected prefix, the bug is present.
 *
 * On the sanitized master build (TE_ODHCP6C_VARIANT unset) this is the open
 * bug - the iteration is a known FAILED. With the fixes
 * (TE_ODHCP6C_VARIANT=fixes) the prefix is dropped and the iteration passes.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "reply-safety/pd_status"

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
    te_string             serr = TE_STRING_INIT;
    bool                  rerequested;
    bool                  alive;

    TEST_START;

    tsapi_evo_analysis_hint("reply-safety/pd_status: odhcp6c must not install "
                            "or re-request an IA_PREFIX the server rejected "
                            "with a Status Code (RFC 8415 21.13).");

    TEST_STEP("Open the IUT agent and build odhcp6c (%s)",
              variant == TSAPI_ODHCP6C_FIXES ? "fixes" : "master");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcp6c"));
    CHECK_RC(tsapi_odhcp6c_build(&ctx, variant));

    TEST_STEP("Bring up the isolated veth link (idempotent; prologue did it)");
    CHECK_RC(tsapi_odhcp6c_link_up(&ctx));

    TEST_STEP("Run odhcp6c against a server that rejects the offered prefix");
    CHECK_RC(tsapi_odhcp6c_start(&ctx, variant, "pd_status_install", &dut));
    if (!tsapi_odhcp6c_alive(&dut))
        TEST_VERDICT("odhcp6c exited before it could be observed");

    TEST_STEP("Read the rogue server's observations");
    tsapi_odhcp6c_rogue_out(&dut, &rout);
    rerequested = tsapi_odhcp6c_saw_rejected_rerequest(&dut);
    alive = tsapi_odhcp6c_alive(&dut);
    tsapi_odhcp6c_stderr(&dut, &serr);

    RING("rogue observed:\n%s", te_string_value(&rout));
    if (tsapi_odhcp6c_sanitizer_fired(&dut))
        TEST_ARTIFACT("odhcp6c sanitizer:\n%.600s", te_string_value(&serr));

    TEST_STEP("Verdict");
    if (!alive)
        TEST_VERDICT("odhcp6c crashed while handling the rejected prefix");
    if (rerequested)
        TEST_VERDICT("odhcp6c installed and re-requested a prefix the server "
                     "rejected with NoPrefixAvail (RFC 8415 21.13)");

    TEST_SUCCESS;

cleanup:
    tsapi_odhcp6c_stop(&dut);
    tsapi_ctx_close(&ctx);
    te_string_free(&rout);
    te_string_free(&serr);
    TEST_END;
}
