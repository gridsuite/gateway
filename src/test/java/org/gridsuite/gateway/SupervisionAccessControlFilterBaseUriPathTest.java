/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.cloud.contract.wiremock.AutoConfigureWireMock;
import org.springframework.test.web.reactive.server.WebTestClient;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;

/**
 * Regression test for a known past limitation (documented in the git history of
 * {@code ServiceURIsConfig} and {@code SupervisionAccessControlFilter}): that filter used to
 * check a fixed segment position on the already-rewritten request path, which a service's
 * {@code base-uri} path component could shift, silently bypassing the protection.
 *
 * {@code SupervisionAccessControlFilter} now runs at order {@code 0}, before the route-level
 * {@code rewritePath}/{@code prefixPath} filters mutate the request, so it checks the path
 * exactly as the client sent it. This test configures {@code study-server}'s {@code base-uri}
 * with a {@code /some-prefix} path component and confirms a supervision endpoint is still
 * blocked. No bearer token is even needed here, since this filter now runs before
 * authentication.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
        "gridsuite.services.study-server.base-uri=http://localhost:${wiremock.server.port}/some-prefix",
    })
@AutoConfigureWireMock(port = 0)
class SupervisionAccessControlFilterBaseUriPathTest {

    @Autowired
    private WebTestClient webClient;

    @Test
    void supervisionEndpointIsBlockedEvenWhenBaseUriHasAPathPrefix() {
        // Even though "study-server"'s base-uri has a "/some-prefix" path (which pushes
        // "supervision" to a deeper segment in the rewritten request forwarded downstream),
        // the request must still be blocked, since the check is based on the path exactly as
        // received by the gateway, not on the rewritten one. The stub below would answer 200 if
        // the request ever reached it, proving the filter, not a missing stub, caused the 403.
        stubFor(get(urlEqualTo("/some-prefix/v1/supervision/studies"))
                .withHeader("userId", equalTo("chmits"))
                .willReturn(aResponse().withStatus(200)));

        webClient.get().uri("study/v1/supervision/studies")
                .exchange()
                .expectStatus().isForbidden();
    }
}
