/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.cloud.contract.wiremock.AutoConfigureWireMock;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;

import java.util.Date;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.head;
import static com.github.tomakehurst.wiremock.client.WireMock.matching;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;

/**
 * Regression test for a known past limitation (documented in the git history of
 * {@code ServiceURIsConfig} and {@code SupervisionAccessControlFilter}): that filter used to
 * check a fixed segment position on the already-rewritten request path, which a service's
 * {@code base-uri} path component could shift, silently bypassing the protection.
 *
 * {@code SupervisionAccessControlFilter} now strips however many leading segments correspond
 * to the matched route's {@code base-uri} path component (read from the route stored in the
 * {@code GATEWAY_ROUTE_ATTR} exchange attribute) before checking segment positions, so the
 * check no longer depends on the service's {@code base-uri} being path-less. This test
 * configures {@code study-server}'s {@code base-uri} with a {@code /some-prefix} path
 * component and confirms a supervision endpoint is still blocked.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
        "gridsuite.services.study-server.base-uri=http://localhost:${wiremock.server.port}/some-prefix",
        "allowed-issuers=http://localhost:${wiremock.server.port}",
        "allowed-audiences=test.app",
    })
@AutoConfigureWireMock(port = 0)
class SupervisionAccessControlFilterBaseUriPathTest {

    @Value("${wiremock.server.port}")
    private int port;

    private String token;

    @Autowired
    private WebTestClient webClient;

    @BeforeEach
    void prepareToken() throws JOSEException {
        RSAKey rsaJWK = new RSAKeyGenerator(2048).keyID("123").generate();
        RSAKey rsaKey = rsaJWK.toPublicJWK();
        JWSSigner signer = new RSASSASigner(rsaJWK);

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject("chmits")
                .audience("test.app")
                .issuer("http://localhost:" + port)
                .issueTime(new Date())
                .expirationTime(new Date(new Date().getTime() + 60 * 1000))
                .build();

        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaJWK.getKeyID()).build(), claimsSet);
        signedJWT.sign(signer);
        token = signedJWT.serialize();

        stubFor(head(urlPathMatching("/v1/users/chmits/record-connection"))
                .withQueryParam("isConnectionAccepted", matching("(true|false)"))
                .willReturn(aResponse().withStatus(200)));

        stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(aResponse()
                        .withHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .withBody("{\"jwks_uri\": \"http://localhost:" + port + "/jwks\"}")));

        stubFor(get(urlEqualTo("/jwks"))
                .willReturn(aResponse()
                        .withHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .withBody("{\"keys\" : [ " + rsaKey.toJSONString() + " ] }")));
    }

    @Test
    void supervisionEndpointIsBlockedEvenWhenBaseUriHasAPathPrefix() {
        // Even though "study-server"'s base-uri has a "/some-prefix" path (which pushes
        // "supervision" to a deeper segment in the rewritten request forwarded downstream),
        // the request must still be blocked, since the matched route's base-uri path is
        // stripped before checking segment positions. The stub below would answer 200 if the
        // request ever reached it, proving the filter, not a missing stub, caused the 403.
        stubFor(get(urlEqualTo("/some-prefix/v1/supervision/studies"))
                .withHeader("userId", equalTo("chmits"))
                .willReturn(aResponse().withStatus(200)));

        webClient.get().uri("study/v1/supervision/studies")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();
    }
}
