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
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.wiremock.spring.EnableWireMock;

import java.net.URI;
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
 * Integration tests for access to supervision endpoints through the gateway, protected by
 * {@code SupervisionRouteFilter}.
 *
 * {@code study-server}'s {@code base-uri} is configured with a {@code /some-prefix} path
 * component on purpose: it regression-tests a known past limitation where the filter
 * used to check a fixed segment position on the already-rewritten request path, which a
 * service's {@code base-uri} path component could shift, silently bypassing the protection.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
        "gridsuite.services.study-server.base-uri=http://localhost:${wiremock.server.port}/some-prefix",
        "gridsuite.services.dynamic-mapping-server.base-uri=http://localhost:${wiremock.server.port}",
        "gridsuite.services.user-admin-server.base-uri=http://localhost:${wiremock.server.port}",
        "allowed-issuers=http://localhost:${wiremock.server.port}",
        "allowed-audiences=test.app",
    })
@AutoConfigureWebTestClient
@EnableWireMock
class SupervisionEndpointIntegrationTest {

    @Value("${wiremock.server.port}")
    private int port;

    @LocalServerPort
    private String localServerPort;

    private String token;

    @Autowired
    private WebTestClient webClient;

    @BeforeEach
    void prepareToken() throws JOSEException {
        // RSA signatures require a public and private RSA key pair, the public key
        // must be made known to the JWS recipient in order to verify the signatures
        RSAKey rsaJWK = new RSAKeyGenerator(2048)
                .keyID("123")
                .generate();
        RSAKey rsaKey = rsaJWK.toPublicJWK();

        JWSSigner signer = new RSASSASigner(rsaJWK);

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject("chmits")
                .claim("profile", "myRole")
                .audience("test.app")
                .issuer("http://localhost:" + port)
                .issueTime(new Date())
                .expirationTime(new Date(new Date().getTime() + 60 * 1000))
                .build();

        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaJWK.getKeyID()).build(), claimsSet);
        signedJWT.sign(signer);
        token = signedJWT.serialize();

        stubFor(head(urlPathMatching(String.format("/v1/users/%s/record-connection", "chmits")))
                .withQueryParam("isConnectionAccepted", matching("(true|false)"))
                .withPort(port)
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
    void testSupervisionEndpointsAccess() {
        // Access to supervision endpoints is blocked.
        webClient.get().uri("study/v1/supervision/studies")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();

        // A non-supervision endpoint whose name contains "supervision" is allowed.
        stubFor(get(urlEqualTo("/some-prefix/v1/studies/supervision-report"))
                .withHeader("userId", equalTo("chmits"))
                .willReturn(aResponse()));

        webClient.get().uri("study/v1/studies/supervision-report")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isOk();

        // A matrix parameter right after "supervision" must not be a way to bypass the filter,
        // even though the downstream Spring MVC service would ignore it and still route to the
        // protected controller.
        webClient.get().uri("study/v1/supervision;x/studies")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();

        // Supervision endpoints with no version segment (e.g. dynamic-mapping-server) are blocked too.
        webClient.get().uri("dynamic-mapping/supervision/filters")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();

        // A percent-encoded letter in "supervision" (u -> %75) must not be a way to bypass the
        // filter either, since the decoded segment value still matches "supervision". An
        // already-encoded absolute URI is used here so that "%75" is forwarded as-is instead of
        // being re-encoded (its "%" turned into "%25") by WebTestClient's default URI template
        // handling of relative URIs.
        webClient.get().uri(URI.create("http://localhost:" + localServerPort + "/study/v1/s%75pervision/studies"))
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();

        // SupervisionRouteFilter is a per-route filter running before authentication, so
        // a supervision endpoint is blocked with 403 even without any token at all.
        webClient.get().uri("study/v1/supervision/studies")
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void supervisionEndpointIsBlockedEvenWhenBaseUriHasAPathPrefix() {
        // Even though "study-server"'s base-uri has a "/some-prefix" path (which would push
        // "supervision" to a deeper segment in the rewritten request forwarded downstream), the
        // request must still be blocked. The stub below would answer 200 if the request ever
        // reached it, proving the filter, not a missing stub, caused the 403.
        stubFor(get(urlEqualTo("/some-prefix/v1/supervision/studies"))
                .withHeader("userId", equalTo("chmits"))
                .willReturn(aResponse().withStatus(200)));

        webClient.get().uri("study/v1/supervision/studies")
                .exchange()
                .expectStatus().isForbidden();
    }
}
