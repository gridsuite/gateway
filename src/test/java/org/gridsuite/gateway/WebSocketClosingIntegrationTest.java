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
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * Integration tests checking that {@code WebSocketUtils.closeConnectionIfWebSocketHandshake}
 * is actually wired in, by sending a WebSocket handshake request (an {@code Upgrade: websocket}
 * header) to endpoints that get rejected for different reasons, and checking the response
 * carries {@code Connection: close}, to workaround apache httpd reusing the connection for all
 * subsequent requests in this connection.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
class WebSocketClosingIntegrationTest {

    @Autowired
    private WebTestClient webClient;

    @Test
    void rejectedSupervisionWebSocketHandshakeClosesConnection() {
        webClient.get().uri("study/v1/supervision/studies")
                .header(HttpHeaders.UPGRADE, "websocket")
                .exchange()
                .expectStatus().isForbidden()
                .expectHeader().valueEquals(HttpHeaders.CONNECTION, "close");
    }

    @Test
    void rejectedUnauthenticatedWebSocketHandshakeClosesConnection() {
        webClient.get().uri("study/v1/studies")
                .header(HttpHeaders.UPGRADE, "websocket")
                .exchange()
                .expectStatus().isUnauthorized()
                .expectHeader().valueEquals(HttpHeaders.CONNECTION, "close");
    }
}
