/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class WebSocketUtilsTest {

    @Test
    void closesConnectionWhenUpgradeIsWebSocket() {
        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/v1/supervision").header(HttpHeaders.UPGRADE, "websocket"));

        WebSocketUtils.closeConnectionIfWebSocketHandshake(exchange);

        assertEquals("close", exchange.getResponse().getHeaders().getFirst(HttpHeaders.CONNECTION));
    }

    @Test
    void closesConnectionWhenUpgradeIsWebSocketRegardlessOfCase() {
        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/v1/supervision").header(HttpHeaders.UPGRADE, "WebSocket"));

        WebSocketUtils.closeConnectionIfWebSocketHandshake(exchange);

        assertEquals("close", exchange.getResponse().getHeaders().getFirst(HttpHeaders.CONNECTION));
    }

    @Test
    void doesNothingWhenNoUpgradeHeader() {
        ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/v1/supervision"));

        WebSocketUtils.closeConnectionIfWebSocketHandshake(exchange);

        assertNull(exchange.getResponse().getHeaders().getFirst(HttpHeaders.CONNECTION));
    }
}
