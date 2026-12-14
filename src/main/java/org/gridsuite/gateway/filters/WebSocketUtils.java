/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.springframework.http.HttpHeaders;
import org.springframework.web.server.ServerWebExchange;

public final class WebSocketUtils {

    private WebSocketUtils() {
    }

    /**
     * Forces the connection to close for websocket handshakes, to workaround apache httpd
     * reusing the connection for all subsequent requests in this connection.
     */
    public static void closeConnectionIfWebSocketHandshake(ServerWebExchange exchange) {
        if ("websocket".equalsIgnoreCase(exchange.getRequest().getHeaders().getUpgrade())) {
            exchange.getResponse().getHeaders().set(HttpHeaders.CONNECTION, "close");
        }
    }
}
