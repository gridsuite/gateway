/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;

import java.net.URI;

import static org.gridsuite.gateway.filters.SupervisionAccessControlFilter.isSupervisionEndpoint;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SupervisionAccessControlFilterIsSupervisionEndpointTest {

    @ParameterizedTest
    @CsvSource({
        "/v1/supervision, true",
        "/v2/supervision/, true",
        "/v10/supervision/health, true",
        "/v999/supervision/metrics, true",
        "/supervision, true",
        "/supervision/filters, true",
        "/v1/supervision;x/studies, true",
        "/supervision;x/filters, true",
        "'', false",
        "/, false",
        "/v1/studies, false",
        "/v1/studies/supervision-report, false",
        "/v1/studies/100%25, false",
    })
    void testIsSupervisionEndpointWithPathLessBaseUri(String path, boolean expected) {
        assertEquals(expected, isSupervisionEndpoint(exchangeFor(path, "http://study-server")));
    }

    @ParameterizedTest
    @CsvSource({
        // the "/some-prefix" base-uri path component must be skipped before checking segment
        // positions, otherwise it would shift "supervision" and silently bypass the filter
        "/some-prefix/v1/supervision, true",
        "/some-prefix/supervision/health, true",
        "/some-prefix/v1/supervision;x/studies, true",
        "/some-prefix/v1/studies, false",
        "/some-prefix/v1/studies/supervision-report, false",
        // the prefix-segment count is simply skipped blindly (trusting that prefixPath always
        // put it there for a matched route), so this also matches, even though in practice the
        // request path always literally starts with the route's base-uri path
        "/v1/supervision, true",
    })
    void testIsSupervisionEndpointWithBaseUriPathPrefix(String path, boolean expected) {
        assertEquals(expected, isSupervisionEndpoint(exchangeFor(path, "http://study-server/some-prefix")));
    }

    @ParameterizedTest
    @CsvSource({
        "/v1/supervision, true",
        "/v1/studies, false",
    })
    void testIsSupervisionEndpointWithNoMatchedRoute(String path, boolean expected) {
        MockServerHttpRequest request = MockServerHttpRequest.get(path).build();
        ServerWebExchange exchange = MockServerWebExchange.from(request);
        // no GATEWAY_ROUTE_ATTR set: must fall back to not stripping any prefix
        assertEquals(expected, isSupervisionEndpoint(exchange));
    }

    private static ServerWebExchange exchangeFor(String path, String routeUri) {
        MockServerHttpRequest request = MockServerHttpRequest.get(path).build();
        ServerWebExchange exchange = MockServerWebExchange.from(request);
        Route route = Route.async()
                .id("test-route")
                .uri(URI.create(routeUri))
                .predicate(ignored -> true)
                .build();
        exchange.getAttributes().put(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR, route);
        return exchange;
    }
}
