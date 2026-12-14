/**
 * Copyright (c) 2024, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.PathContainer;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.regex.Pattern;

/**
 * A {@link GatewayFilter} that blocks access to supervision endpoints, which expose sensitive
 * operational internals meant only for internal/admin use.
 *
 * This isn't a Spring-managed {@code GlobalFilter} bean: {@link #INSTANCE} is inserted directly
 * into each route's filter chain, in {@code EndPointServer#getRoute}, between its
 * {@code rewritePath} and {@code prefixPath} filters.
 *
 * It blocks paths whose first segment is {@code supervision} (case-insensitive), or whose
 * second segment is {@code supervision} (case-insensitive) with the first one a version segment
 * such as {@code v<number>} (also case-insensitive). It relies
 * on {@link PathContainer.PathSegment#valueToMatch()}, which strips matrix parameters and
 * decodes percent-escapes exactly once, unlike re-parsing the raw {@code URI} path here.
 *
 * Examples of blocked paths (as seen by this filter, i.e. after {@code rewritePath} stripped
 * the endpoint name):
 * - /v1/supervision
 * - /v2/supervision/
 * - /v10/supervision/health
 * - /v999/supervision/metrics
 * - /supervision/filters
 * - /v1/supervision;x/studies
 *
 * When a matching path is detected, the filter responds with a 403 Forbidden status.
 */
public final class SupervisionRouteFilter implements GatewayFilter {

    /**
     * This filter is stateless, so a single shared instance can be reused across every route.
     */
    public static final SupervisionRouteFilter INSTANCE = new SupervisionRouteFilter();

    private static final Logger LOGGER = LoggerFactory.getLogger(SupervisionRouteFilter.class);
    private static final String SUPERVISION_SEGMENT = "supervision";
    private static final Pattern VERSION_SEGMENT_PATTERN = Pattern.compile("v\\d+", Pattern.CASE_INSENSITIVE);
    public static final String ACCESS_TO_SUPERVISION_ENDPOINT_IS_NOT_ALLOWED = "{}: 403 Forbidden, Access to supervision endpoint is not allowed";

    private SupervisionRouteFilter() {
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        if (isSupervisionEndpoint(exchange.getRequest().getPath())) {
            LOGGER.info(ACCESS_TO_SUPERVISION_ENDPOINT_IS_NOT_ALLOWED, exchange.getRequest().getPath());
            exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
            WebSocketUtils.closeConnectionIfWebSocketHandshake(exchange);
            return exchange.getResponse().setComplete();
        }

        return chain.filter(exchange);
    }

    static boolean isSupervisionEndpoint(PathContainer path) {
        List<PathContainer.PathSegment> segments = path.elements().stream()
                .filter(PathContainer.PathSegment.class::isInstance)
                .map(PathContainer.PathSegment.class::cast)
                .toList();

        if (segments.isEmpty()) {
            return false;
        }
        if (SUPERVISION_SEGMENT.equalsIgnoreCase(segments.get(0).valueToMatch())) {
            return true;
        }
        return segments.size() > 1
                && VERSION_SEGMENT_PATTERN.matcher(segments.get(0).valueToMatch()).matches()
                && SUPERVISION_SEGMENT.equalsIgnoreCase(segments.get(1).valueToMatch());
    }
}
