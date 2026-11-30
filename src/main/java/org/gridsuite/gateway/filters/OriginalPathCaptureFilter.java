/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Captures the request's {@link PathContainer} exactly as received, before any route-level
 * filter (such as {@code rewritePath} or {@code prefixPath}, see
 * {@code org.gridsuite.gateway.endpoints.EndPointServer#getRoute}) mutates it.
 *
 * {@link SupervisionAccessControlFilter} reads it back later in the filter chain (after
 * authentication, so it can still record failed-connection attempts), so its position-based
 * check stays correct no matter what a service's {@code base-uri} path component (if any) does
 * to the forwarded request path. This decouples the supervision check entirely from the
 * {@code base-uri} path constraint previously documented in {@code ServiceURIsConfig}.
 */
@Component
public class OriginalPathCaptureFilter implements GlobalFilter, Ordered {

    public static final String ORIGINAL_PATH_ATTRIBUTE = OriginalPathCaptureFilter.class.getName() + ".ORIGINAL_PATH";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        exchange.getAttributes().put(ORIGINAL_PATH_ATTRIBUTE, exchange.getRequest().getPath());
        return chain.filter(exchange);
    }

    @Override
    public int getOrder() {
        // Must run before any route-level filter that rewrites the request path
        // (rewritePath / prefixPath in EndPointServer.getRoute()), so this filter can't just
        // share SupervisionAccessControlFilter's own late order (it must run first).
        return Ordered.HIGHEST_PRECEDENCE;
    }
}
