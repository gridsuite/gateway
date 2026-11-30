/**
 * Copyright (c) 2024, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.gridsuite.gateway.services.UserAdminService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.regex.Pattern;

/**
 * A global pre-filter that controls access to supervision endpoints in the API gateway.
 *
 * This filter inspects the incoming request path and blocks access to specific supervision
 * endpoints based on a predefined pattern. The filter is designed to enhance security by
 * restricting access to potentially sensitive supervision functionalities.
 *
 * It runs after {@code rewritePath}/{@code prefixPath} route filters (see
 * {@code org.gridsuite.gateway.endpoints.EndPointServer#getRoute}) have already rewritten the
 * request path, so before checking segment positions it first strips however many leading
 * segments correspond to the matched route's {@code base-uri} path component, read from the
 * {@link Route} stored by Spring Cloud Gateway in the
 * {@link ServerWebExchangeUtils#GATEWAY_ROUTE_ATTR} exchange attribute. This keeps the
 * position-based check correct regardless of whether a service's {@code base-uri} has a path
 * component (e.g. {@code http://host/some-prefix}); previously, such a path component would
 * push {@code supervision} to a deeper segment and silently bypass the filter.
 *
 * After stripping that prefix, the filter blocks access to paths whose first remaining segment
 * is {@code supervision}, or whose second remaining segment is {@code supervision} and the
 * first one is a version segment such as {@code v<number>}. It relies on
 * {@link ServerWebExchange#getRequest()}'s already-parsed
 * {@link org.springframework.http.server.RequestPath} (a {@link PathContainer}), whose
 * {@link PathContainer.PathSegment#valueToMatch()} strips matrix parameters (the part of a
 * segment starting at {@code ;}) and decodes percent-escapes exactly once. Using the raw
 * {@code URI} path and re-parsing it here would decode percent-escapes a second time and
 * break ordinary requests containing a literal {@code %} (e.g. {@code /v1/studies/100%25}).
 * The {@code base-uri} path prefix itself is also parsed through {@link PathContainer} (not
 * compared as a raw string), so counting its segments is consistent with how the request path
 * is segmented, and it's a static configuration value, never attacker-controlled.
 *
 * Examples of blocked paths (assuming a path-less base-uri):
 * - /v1/supervision
 * - /v2/supervision/
 * - /v10/supervision/health
 * - /v999/supervision/metrics
 * - /supervision/filters
 * - /v1/supervision;x/studies
 *
 * When a matching path is detected, the filter responds with a 403 Forbidden status.
 *
 */
@Component
public class SupervisionAccessControlFilter extends AbstractGlobalPreFilter {

    private static final Logger LOGGER = LoggerFactory.getLogger(SupervisionAccessControlFilter.class);
    private static final String SUPERVISION_SEGMENT = "supervision";
    private static final Pattern VERSION_SEGMENT_PATTERN = Pattern.compile("v\\d+");
    public static final String ACCESS_TO_SUPERVISION_ENDPOINT_IS_NOT_ALLOWED = "{}: 403 Forbidden, Access to supervision endpoint is not allowed";

    public SupervisionAccessControlFilter(UserAdminService userAdminService) {
        super(userAdminService);
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        if (isSupervisionEndpoint(exchange)) {
            LOGGER.info(ACCESS_TO_SUPERVISION_ENDPOINT_IS_NOT_ALLOWED,
                    exchange.getRequest().getPath());
            return completeWithError(exchange, HttpStatus.FORBIDDEN);
        }

        return chain.filter(exchange);
    }

    /**
     * Checks whether, after stripping the matched route's base-uri path prefix (if any), the
     * first remaining path segment is {@code supervision}, or the second one is, when the
     * first one is a version such as {@code v1}. Matrix parameters (e.g. {@code ;x}) attached
     * to a segment are ignored, exactly like Spring MVC does when routing requests on the
     * downstream services, so they can't be used to dodge this check.
     */
    static boolean isSupervisionEndpoint(ServerWebExchange exchange) {
        List<PathContainer.PathSegment> segments = segmentsOf(exchange.getRequest().getPath());

        int prefixSegmentCount = routeBaseUriPrefixSegmentCount(exchange);
        if (segments.size() <= prefixSegmentCount) {
            return false;
        }
        segments = segments.subList(prefixSegmentCount, segments.size());

        if (SUPERVISION_SEGMENT.equals(segments.get(0).valueToMatch())) {
            return true;
        }
        return segments.size() > 1
                && VERSION_SEGMENT_PATTERN.matcher(segments.get(0).valueToMatch()).matches()
                && SUPERVISION_SEGMENT.equals(segments.get(1).valueToMatch());
    }

    /**
     * Returns how many leading path segments of the (already rewritten) request path belong to
     * the matched route's {@code base-uri} path component, so they can be skipped before
     * looking for "supervision". Returns 0 if no route is found (shouldn't normally happen at
     * this point in the chain) or the route's {@code base-uri} has no path component.
     */
    private static int routeBaseUriPrefixSegmentCount(ServerWebExchange exchange) {
        Route route = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        if (route == null) {
            return 0;
        }
        String prefix = route.getUri().getPath();
        if (prefix == null || prefix.isEmpty()) {
            return 0;
        }
        return segmentsOf(PathContainer.parsePath(prefix)).size();
    }

    private static List<PathContainer.PathSegment> segmentsOf(PathContainer path) {
        return path.elements().stream()
                .filter(PathContainer.PathSegment.class::isInstance)
                .map(PathContainer.PathSegment.class::cast)
                .toList();
    }

    @Override
    public int getOrder() {
        // Execute after TokenValidatorGlobalPreFilter and UserAdminControlGlobalPreFilter
        return Ordered.LOWEST_PRECEDENCE - 2;
    }
}
