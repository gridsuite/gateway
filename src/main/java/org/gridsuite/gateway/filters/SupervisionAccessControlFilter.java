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
 * It runs at order {@code 0}, i.e. before the route-level {@code rewritePath}/{@code prefixPath}
 * filters (order 1 and 2, see {@code org.gridsuite.gateway.endpoints.EndPointServer#getRoute})
 * mutate the request, and therefore also before {@code TokenValidatorGlobalPreFilter} and
 * {@code UserAdminControlGlobalPreFilter} (both ordered near {@link Ordered#LOWEST_PRECEDENCE}).
 * This means:
 * <ul>
 *   <li>it sees the request path exactly as the client sent it, so the check stays correct no
 *   matter what a service's {@code base-uri} path component (if any) does to the request
 *   forwarded downstream;</li>
 *   <li>a request to a supervision endpoint is always rejected with {@code 403}, even before
 *   authentication is checked (so an unauthenticated request to a supervision endpoint gets
 *   {@code 403} instead of {@code 401}) and without the {@code userId} header being set yet
 *   (so no failed-connection attempt is recorded through {@code user-admin-server} for these
 *   requests). This is considered acceptable: nobody is ever authorized to call these
 *   endpoints directly through the gateway, so there's nothing user-specific to track, and the
 *   request is blocked either way.</li>
 * </ul>
 *
 * Every route is defined as {@code /{endpointName}/**} (see
 * {@code org.gridsuite.gateway.endpoints.EndPointServer#getRoute}), so the first path segment
 * is always the endpoint name (e.g. {@code study}, {@code dynamic-mapping}) and is never
 * itself {@code supervision}. The filter blocks access to paths whose second segment is
 * {@code supervision}, or whose third segment is {@code supervision} and the second one is a
 * version segment such as {@code v<number>}.
 *
 * It relies on {@link ServerWebExchange#getRequest()}'s already-parsed
 * {@link org.springframework.http.server.RequestPath} (a {@link PathContainer}), whose
 * {@link PathContainer.PathSegment#valueToMatch()} strips matrix parameters (the part of a
 * segment starting at {@code ;}) and decodes percent-escapes exactly once. Using the raw
 * {@code URI} path and re-parsing it here would decode percent-escapes a second time and
 * break ordinary requests containing a literal {@code %} (e.g. {@code /v1/studies/100%25}).
 *
 * Examples of blocked paths (assuming the request was routed to the "study" endpoint):
 * - /study/v1/supervision
 * - /study/v2/supervision/
 * - /study/v10/supervision/health
 * - /study/v999/supervision/metrics
 * - /dynamic-mapping/supervision/filters
 * - /study/v1/supervision;x/studies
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
        if (isSupervisionEndpoint(exchange.getRequest().getPath())) {
            LOGGER.info(ACCESS_TO_SUPERVISION_ENDPOINT_IS_NOT_ALLOWED,
                    exchange.getRequest().getPath());
            return completeWithError(exchange, HttpStatus.FORBIDDEN);
        }

        return chain.filter(exchange);
    }

    /**
     * Checks whether the second path segment is {@code supervision}, or the third one is,
     * when the second segment is a version such as {@code v1}. The first segment, the endpoint
     * name, is always skipped. Matrix parameters (e.g. {@code ;x}) attached to a segment are
     * ignored, exactly like Spring MVC does when routing requests on the downstream services,
     * so they can't be used to dodge this check.
     */
    static boolean isSupervisionEndpoint(PathContainer path) {
        List<PathContainer.PathSegment> segments = path.elements().stream()
                .filter(PathContainer.PathSegment.class::isInstance)
                .map(PathContainer.PathSegment.class::cast)
                .toList();

        // segment 0 is always the endpoint name (route pattern is "/{endpointName}/**"),
        // never "supervision" itself in this codebase.
        if (segments.size() < 2) {
            return false;
        }
        if (SUPERVISION_SEGMENT.equals(segments.get(1).valueToMatch())) {
            return true;
        }
        return segments.size() > 2
                && VERSION_SEGMENT_PATTERN.matcher(segments.get(1).valueToMatch()).matches()
                && SUPERVISION_SEGMENT.equals(segments.get(2).valueToMatch());
    }

    @Override
    public int getOrder() {
        // Runs before the route-level rewritePath/prefixPath filters (order 1 and 2), so it
        // sees the request path exactly as received, regardless of any base-uri path component
        // a service might have. See the class javadoc for the consequences of also running
        // before the authentication filters.
        return 0;
    }
}
