/*
  Copyright (c) 2021-2026, RTE (http://www.rte-france.com)
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.endpoints;

import lombok.NonNull;
import org.gridsuite.gateway.filters.SupervisionRouteFilter;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.route.builder.Buildable;
import org.springframework.cloud.gateway.route.builder.PredicateSpec;

import java.net.URI;

import static org.gridsuite.gateway.GatewayConfig.END_POINT_SERVICE_NAME;

public interface EndPointServer {
    String getEndpointBaseUri();

    String getEndpointName();

    default Buildable<Route> getRoute(@NonNull PredicateSpec p) {
        return p.path(String.format("/%s/**", getEndpointName()))
            .filters(f -> f
                    .rewritePath(String.format("/%s/(.*)", getEndpointName()), "/$1")
                    // Must run here, between rewritePath and prefixPath: it needs the request
                    // path with the "/{serverName}" prefix already stripped but without the
                    // service's base-uri path prepended yet, so the "supervision" segment is
                    // always at a fixed position regardless of a service's base-uri.
                    .filter(SupervisionRouteFilter.INSTANCE)
                    .prefixPath(URI.create(getEndpointBaseUri()).getPath())
            )
            .metadata(END_POINT_SERVICE_NAME, getEndpointName())
            .uri(getEndpointBaseUri());
    }
}
