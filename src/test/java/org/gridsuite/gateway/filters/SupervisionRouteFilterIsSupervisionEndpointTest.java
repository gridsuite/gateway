/**
 * Copyright (c) 2026, RTE (http://www.rte-france.com)
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package org.gridsuite.gateway.filters;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.http.server.PathContainer;

import static org.gridsuite.gateway.filters.SupervisionRouteFilter.isSupervisionEndpoint;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupervisionRouteFilterIsSupervisionEndpointTest {

    @ParameterizedTest
    @CsvSource({
        "/v1/supervision",
        "/v2/supervision/",
        "/v10/supervision/health",
        "/v999/supervision/metrics",
        "/supervision",
        "/supervision/filters",
        "/v1/supervision;x/studies",
        "/supervision;x/filters",
        "/V1/SUPERVISION",
        "/Supervision/filters",
        "/v1/Supervision;x/studies",
        "/SUPERVISION",
    })
    void testIsSupervisionEndpoint(String path) {
        assertTrue(isSupervisionEndpoint(PathContainer.parsePath(path)));
    }

    @ParameterizedTest
    @CsvSource({
        "''",
        "/",
        "/v1/studies",
        "/v1/studies/supervision-report",
        "/v1/studies/100%25",
        "/study/v1/supervision",
    })
    void testIsNotSupervisionEndpoint(String path) {
        assertFalse(isSupervisionEndpoint(PathContainer.parsePath(path)));
    }
}
