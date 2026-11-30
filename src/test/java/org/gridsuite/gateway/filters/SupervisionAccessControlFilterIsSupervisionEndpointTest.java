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

import static org.gridsuite.gateway.filters.SupervisionAccessControlFilter.isSupervisionEndpoint;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SupervisionAccessControlFilterIsSupervisionEndpointTest {

    @ParameterizedTest
    @CsvSource({
        "/study/v1/supervision, true",
        "/study/v2/supervision/, true",
        "/study/v10/supervision/health, true",
        "/study/v999/supervision/metrics, true",
        "/dynamic-mapping/supervision, true",
        "/dynamic-mapping/supervision/filters, true",
        "/study/v1/supervision;x/studies, true",
        "/dynamic-mapping/supervision;x/filters, true",
        // the first segment is always the endpoint name and is unconditionally skipped, so it
        // doesn't matter here whether it looks like a version segment itself
        "/v1/supervision, true",
        "'', false",
        "/, false",
        "/study, false",
        "/study/v1, false",
        "/supervision, false",
        "/supervision/filters, false",
        "/study/v1/studies, false",
        "/study/v1/studies/supervision-report, false",
        "/study/v1/studies/100%25, false",
    })
    void testIsSupervisionEndpoint(String path, boolean expected) {
        assertEquals(expected, isSupervisionEndpoint(PathContainer.parsePath(path)));
    }
}
