/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.parser.spdx.document;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.UncheckedIOException;

/// Converts SPDX documents into CycloneDX BOMs, so they can be processed by the regular BOM import.
///
/// @since 5.3.0
public final class SpdxBomConverter {

    private static final JsonMapper JSON_MAPPER = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    private SpdxBomConverter() {}

    /// @throws IllegalArgumentException When the format is not an SPDX format.
    /// @throws UncheckedIOException     When the content could not be parsed.
    public static ConvertedBom convert(byte[] bytes, BomFormat format) {
        try {
            return switch (format) {
                case SPDX_2_JSON -> Spdx2Converter.convert(JSON_MAPPER.readValue(bytes, Spdx2Converter.Document.class));
                case SPDX_3_JSON_LD -> Spdx3Converter.convert(bytes);
                default -> throw new IllegalArgumentException("Format %s is not an SPDX format".formatted(format));
            };
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to parse SPDX document", e);
        }
    }
}
