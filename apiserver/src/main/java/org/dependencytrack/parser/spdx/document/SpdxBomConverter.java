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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

/// Converts SPDX documents into CycloneDX BOMs, so they can be processed by the regular BOM import.
///
/// @since 5.3.0
public final class SpdxBomConverter {

    private static final Logger LOGGER = LoggerFactory.getLogger(SpdxBomConverter.class);

    private static final JsonMapper JSON_MAPPER = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    private SpdxBomConverter() {}

    /// @throws IllegalArgumentException When the format is not an SPDX format,
    ///                                  or the content does not contain any SPDX document.
    /// @throws UncheckedIOException     When the content could not be parsed.
    /// @throws InterruptedException     When interrupted between two documents of an archive.
    public static ConvertedBom convert(byte[] bytes, BomFormat format) throws InterruptedException {
        try {
            return switch (format) {
                case SPDX_2_JSON ->
                    Spdx2Converter.convert(List.of(JSON_MAPPER.readValue(bytes, Spdx2Converter.Document.class)));
                case SPDX_3_JSON_LD -> Spdx3Converter.convert(bytes);
                case SPDX_2_JSON_ARCHIVE -> Spdx2Converter.convert(readArchive(bytes));
                default -> throw new IllegalArgumentException("Format %s is not an SPDX format".formatted(format));
            };
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to parse SPDX document", e);
        }
    }

    private static List<Spdx2Converter.Document> readArchive(byte[] bytes) throws IOException, InterruptedException {
        final var documents = new ArrayList<Spdx2Converter.Document>();
        try (final var archiveReader = new SpdxArchiveReader(bytes)) {
            SpdxArchiveReader.Entry entry;
            while ((entry = archiveReader.nextJsonEntry()) != null) {
                if (Thread.interrupted()) {
                    throw new InterruptedException("Interrupted before all SPDX documents of the archive were read");
                }

                // Archives may contain other JSON files, such as an index of the documents.
                final Spdx2Converter.Document document;
                try {
                    document = JSON_MAPPER.readValue(entry.content(), Spdx2Converter.Document.class);
                } catch (JsonProcessingException e) {
                    LOGGER.warn(
                            "Skipping archive entry {}, because it is not an SPDX 2 JSON document", entry.name(), e);
                    continue;
                }

                if (document.spdxVersion() != null) {
                    documents.add(document);
                }
            }
        }

        if (documents.isEmpty()) {
            throw new IllegalArgumentException("Archive does not contain any SPDX 2 JSON document");
        }

        return documents;
    }
}
