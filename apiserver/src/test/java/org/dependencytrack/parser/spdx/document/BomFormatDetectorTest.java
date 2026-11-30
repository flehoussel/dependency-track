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

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class BomFormatDetectorTest {

    static Stream<Arguments> shouldDetectFormat() {
        return Stream.of(
                Arguments.of(/* language=JSON */ """
                        {"bomFormat": "CycloneDX", "specVersion": "1.6"}
                        """, BomFormat.CYCLONEDX_JSON),
                Arguments.of(/* language=JSON */ """
                        {"components": [{"name": "spdxVersion"}], "specVersion": "1.6"}
                        """, BomFormat.CYCLONEDX_JSON),
                Arguments.of(/* language=XML */ """
                        <?xml version="1.0"?>
                        <bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>
                        """, BomFormat.CYCLONEDX_XML),
                Arguments.of(/* language=JSON */ """
                        {"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.3"}
                        """, BomFormat.SPDX_2_JSON),
                Arguments.of(/* language=JSON */ """
                        {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}
                        """, BomFormat.SPDX_3_JSON_LD),
                Arguments.of(/* language=JSON */ """
                        {"@context": ["https://example.com/context", "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"]}
                        """, BomFormat.SPDX_3_JSON_LD),
                Arguments.of(/* language=JSON */ """
                        {"@context": "https://schema.org"}
                        """, BomFormat.CYCLONEDX_JSON),
                Arguments.of("{ not valid json", BomFormat.CYCLONEDX_JSON),
                Arguments.of("""
                        SPDXVersion: SPDX-2.2
                        DataLicense: CC0-1.0
                        """, BomFormat.UNKNOWN),
                Arguments.of("   ", BomFormat.UNKNOWN));
    }

    @ParameterizedTest
    @MethodSource
    void shouldDetectFormat(String content, BomFormat expectedFormat) {
        assertThat(BomFormatDetector.detect(content.getBytes(StandardCharsets.UTF_8)))
                .isEqualTo(expectedFormat);
    }

    @Test
    void shouldDetectTarArchive() throws Exception {
        final var tarBytes = new ByteArrayOutputStream();
        try (final var tarOutputStream = new TarArchiveOutputStream(tarBytes)) {
            final byte[] content = "{}".getBytes(StandardCharsets.UTF_8);
            final var entry = new TarArchiveEntry("index.json");
            entry.setSize(content.length);
            tarOutputStream.putArchiveEntry(entry);
            tarOutputStream.write(content);
            tarOutputStream.closeArchiveEntry();
        }

        assertThat(BomFormatDetector.detect(tarBytes.toByteArray())).isEqualTo(BomFormat.SPDX_2_JSON_ARCHIVE);
    }
}
