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
import org.dependencytrack.parser.cyclonedx.InvalidBomException;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;

class SpdxValidatorTest {

    private final SpdxValidator validator = new SpdxValidator();

    @Test
    void shouldAcceptValidSpdx23Document() {
        final byte[] document = /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "dataLicense": "CC0-1.0",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "acme-app",
                  "documentNamespace": "https://example.com/spdx/acme-app",
                  "creationInfo": {
                    "created": "2024-01-02T03:04:05Z",
                    "creators": ["Tool: acme-sbom-tool"]
                  },
                  "packages": [
                    {
                      "SPDXID": "SPDXRef-Package-lodash",
                      "name": "lodash",
                      "downloadLocation": "NOASSERTION"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatNoException().isThrownBy(() -> validator.validate(document, BomFormat.SPDX_2_JSON));
    }

    @Test
    void shouldRejectSpdx23DocumentViolatingSchema() {
        final byte[] document = /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "dataLicense": "CC0-1.0",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "https://example.com/spdx/acme-app",
                  "creationInfo": {
                    "created": "2024-01-02T03:04:05Z",
                    "creators": ["Tool: acme-sbom-tool"]
                  }
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_2_JSON))
                .withMessage("Schema validation failed")
                .satisfies(
                        e -> assertThat(e.getValidationErrors()).containsExactly("required property 'name' not found"));
    }

    @Test
    void shouldRejectUnsupportedSpdx2Version() {
        final byte[] document = /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.1",
                  "SPDXID": "SPDXRef-DOCUMENT"
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_2_JSON))
                .satisfies(e -> assertThat(e.getValidationErrors())
                        .containsExactly(
                                "Unsupported spdxVersion SPDX-2.1; Supported versions are SPDX-2.2 and SPDX-2.3"));
    }

    @Test
    void shouldAcceptValidSpdx3Document() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    {
                      "type": "CreationInfo",
                      "@id": "_:creationinfo",
                      "specVersion": "3.0.1",
                      "created": "2024-01-02T03:04:05Z",
                      "createdBy": ["https://example.com/acme"]
                    },
                    {
                      "type": "Organization",
                      "spdxId": "https://example.com/acme",
                      "name": "Acme Inc.",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "SpdxDocument",
                      "spdxId": "https://example.com/document",
                      "creationInfo": "_:creationinfo",
                      "rootElement": ["https://example.com/package/app"],
                      "element": ["https://example.com/package/app"]
                    },
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/package/app",
                      "name": "acme-app",
                      "creationInfo": "_:creationinfo"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatNoException().isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD));
    }

    @Test
    void shouldRejectSpdx3DocumentViolatingSchema() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/package/app",
                      "name": "acme-app"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .withMessage("Schema validation failed")
                .satisfies(e -> assertThat(e.getValidationErrors()).isNotEmpty());
    }

    @Test
    void shouldRejectUnsupportedSpdx3Context() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld",
                  "@graph": []
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(e -> assertThat(e.getValidationErrors()).containsExactly("""
                        Unsupported @context https://spdx.org/rdf/3.0.0/spdx-context.jsonld; \
                        Only SPDX 3.0.1 (https://spdx.org/rdf/3.0.1/spdx-context.jsonld) is supported\
                        """));
    }

    @Test
    void shouldPrefixArchiveValidationErrorsWithEntryName() throws Exception {
        final var files = new LinkedHashMap<String, String>();
        files.put("index.json", /* language=JSON */ """
                {"documents": []}
                """);
        files.put("busybox.spdx.json", /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.2",
                  "dataLicense": "CC0-1.0",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "http://spdx.org/spdxdocs/busybox",
                  "creationInfo": {
                    "created": "2024-01-02T03:04:05Z",
                    "creators": ["Tool: OpenEmbedded Core create-spdx.bbclass"]
                  }
                }
                """);
        final byte[] archive = tar(files);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(archive, BomFormat.SPDX_2_JSON_ARCHIVE))
                .satisfies(e -> assertThat(e.getValidationErrors())
                        .containsExactly("busybox.spdx.json: required property 'name' not found"));
    }

    @Test
    void shouldRejectArchiveWithoutSpdxDocument() throws Exception {
        final byte[] archive = tar(Map.of("index.json", /* language=JSON */ """
                {"documents": []}
                """));

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(archive, BomFormat.SPDX_2_JSON_ARCHIVE))
                .withMessage("Archive does not contain any SPDX 2 JSON document");
    }

    private static byte[] tar(Map<String, String> files) throws IOException {
        final var tarBytes = new ByteArrayOutputStream();
        try (final var tarOutputStream = new TarArchiveOutputStream(tarBytes)) {
            for (final Map.Entry<String, String> file : files.entrySet()) {
                final byte[] content = file.getValue().getBytes(StandardCharsets.UTF_8);
                final var entry = new TarArchiveEntry(file.getKey());
                entry.setSize(content.length);
                tarOutputStream.putArchiveEntry(entry);
                tarOutputStream.write(content);
                tarOutputStream.closeArchiveEntry();
            }
        }

        return tarBytes.toByteArray();
    }
}
