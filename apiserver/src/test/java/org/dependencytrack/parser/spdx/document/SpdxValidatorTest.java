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

import org.dependencytrack.parser.cyclonedx.InvalidBomException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.StringJoiner;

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
                .satisfies(e -> assertThat(e.getValidationErrors())
                        .contains("/@graph/0: required property 'creationInfo' not found")
                        .noneMatch(error -> error.contains("Not a ")));
    }

    @Test
    void shouldRejectSpdx3ElementOfUnknownType() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    {
                      "type": "acme_Widget",
                      "spdxId": "https://example.com/widget"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(e -> assertThat(e.getValidationErrors()).allMatch(error -> error.startsWith("/@graph/0")));
    }

    @Test
    void shouldRejectSpdx3ElementWithUnknownProperty() {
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
                      "type": "software_File",
                      "spdxId": "https://example.com/file",
                      "name": "/usr/bin/acme",
                      "creationInfo": "_:creationinfo",
                      "acme": "foo"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(e -> assertThat(e.getValidationErrors()).containsExactly("""
                                /@graph/1: property 'acme' is not evaluated \
                                and the schema does not allow unevaluated properties\
                                """));
    }

    @Test
    void shouldRejectSpdx3DocumentWithUnknownProperty() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [],
                  "acme": "foo"
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(
                        e -> assertThat(e.getValidationErrors())
                                .containsExactly(
                                        "property 'acme' is not evaluated and the schema does not allow unevaluated properties"));
    }

    @Test
    void shouldRejectSpdx3DocumentWithInvalidGraph() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": {}
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(e -> assertThat(e.getValidationErrors()).containsExactly("/@graph: must be an array"));
    }

    @Test
    void shouldAcceptSpdx3DocumentWithSingleElement() {
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "type": "CreationInfo",
                  "@id": "_:creationinfo",
                  "specVersion": "3.0.1",
                  "created": "2024-01-02T03:04:05Z",
                  "createdBy": ["https://example.com/acme"]
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatNoException().isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD));
    }

    @Test
    void shouldStopSpdx3ValidationAfterTooManyErrors() {
        final String elements = String.join(",", Collections.nCopies(150, "\"not-an-element\""));
        final byte[] document = /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [%s]
                }
                """.formatted(elements).getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(e -> assertThat(e.getValidationErrors())
                        .hasSize(101)
                        .startsWith("/@graph/0: must be an object")
                        .endsWith("Validation stopped after 100 errors"));
    }

    @Test
    void shouldValidateLargeSpdx3Document() {
        // About 15 MB. Validated as a whole, it needs more than the 512 MB heap of the tests.
        final var elements = new StringJoiner(",");
        for (int i = 0; i < 50_000; i++) {
            elements.add(/* language=JSON */ """
                    {
                      "type": "software_File",
                      "spdxId": "https://example.com/file/%d",
                      "name": "/usr/lib/libacme-%d.so",
                      "creationInfo": "_:creationinfo",
                      "verifiedUsing": [
                        {
                          "type": "Hash",
                          "algorithm": "sha256",
                          "hashValue": "%064d"
                        }
                      ]
                    }""".formatted(i, i, i));
        }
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
                    %s
                  ]
                }
                """.formatted(elements).getBytes(StandardCharsets.UTF_8);

        assertThatNoException().isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD));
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
    void shouldRejectUnsupportedSpdx3ContextAfterGraph() {
        final byte[] document = /* language=JSON */ """
                {
                  "@graph": [],
                  "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"
                }
                """.getBytes(StandardCharsets.UTF_8);

        assertThatExceptionOfType(InvalidBomException.class)
                .isThrownBy(() -> validator.validate(document, BomFormat.SPDX_3_JSON_LD))
                .satisfies(e -> assertThat(e.getValidationErrors()).containsExactly("""
                        Unsupported @context https://spdx.org/rdf/3.0.0/spdx-context.jsonld; \
                        Only SPDX 3.0.1 (https://spdx.org/rdf/3.0.1/spdx-context.jsonld) is supported\
                        """));
    }
}
