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
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.ExternalReference;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.vulnerability.Vulnerability;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.tuple;

class SpdxBomConverterTest {

    @Test
    void shouldConvertSpdx2Document() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "dataLicense": "CC0-1.0",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "acme-app",
                  "documentNamespace": "https://example.com/spdx/acme-app",
                  "creationInfo": {
                    "created": "2024-01-02T03:04:05Z",
                    "creators": ["Tool: syft-1.0.0", "Organization: Acme Inc."]
                  },
                  "packages": [
                    {
                      "SPDXID": "SPDXRef-Package-app",
                      "name": "acme-app",
                      "versionInfo": "1.0.0",
                      "downloadLocation": "NOASSERTION",
                      "primaryPackagePurpose": "APPLICATION",
                      "supplier": "Organization: Acme Inc. (acme@example.com)",
                      "externalRefs": [
                        {
                          "referenceCategory": "PACKAGE-MANAGER",
                          "referenceType": "purl",
                          "referenceLocator": "pkg:maven/com.acme/acme-app@1.0.0"
                        }
                      ]
                    },
                    {
                      "SPDXID": "SPDXRef-Package-lodash",
                      "name": "npm:lodash",
                      "versionInfo": "4.17.21",
                      "downloadLocation": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                      "homepage": "https://lodash.com",
                      "licenseConcluded": "MIT",
                      "licenseDeclared": "NOASSERTION",
                      "copyrightText": "Copyright OpenJS Foundation",
                      "description": "Lodash modular utilities.",
                      "checksums": [
                        {
                          "algorithm": "SHA1",
                          "checksumValue": "679591c564c3bffaae8454cf0b3df370c3d6911c"
                        },
                        {
                          "algorithm": "MD2",
                          "checksumValue": "e2e1fd5a1ce5e3e9d8ef8a3ca1f6b9e5"
                        }
                      ],
                      "externalRefs": [
                        {
                          "referenceCategory": "PACKAGE-MANAGER",
                          "referenceType": "purl",
                          "referenceLocator": "pkg:npm/lodash@4.17.21"
                        },
                        {
                          "referenceCategory": "PACKAGE-MANAGER",
                          "referenceType": "purl",
                          "referenceLocator": "pkg:npm/lodash-es@4.17.21"
                        },
                        {
                          "referenceCategory": "SECURITY",
                          "referenceType": "cpe23Type",
                          "referenceLocator": "cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*"
                        }
                      ]
                    },
                    {
                      "SPDXID": "SPDXRef-Package-glibc",
                      "name": "glibc",
                      "versionInfo": "2.39",
                      "downloadLocation": "NONE",
                      "primaryPackagePurpose": "SOURCE",
                      "licenseConcluded": "NOASSERTION",
                      "licenseDeclared": "LicenseRef-glibc"
                    }
                  ],
                  "hasExtractedLicensingInfos": [
                    {
                      "licenseId": "LicenseRef-glibc",
                      "extractedText": "...",
                      "name": "GNU C Library License"
                    }
                  ],
                  "relationships": [
                    {
                      "spdxElementId": "SPDXRef-DOCUMENT",
                      "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": "SPDXRef-Package-app"
                    },
                    {
                      "spdxElementId": "SPDXRef-Package-app",
                      "relationshipType": "DEPENDS_ON",
                      "relatedSpdxElement": "SPDXRef-Package-lodash"
                    },
                    {
                      "spdxElementId": "SPDXRef-Package-glibc",
                      "relationshipType": "RUNTIME_DEPENDENCY_OF",
                      "relatedSpdxElement": "SPDXRef-Package-lodash"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_2_JSON);

        assertThat(convertedBom.specVersion()).isEqualTo("2.3");

        final Bom bom = convertedBom.bom();
        assertThat(bom.getSerialNumber()).isEqualTo("https://example.com/spdx/acme-app");
        assertThat(bom.getMetadata().getTimestamp()).isEqualTo(Date.from(Instant.parse("2024-01-02T03:04:05Z")));
        assertThat(bom.getMetadata().getToolChoice().getComponents())
                .extracting(Component::getName)
                .containsExactly("syft-1.0.0");

        final Component rootComponent = bom.getMetadata().getComponent();
        assertThat(rootComponent.getBomRef()).isEqualTo("https://example.com/spdx/acme-app#SPDXRef-Package-app");
        assertThat(rootComponent.getType()).isEqualTo(Component.Type.APPLICATION);
        assertThat(rootComponent.getGroup()).isEqualTo("com.acme");
        assertThat(rootComponent.getName()).isEqualTo("acme-app");
        assertThat(rootComponent.getVersion()).isEqualTo("1.0.0");
        assertThat(rootComponent.getPurl()).isEqualTo("pkg:maven/com.acme/acme-app@1.0.0");
        assertThat(rootComponent.getSupplier().getName()).isEqualTo("Acme Inc.");
        assertThat(rootComponent.getExternalReferences()).isNull();

        assertThat(bom.getComponents())
                .satisfiesExactly(
                        lodash -> {
                            assertThat(lodash.getBomRef())
                                    .isEqualTo("https://example.com/spdx/acme-app#SPDXRef-Package-lodash");
                            assertThat(lodash.getType()).isNull();
                            assertThat(lodash.getGroup()).isNull();
                            assertThat(lodash.getName()).isEqualTo("lodash");
                            assertThat(lodash.getVersion()).isEqualTo("4.17.21");
                            assertThat(lodash.getPurl()).isEqualTo("pkg:npm/lodash@4.17.21");
                            assertThat(lodash.getCpe()).isEqualTo("cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*");
                            assertThat(lodash.getProperties())
                                    .extracting(Property::getName, Property::getValue)
                                    .containsExactly(tuple("spdx:externalRef:purl", "pkg:npm/lodash-es@4.17.21"));
                            assertThat(lodash.getLicenses().getExpression().getValue())
                                    .isEqualTo("MIT");
                            assertThat(lodash.getCopyright()).isEqualTo("Copyright OpenJS Foundation");
                            assertThat(lodash.getDescription()).isEqualTo("Lodash modular utilities.");
                            assertThat(lodash.getHashes())
                                    .extracting(Hash::getAlgorithm, Hash::getValue)
                                    .containsExactly(tuple("SHA-1", "679591c564c3bffaae8454cf0b3df370c3d6911c"));
                            assertThat(lodash.getExternalReferences())
                                    .extracting(ExternalReference::getType, ExternalReference::getUrl)
                                    .containsExactly(
                                            tuple(ExternalReference.Type.WEBSITE, "https://lodash.com"),
                                            tuple(
                                                    ExternalReference.Type.DISTRIBUTION,
                                                    "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"));
                        },
                        glibc -> {
                            assertThat(glibc.getName()).isEqualTo("glibc");
                            assertThat(glibc.getType()).isNull();
                            assertThat(glibc.getLicenses().getExpression()).isNull();
                            assertThat(glibc.getLicenses().getLicenses())
                                    .extracting(org.cyclonedx.model.License::getName)
                                    .containsExactly("GNU C Library License");
                            assertThat(glibc.getExternalReferences()).isNull();
                        });

        assertThat(dependencyGraph(bom))
                .containsExactly(
                        Map.entry(
                                "https://example.com/spdx/acme-app#SPDXRef-Package-app",
                                List.of("https://example.com/spdx/acme-app#SPDXRef-Package-lodash")),
                        Map.entry(
                                "https://example.com/spdx/acme-app#SPDXRef-Package-lodash",
                                List.of("https://example.com/spdx/acme-app#SPDXRef-Package-glibc")));
    }

    @Test
    void shouldUseSyntheticRootWhenDocumentDescribesSeveralPackages() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "acme-monorepo",
                  "documentNamespace": "https://example.com/spdx/acme-monorepo",
                  "documentDescribes": ["SPDXRef-Package-a", "SPDXRef-Package-b"],
                  "packages": [
                    {"SPDXID": "SPDXRef-Package-a", "name": "a"},
                    {"SPDXID": "SPDXRef-Package-b", "name": "b"}
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_2_JSON);

        final Bom bom = convertedBom.bom();
        final Component rootComponent = bom.getMetadata().getComponent();
        assertThat(rootComponent.getBomRef()).isEqualTo("https://example.com/spdx/acme-monorepo#SPDXRef-DOCUMENT");
        assertThat(rootComponent.getName()).isEqualTo("acme-monorepo");
        assertThat(rootComponent.getType()).isEqualTo(Component.Type.APPLICATION);
        assertThat(bom.getComponents()).extracting(Component::getName).containsExactly("a", "b");
        assertThat(dependencyGraph(bom))
                .containsExactly(Map.entry(
                        "https://example.com/spdx/acme-monorepo#SPDXRef-DOCUMENT",
                        List.of(
                                "https://example.com/spdx/acme-monorepo#SPDXRef-Package-a",
                                "https://example.com/spdx/acme-monorepo#SPDXRef-Package-b")));
    }

    @ParameterizedTest
    @CsvSource({
        "DEPENDS_ON, a, b",
        "CONTAINS, a, b",
        "DEPENDENCY_OF, b, a",
        "CONTAINED_BY, b, a",
        "RUNTIME_DEPENDENCY_OF, b, a",
        "BUILD_DEPENDENCY_OF, b, a",
        "DEV_DEPENDENCY_OF, b, a"
    })
    void shouldConvertDependencyRelationships(String relationshipType, String dependent, String dependency)
            throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "https://example.com/ns",
                  "documentDescribes": ["SPDXRef-a"],
                  "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a"},
                    {"SPDXID": "SPDXRef-b", "name": "b"}
                  ],
                  "relationships": [
                    {
                      "spdxElementId": "SPDXRef-a",
                      "relationshipType": "%s",
                      "relatedSpdxElement": "SPDXRef-b"
                    }
                  ]
                }
                """.formatted(relationshipType).getBytes(StandardCharsets.UTF_8),
                BomFormat.SPDX_2_JSON);

        assertThat(dependencyGraph(convertedBom.bom()))
                .containsExactly(Map.entry(
                        "https://example.com/ns#SPDXRef-" + dependent,
                        List.of("https://example.com/ns#SPDXRef-" + dependency)));
    }

    @Test
    void shouldIgnoreRelationshipsThatAreNotDependencies() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "https://example.com/ns",
                  "documentDescribes": ["SPDXRef-a"],
                  "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a"},
                    {"SPDXID": "SPDXRef-b", "name": "b"}
                  ],
                  "relationships": [
                    {"spdxElementId": "SPDXRef-a", "relationshipType": "OTHER", "relatedSpdxElement": "SPDXRef-b"},
                    {"spdxElementId": "SPDXRef-a", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-File-1"}
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_2_JSON);

        assertThat(convertedBom.bom().getComponents())
                .extracting(Component::getName)
                .containsExactly("b");
        assertThat(convertedBom.bom().getDependencies()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource(
            delimiter = '|',
            nullValues = "null",
            value = {
                "MIT | Apache-2.0 | MIT",
                "NOASSERTION | Apache-2.0 | Apache-2.0",
                "NONE | NOASSERTION | null",
                "NOASSERTION | GPL-2.0-only AND DocumentRef-recipe-busybox:LicenseRef-bzip2-1.0.4 | "
                        + "GPL-2.0-only AND LicenseRef-bzip2-1.0.4"
            })
    void shouldPreferConcludedOverDeclaredLicense(
            String licenseConcluded, String licenseDeclared, String expectedExpression) throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "https://example.com/ns",
                  "documentDescribes": ["SPDXRef-a"],
                  "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a"},
                    {
                      "SPDXID": "SPDXRef-b",
                      "name": "b",
                      "licenseConcluded": "%s",
                      "licenseDeclared": "%s"
                    }
                  ]
                }
                """.formatted(licenseConcluded, licenseDeclared)
                        .getBytes(StandardCharsets.UTF_8),
                BomFormat.SPDX_2_JSON);

        assertThat(convertedBom.bom().getComponents()).satisfiesExactly(component -> {
            if (expectedExpression == null) {
                assertThat(component.getLicenses()).isNull();
            } else {
                assertThat(component.getLicenses().getExpression().getValue()).isEqualTo(expectedExpression);
            }
        });
    }

    @Test
    void shouldConnectComponentsThroughFiles() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "https://example.com/ns",
                  "documentDescribes": ["SPDXRef-a"],
                  "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a"},
                    {"SPDXID": "SPDXRef-b", "name": "b"}
                  ],
                  "files": [
                    {"SPDXID": "SPDXRef-File-1", "fileName": "./bin/a"}
                  ],
                  "relationships": [
                    {"spdxElementId": "SPDXRef-a", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-File-1"},
                    {"spdxElementId": "SPDXRef-File-1", "relationshipType": "DYNAMIC_LINK", "relatedSpdxElement": "SPDXRef-b"}
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_2_JSON);

        assertThat(dependencyGraph(convertedBom.bom()))
                .containsExactly(
                        Map.entry("https://example.com/ns#SPDXRef-a", List.of("https://example.com/ns#SPDXRef-b")));
    }

    @Test
    @Timeout(10)
    void shouldConnectManyComponentsThroughSharedFilesInLinearTime() throws Exception {
        // Every package contains the same file, which leads to many files.
        // Walking those files again for each package would take packages × files steps.
        final int packageCount = 20_000;
        final int fileCount = 20_000;
        final var packages = new StringJoiner(",");
        final var files = new StringJoiner(",");
        final var relationships = new StringJoiner(",");
        packages.add("{\"SPDXID\": \"SPDXRef-lib\", \"name\": \"lib\"}");
        files.add("{\"SPDXID\": \"SPDXRef-File-shared\", \"fileName\": \"./shared\"}");
        for (int i = 0; i < packageCount; i++) {
            packages.add("{\"SPDXID\": \"SPDXRef-pkg-%d\", \"name\": \"pkg-%d\"}".formatted(i, i));
            relationships.add(
                    "{\"spdxElementId\": \"SPDXRef-pkg-%d\", \"relationshipType\": \"CONTAINS\", \"relatedSpdxElement\": \"SPDXRef-File-shared\"}"
                            .formatted(i));
        }
        for (int i = 0; i < fileCount; i++) {
            files.add("{\"SPDXID\": \"SPDXRef-File-%d\", \"fileName\": \"./file-%d\"}".formatted(i, i));
            relationships.add(
                    "{\"spdxElementId\": \"SPDXRef-File-shared\", \"relationshipType\": \"DEPENDS_ON\", \"relatedSpdxElement\": \"SPDXRef-File-%d\"}"
                            .formatted(i));
            relationships.add(
                    "{\"spdxElementId\": \"SPDXRef-File-%d\", \"relationshipType\": \"DYNAMIC_LINK\", \"relatedSpdxElement\": \"SPDXRef-lib\"}"
                            .formatted(i));
        }

        final Bom bom = SpdxBomConverter.convert(
                        /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.3",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "documentNamespace": "https://example.com/ns",
                          "documentDescribes": ["SPDXRef-pkg-0"],
                          "packages": [%s],
                          "files": [%s],
                          "relationships": [%s]
                        }
                        """.formatted(packages, files, relationships)
                                .getBytes(StandardCharsets.UTF_8),
                        BomFormat.SPDX_2_JSON)
                .bom();

        assertThat(dependencyGraph(bom))
                .hasSize(packageCount)
                .allSatisfy((ref, dependencyRefs) ->
                        assertThat(dependencyRefs).containsExactly("https://example.com/ns#SPDXRef-lib"));
    }

    @Test
    void shouldSkipNonObjectGraphEntriesOfSpdx3Document() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    "https://example.com/some-iri",
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/package/lodash",
                      "name": "lodash"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_3_JSON_LD);

        assertThat(convertedBom.bom().getComponents())
                .extracting(Component::getName)
                .containsExactly("lodash");
    }

    @Test
    @Timeout(30)
    void shouldResolveRootElementsOfDeeplyNestedSpdx3Collections() throws Exception {
        final int nestedCollections = 50_000;
        final var graph = new StringBuilder();
        graph.append(/* language=JSON */ """
                {"type": "SpdxDocument", "spdxId": "https://example.com/document",
                 "rootElement": ["https://example.com/bundle/0"]}""");
        for (int i = 0; i < nestedCollections; i++) {
            final String rootElement = i + 1 < nestedCollections
                    ? "https://example.com/bundle/" + (i + 1)
                    : "https://example.com/package/lodash";
            graph.append(/* language=JSON */ """
                    ,{"type": "Bundle", "spdxId": "https://example.com/bundle/%d", "rootElement": ["%s"]}""".formatted(i, rootElement));
        }
        graph.append(/* language=JSON */ """
                ,{"type": "software_Package", "spdxId": "https://example.com/package/lodash", "name": "lodash"}""");

        final Bom bom = SpdxBomConverter.convert(
                        /* language=JSON */ """
                        {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [%s]}""".formatted(graph).getBytes(StandardCharsets.UTF_8),
                        BomFormat.SPDX_3_JSON_LD)
                .bom();

        assertThat(bom.getMetadata().getComponent().getName()).isEqualTo("lodash");
    }

    @Test
    void shouldConvertSpdx3Document() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    {
                      "type": "CreationInfo",
                      "@id": "_:creationinfo",
                      "specVersion": "3.0.1",
                      "created": "2024-01-02T03:04:05Z",
                      "createdBy": ["https://example.com/acme"],
                      "createdUsing": ["https://example.com/tool"]
                    },
                    {
                      "type": "Organization",
                      "spdxId": "https://example.com/acme",
                      "name": "Acme Inc.",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "Tool",
                      "spdxId": "https://example.com/tool",
                      "name": "acme-sbom-tool",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "SpdxDocument",
                      "spdxId": "https://example.com/document",
                      "name": "acme-app",
                      "creationInfo": "_:creationinfo",
                      "rootElement": ["https://example.com/sbom"]
                    },
                    {
                      "type": "software_Sbom",
                      "spdxId": "https://example.com/sbom",
                      "creationInfo": "_:creationinfo",
                      "rootElement": ["https://example.com/package/app"]
                    },
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/package/app",
                      "name": "acme-app",
                      "software_packageVersion": "1.0.0",
                      "software_primaryPurpose": "application",
                      "suppliedBy": "https://example.com/acme",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/package/lodash",
                      "name": "lodash",
                      "software_packageVersion": "4.17.21",
                      "software_packageUrl": "pkg:npm/lodash@4.17.21",
                      "software_primaryPurpose": "library",
                      "software_homePage": "https://lodash.com",
                      "software_copyrightText": "Copyright OpenJS Foundation",
                      "externalIdentifier": [
                        {
                          "type": "ExternalIdentifier",
                          "externalIdentifierType": "cpe23",
                          "identifier": "cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*"
                        }
                      ],
                      "verifiedUsing": [
                        {
                          "type": "Hash",
                          "algorithm": "sha256",
                          "hashValue": "6917b8f736fd8d1eea4b2d8c0fb4d81e0de2b4d6e2a7f8e8e7f6e0f9a4a1e1c3"
                        }
                      ],
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "software_File",
                      "spdxId": "https://example.com/file/index.js",
                      "name": "index.js",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "simplelicensing_LicenseExpression",
                      "spdxId": "https://example.com/license/mit-or-apache",
                      "simplelicensing_licenseExpression": "MIT OR Apache-2.0",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "Relationship",
                      "spdxId": "https://example.com/relationship/1",
                      "from": "https://example.com/package/app",
                      "to": ["https://example.com/package/lodash"],
                      "relationshipType": "dependsOn",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "Relationship",
                      "spdxId": "https://example.com/relationship/2",
                      "from": "https://example.com/package/lodash",
                      "to": ["https://example.com/file/index.js"],
                      "relationshipType": "contains",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "Relationship",
                      "spdxId": "https://example.com/relationship/3",
                      "from": "https://example.com/package/lodash",
                      "to": ["https://example.com/license/mit-or-apache"],
                      "relationshipType": "hasDeclaredLicense",
                      "creationInfo": "_:creationinfo"
                    },
                    {
                      "type": "Relationship",
                      "spdxId": "https://example.com/relationship/4",
                      "from": "https://example.com/package/app",
                      "to": ["https://spdx.org/licenses/Apache-2.0"],
                      "relationshipType": "hasConcludedLicense",
                      "creationInfo": "_:creationinfo"
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_3_JSON_LD);

        assertThat(convertedBom.specVersion()).isEqualTo("3.0.1");

        final Bom bom = convertedBom.bom();
        assertThat(bom.getSerialNumber()).isEqualTo("https://example.com/document");
        assertThat(bom.getMetadata().getTimestamp()).isEqualTo(Date.from(Instant.parse("2024-01-02T03:04:05Z")));
        assertThat(bom.getMetadata().getToolChoice().getComponents())
                .extracting(Component::getName)
                .containsExactly("acme-sbom-tool");

        final Component rootComponent = bom.getMetadata().getComponent();
        assertThat(rootComponent.getBomRef()).isEqualTo("https://example.com/package/app");
        assertThat(rootComponent.getName()).isEqualTo("acme-app");
        assertThat(rootComponent.getType()).isEqualTo(Component.Type.APPLICATION);
        assertThat(rootComponent.getSupplier().getName()).isEqualTo("Acme Inc.");
        assertThat(rootComponent.getLicenses().getExpression().getValue()).isEqualTo("Apache-2.0");

        assertThat(bom.getComponents()).satisfiesExactly(lodash -> {
            assertThat(lodash.getName()).isEqualTo("lodash");
            assertThat(lodash.getVersion()).isEqualTo("4.17.21");
            assertThat(lodash.getType()).isEqualTo(Component.Type.LIBRARY);
            assertThat(lodash.getPurl()).isEqualTo("pkg:npm/lodash@4.17.21");
            assertThat(lodash.getCpe()).isEqualTo("cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*");
            assertThat(lodash.getCopyright()).isEqualTo("Copyright OpenJS Foundation");
            assertThat(lodash.getLicenses().getExpression().getValue()).isEqualTo("MIT OR Apache-2.0");
            assertThat(lodash.getHashes()).extracting(Hash::getAlgorithm).containsExactly("SHA-256");
            assertThat(lodash.getExternalReferences())
                    .extracting(ExternalReference::getType, ExternalReference::getUrl)
                    .containsExactly(tuple(ExternalReference.Type.WEBSITE, "https://lodash.com"));
        });

        assertThat(dependencyGraph(bom))
                .containsExactly(
                        Map.entry("https://example.com/package/app", List.of("https://example.com/package/lodash")));
    }

    @Test
    void shouldMergeDocumentsOfYoctoArchive() throws Exception {
        final byte[] archive = tar(Map.of(
                "acme-image.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "acme-image",
                          "documentNamespace": "http://spdx.org/spdxdocs/acme-image",
                          "externalDocumentRefs": [
                            {
                              "externalDocumentId": "DocumentRef-busybox",
                              "spdxDocument": "http://spdx.org/spdxdocs/busybox"
                            },
                            {
                              "externalDocumentId": "DocumentRef-runtime-busybox",
                              "spdxDocument": "http://spdx.org/spdxdocs/runtime-busybox"
                            }
                          ],
                          "packages": [
                            {"SPDXID": "SPDXRef-Image-acme-image", "name": "acme-image", "versionInfo": "1.0"}
                          ],
                          "relationships": [
                            {
                              "spdxElementId": "SPDXRef-Image-acme-image",
                              "relationshipType": "CONTAINS",
                              "relatedSpdxElement": "DocumentRef-busybox:SPDXRef-Package-busybox"
                            },
                            {
                              "spdxElementId": "SPDXRef-Image-acme-image",
                              "relationshipType": "OTHER",
                              "relatedSpdxElement": "DocumentRef-runtime-busybox:SPDXRef-DOCUMENT"
                            }
                          ]
                        }
                        """,
                "busybox.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "busybox",
                          "documentNamespace": "http://spdx.org/spdxdocs/busybox",
                          "externalDocumentRefs": [
                            {
                              "externalDocumentId": "DocumentRef-recipe-busybox",
                              "spdxDocument": "http://spdx.org/spdxdocs/recipe-busybox"
                            }
                          ],
                          "packages": [
                            {"SPDXID": "SPDXRef-Package-busybox", "name": "busybox", "versionInfo": "1.36.1"}
                          ],
                          "relationships": [
                            {
                              "spdxElementId": "SPDXRef-DOCUMENT",
                              "relationshipType": "DESCRIBES",
                              "relatedSpdxElement": "SPDXRef-Package-busybox"
                            },
                            {
                              "spdxElementId": "SPDXRef-Package-busybox",
                              "relationshipType": "GENERATED_FROM",
                              "relatedSpdxElement": "DocumentRef-recipe-busybox:SPDXRef-Recipe-busybox"
                            }
                          ]
                        }
                        """,
                "libc6.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "libc6",
                          "documentNamespace": "http://spdx.org/spdxdocs/libc6",
                          "packages": [
                            {"SPDXID": "SPDXRef-Package-libc6", "name": "libc6", "versionInfo": "2.39"}
                          ]
                        }
                        """,
                "recipe-busybox.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "recipe-busybox",
                          "documentNamespace": "http://spdx.org/spdxdocs/recipe-busybox",
                          "packages": [
                            {
                              "SPDXID": "SPDXRef-Recipe-busybox",
                              "name": "busybox",
                              "versionInfo": "1.36.1",
                              "externalRefs": [
                                {
                                  "referenceCategory": "SECURITY",
                                  "referenceType": "http://spdx.org/rdf/references/cpe23Type",
                                  "referenceLocator": "cpe:2.3:*:*:busybox:1.36.1:*:*:*:*:*:*:*"
                                }
                              ]
                            }
                          ]
                        }
                        """,
                "runtime-busybox.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "runtime-busybox",
                          "documentNamespace": "http://spdx.org/spdxdocs/runtime-busybox",
                          "externalDocumentRefs": [
                            {
                              "externalDocumentId": "DocumentRef-package-busybox",
                              "spdxDocument": "http://spdx.org/spdxdocs/busybox"
                            },
                            {
                              "externalDocumentId": "DocumentRef-runtime-dependency-libc6",
                              "spdxDocument": "http://spdx.org/spdxdocs/libc6"
                            }
                          ],
                          "relationships": [
                            {
                              "spdxElementId": "SPDXRef-DOCUMENT",
                              "relationshipType": "AMENDS",
                              "relatedSpdxElement": "DocumentRef-package-busybox:SPDXRef-DOCUMENT"
                            },
                            {
                              "spdxElementId": "DocumentRef-runtime-dependency-libc6:SPDXRef-Package-libc6",
                              "relationshipType": "RUNTIME_DEPENDENCY_OF",
                              "relatedSpdxElement": "DocumentRef-package-busybox:SPDXRef-Package-busybox"
                            }
                          ]
                        }
                        """,
                "index.json", /* language=JSON */ """
                        {"documents": [{"filename": "busybox.spdx.json"}]}
                        """));

        final ConvertedBom convertedBom = SpdxBomConverter.convert(archive, BomFormat.SPDX_2_JSON_ARCHIVE);

        assertThat(convertedBom.specVersion()).isEqualTo("2.2");

        final Bom bom = convertedBom.bom();
        assertThat(bom.getMetadata().getComponent().getName()).isEqualTo("acme-image");
        assertThat(bom.getComponents())
                .extracting(Component::getName, Component::getVersion, Component::getCpe)
                .containsExactlyInAnyOrder(
                        tuple("busybox", "1.36.1", "cpe:2.3:*:*:busybox:1.36.1:*:*:*:*:*:*:*"),
                        tuple("libc6", "2.39", null));
        assertThat(dependencyGraph(bom))
                .containsOnly(
                        Map.entry(
                                "http://spdx.org/spdxdocs/acme-image#SPDXRef-Image-acme-image",
                                List.of("http://spdx.org/spdxdocs/busybox#SPDXRef-Package-busybox")),
                        Map.entry(
                                "http://spdx.org/spdxdocs/busybox#SPDXRef-Package-busybox",
                                List.of("http://spdx.org/spdxdocs/libc6#SPDXRef-Package-libc6")));
    }

    @Test
    void shouldMergePackagesOfYoctoArchiveGeneratedFromSameRecipe() throws Exception {
        final var files = new LinkedHashMap<String, String>();
        files.put("acme-image.spdx.json", /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.2",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "acme-image",
                  "documentNamespace": "http://spdx.org/spdxdocs/acme-image",
                  "externalDocumentRefs": [
                    {"externalDocumentId": "DocumentRef-opencv", "spdxDocument": "http://spdx.org/spdxdocs/opencv"}
                  ],
                  "packages": [
                    {"SPDXID": "SPDXRef-Image-acme-image", "name": "acme-image", "versionInfo": "1.0"}
                  ],
                  "relationships": [
                    {
                      "spdxElementId": "SPDXRef-Image-acme-image",
                      "relationshipType": "CONTAINS",
                      "relatedSpdxElement": "DocumentRef-opencv:SPDXRef-Package-libopencv-core"
                    },
                    {
                      "spdxElementId": "SPDXRef-Image-acme-image",
                      "relationshipType": "CONTAINS",
                      "relatedSpdxElement": "DocumentRef-opencv:SPDXRef-Package-python3-opencv"
                    },
                    {
                      "spdxElementId": "SPDXRef-Image-acme-image",
                      "relationshipType": "CONTAINS",
                      "relatedSpdxElement": "DocumentRef-opencv:SPDXRef-Package-libc6"
                    }
                  ]
                }
                """);
        files.put("opencv.spdx.json", /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.2",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "opencv",
                  "documentNamespace": "http://spdx.org/spdxdocs/opencv",
                  "packages": [
                    {
                      "SPDXID": "SPDXRef-Package-libopencv-core",
                      "name": "libopencv-core410",
                      "versionInfo": "4.10.0",
                      "checksums": [{"algorithm": "SHA256", "checksumValue": "%s"}]
                    },
                    {"SPDXID": "SPDXRef-Package-python3-opencv", "name": "python3-opencv", "versionInfo": "4.10.0"},
                    {"SPDXID": "SPDXRef-Package-libc6", "name": "libc6", "versionInfo": "2.39"},
                    {
                      "SPDXID": "SPDXRef-Recipe-opencv",
                      "name": "opencv",
                      "versionInfo": "4.10.0",
                      "sourceInfo": "CVEs fixed: CVE-2099-0001",
                      "externalRefs": [
                        {
                          "referenceCategory": "SECURITY",
                          "referenceType": "http://spdx.org/rdf/references/cpe23Type",
                          "referenceLocator": "cpe:2.3:*:*:opencv:4.10.0:*:*:*:*:*:*:*"
                        }
                      ]
                    }
                  ],
                  "relationships": [
                    {
                      "spdxElementId": "SPDXRef-Package-libopencv-core",
                      "relationshipType": "GENERATED_FROM",
                      "relatedSpdxElement": "SPDXRef-Recipe-opencv"
                    },
                    {
                      "spdxElementId": "SPDXRef-Package-python3-opencv",
                      "relationshipType": "GENERATED_FROM",
                      "relatedSpdxElement": "SPDXRef-Recipe-opencv"
                    },
                    {
                      "spdxElementId": "SPDXRef-Package-python3-opencv",
                      "relationshipType": "DEPENDS_ON",
                      "relatedSpdxElement": "SPDXRef-Package-libopencv-core"
                    },
                    {
                      "spdxElementId": "SPDXRef-Package-python3-opencv",
                      "relationshipType": "DEPENDS_ON",
                      "relatedSpdxElement": "SPDXRef-Package-libc6"
                    }
                  ]
                }
                """.formatted("a".repeat(64)));

        final Bom bom = SpdxBomConverter.convert(tar(files), BomFormat.SPDX_2_JSON_ARCHIVE)
                .bom();

        // Both packages inherit the CPE of the recipe. They become one component named after the recipe,
        // so that its vulnerabilities are not reported once per package.
        final String keptRef = "http://spdx.org/spdxdocs/opencv#SPDXRef-Package-libopencv-core";
        assertThat(bom.getComponents())
                .extracting(Component::getBomRef, Component::getName, Component::getCpe)
                .containsExactly(
                        tuple(keptRef, "opencv", "cpe:2.3:*:*:opencv:4.10.0:*:*:*:*:*:*:*"),
                        tuple("http://spdx.org/spdxdocs/opencv#SPDXRef-Package-libc6", "libc6", null));
        assertThat(bom.getComponents().getFirst().getHashes()).isNullOrEmpty();
        assertThat(bom.getComponents().getFirst().getProperties())
                .extracting(Property::getName, Property::getValue)
                .containsExactly(tuple("spdx:package", "libopencv-core410"), tuple("spdx:package", "python3-opencv"));
        assertThat(dependencyGraph(bom))
                .containsOnly(
                        Map.entry(
                                "http://spdx.org/spdxdocs/acme-image#SPDXRef-Image-acme-image",
                                List.of(keptRef, "http://spdx.org/spdxdocs/opencv#SPDXRef-Package-libc6")),
                        Map.entry(keptRef, List.of("http://spdx.org/spdxdocs/opencv#SPDXRef-Package-libc6")));
        assertThat(bom.getVulnerabilities())
                .extracting(Vulnerability::getId, SpdxBomConverterTest::affectedRefs)
                .containsExactly(tuple("CVE-2099-0001", List.of(keptRef)));
    }

    @Test
    void shouldMergePackagesOfSpdx3DocumentWithSameCpe() throws Exception {
        // Mirrors the SPDX 3 documents of older Yocto releases: the packages built from one recipe
        // carry the CPE of the recipe, without PURL, and the recipe is not described.
        final Bom bom = SpdxBomConverter.convert(
                        /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    {
                      "type": "SpdxDocument",
                      "spdxId": "https://example.com/document",
                      "rootElement": ["https://example.com/image"]
                    },
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/image",
                      "name": "acme-image"
                    },
                    %s,
                    %s,
                    {
                      "type": "Relationship",
                      "spdxId": "https://example.com/relationship/image-contains",
                      "relationshipType": "contains",
                      "from": "https://example.com/image",
                      "to": ["https://example.com/package/busybox-syslog", "https://example.com/package/busybox"]
                    }
                  ]
                }
                """.formatted(busyboxPackage("busybox-syslog"), busyboxPackage("busybox"))
                                .getBytes(StandardCharsets.UTF_8),
                        BomFormat.SPDX_3_JSON_LD)
                .bom();

        // The package named like the product of the CPE is kept.
        assertThat(bom.getComponents())
                .extracting(Component::getBomRef, Component::getName)
                .containsExactly(tuple("https://example.com/package/busybox", "busybox"));
        assertThat(bom.getComponents().getFirst().getProperties())
                .extracting(Property::getValue)
                .containsExactly("busybox-syslog", "busybox");
        assertThat(dependencyGraph(bom))
                .containsOnly(Map.entry("https://example.com/image", List.of("https://example.com/package/busybox")));
    }

    @Test
    void shouldNotMergePackagesWithSameIdentifierButDifferentVersions() throws Exception {
        final Bom bom = SpdxBomConverter.convert(
                        /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "acme-app",
                  "documentNamespace": "https://example.com/acme-app",
                  "packages": [
                    %s,
                    %s,
                    %s,
                    %s
                  ]
                }
                """.formatted(
                                        packageWithExternalRef(
                                                "foo-1", "1.0", "PACKAGE-MANAGER", "purl", "pkg:npm/foo"),
                                        packageWithExternalRef(
                                                "foo-2", "2.0", "PACKAGE-MANAGER", "purl", "pkg:npm/foo"),
                                        packageWithExternalRef(
                                                "bar-1",
                                                "1.0",
                                                "SECURITY",
                                                "cpe23Type",
                                                "cpe:2.3:a:acme:bar:*:*:*:*:*:*:*:*"),
                                        packageWithExternalRef(
                                                "bar-2",
                                                "2.0",
                                                "SECURITY",
                                                "cpe23Type",
                                                "cpe:2.3:a:acme:bar:*:*:*:*:*:*:*:*"))
                                .getBytes(StandardCharsets.UTF_8),
                        BomFormat.SPDX_2_JSON)
                .bom();

        assertThat(bom.getComponents())
                .extracting(Component::getBomRef)
                .containsExactlyInAnyOrder(
                        "https://example.com/acme-app#SPDXRef-foo-1",
                        "https://example.com/acme-app#SPDXRef-foo-2",
                        "https://example.com/acme-app#SPDXRef-bar-1",
                        "https://example.com/acme-app#SPDXRef-bar-2");
    }

    @Test
    void shouldMergePackagesWithSameIdentityOfDocumentWithoutDescribesRelationship() throws Exception {
        // Without DESCRIBES, every package is a root of the document.
        // Like Yocto, the binary packages of the opencv recipe carry the CPE of the recipe.
        final Bom bom = SpdxBomConverter.convert(
                        /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "acme-image",
                  "documentNamespace": "https://example.com/acme-image",
                  "packages": [
                    %s,
                    %s,
                    %s
                  ]
                }
                """.formatted(
                                        packageWithExternalRef(
                                                "libopencv-core410",
                                                "4.10.0",
                                                "SECURITY",
                                                "cpe23Type",
                                                "cpe:2.3:*:*:opencv:4.10.0:*:*:*:*:*:*:*"),
                                        packageWithExternalRef(
                                                "libopencv-imgproc410",
                                                "4.10.0",
                                                "SECURITY",
                                                "cpe23Type",
                                                "cpe:2.3:*:*:opencv:4.10.0:*:*:*:*:*:*:*"),
                                        packageWithExternalRef(
                                                "zlib",
                                                "1.3.1",
                                                "SECURITY",
                                                "cpe23Type",
                                                "cpe:2.3:*:*:zlib:1.3.1:*:*:*:*:*:*:*"))
                                .getBytes(StandardCharsets.UTF_8),
                        BomFormat.SPDX_2_JSON)
                .bom();

        assertThat(bom.getComponents())
                .extracting(Component::getBomRef)
                .containsExactlyInAnyOrder(
                        "https://example.com/acme-image#SPDXRef-libopencv-core410",
                        "https://example.com/acme-image#SPDXRef-zlib");
        assertThat(dependencyGraph(bom))
                .containsExactly(Map.entry(
                        "https://example.com/acme-image#SPDXRef-DOCUMENT",
                        List.of(
                                "https://example.com/acme-image#SPDXRef-libopencv-core410",
                                "https://example.com/acme-image#SPDXRef-zlib")));
    }

    private static String packageWithExternalRef(
            String id, String version, String category, String type, String locator) {
        return /* language=JSON */ """
                {
                  "SPDXID": "SPDXRef-%s",
                  "name": "%s",
                  "versionInfo": "%s",
                  "externalRefs": [{"referenceCategory": "%s", "referenceType": "%s", "referenceLocator": "%s"}]
                }""".formatted(id, id, version, category, type, locator);
    }

    private static String busyboxPackage(String name) {
        return /* language=JSON */ """
                {
                  "type": "software_Package",
                  "spdxId": "https://example.com/package/%s",
                  "name": "%s",
                  "software_packageVersion": "1.36.1",
                  "software_primaryPurpose": "install",
                  "externalIdentifier": [
                    {
                      "type": "ExternalIdentifier",
                      "externalIdentifierType": "cpe23",
                      "identifier": "cpe:2.3:*:*:busybox:1.36.1:*:*:*:*:*:*:*"
                    }
                  ]
                }""".formatted(name, name);
    }

    @Test
    void shouldSkipArchiveEntriesThatAreNotSpdxDocuments() throws Exception {
        final var files = new LinkedHashMap<String, String>();
        files.put("notes.json", "this is not JSON");
        files.put("list.json", "[]");
        files.put("busybox.spdx.json", /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.2",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "http://spdx.org/spdxdocs/busybox",
                  "packages": [{"SPDXID": "SPDXRef-Package-busybox", "name": "busybox"}]
                }
                """);

        final ConvertedBom convertedBom = SpdxBomConverter.convert(tar(files), BomFormat.SPDX_2_JSON_ARCHIVE);

        assertThat(convertedBom.bom().getMetadata().getComponent().getName()).isEqualTo("busybox");
    }

    @Test
    void shouldThrowWhenArchiveContainsNoSpdxDocument() throws Exception {
        final byte[] archive = tar(Map.of("index.json", /* language=JSON */ """
                {"documents": []}
                """));

        assertThatExceptionOfType(IllegalArgumentException.class)
                .isThrownBy(() -> SpdxBomConverter.convert(archive, BomFormat.SPDX_2_JSON_ARCHIVE))
                .withMessage("Archive does not contain any SPDX 2 JSON document");
    }

    @Test
    void shouldConvertVexRelationshipsOfSpdx3Document() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                  "@graph": [
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/recipe/busybox",
                      "name": "busybox",
                      "software_packageVersion": "1.36.1",
                      "software_primaryPurpose": "specification"
                    },
                    {
                      "type": "software_Package",
                      "spdxId": "https://example.com/package/busybox",
                      "name": "busybox",
                      "software_packageVersion": "1.36.1",
                      "software_primaryPurpose": "install"
                    },
                    {
                      "type": "LifecycleScopedRelationship",
                      "spdxId": "https://example.com/relationship/generates",
                      "relationshipType": "generates",
                      "scope": "build",
                      "from": "https://example.com/recipe/busybox",
                      "to": ["https://example.com/package/busybox"]
                    },
                    {
                      "type": "security_Vulnerability",
                      "spdxId": "https://example.com/vulnerability/1",
                      "externalIdentifier": [
                        {"type": "ExternalIdentifier", "externalIdentifierType": "securityOther", "identifier": "ACME-1"},
                        {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2099-0001"}
                      ]
                    },
                    {
                      "type": "security_Vulnerability",
                      "spdxId": "https://example.com/vulnerability/2",
                      "externalIdentifier": [
                        {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2099-0002"}
                      ]
                    },
                    {
                      "type": "security_Vulnerability",
                      "spdxId": "https://example.com/vulnerability/3",
                      "externalIdentifier": [
                        {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2099-0003"}
                      ]
                    },
                    {
                      "type": "security_Vulnerability",
                      "spdxId": "https://example.com/vulnerability/4",
                      "name": "ACME-2099-0004"
                    },
                    {
                      "type": "security_VexNotAffectedVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/not-affected",
                      "relationshipType": "doesNotAffect",
                      "from": "https://example.com/vulnerability/1",
                      "to": ["https://example.com/recipe/busybox"],
                      "security_justificationType": "vulnerableCodeNotPresent",
                      "security_statusNotes": "not-applicable-platform",
                      "security_impactStatement": "Ubuntu specific code"
                    },
                    {
                      "type": "security_VexNotAffectedVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/not-affected-file",
                      "relationshipType": "doesNotAffect",
                      "from": "https://example.com/vulnerability/1",
                      "to": ["https://example.com/file/busybox"]
                    },
                    {
                      "type": "security_VexFixedVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/fixed",
                      "relationshipType": "fixedIn",
                      "from": "https://example.com/vulnerability/2",
                      "to": ["https://example.com/recipe/busybox"],
                      "security_statusNotes": "fix-file-included"
                    },
                    {
                      "type": "security_VexFixedVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/fixed-assessed-element",
                      "relationshipType": "fixedIn",
                      "from": "https://example.com/vulnerability/4",
                      "to": ["https://example.com/recipe/busybox"],
                      "security_assessedElement": "https://example.com/package/busybox"
                    },
                    {
                      "type": "security_VexNotAffectedVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/withdrawn",
                      "relationshipType": "doesNotAffect",
                      "from": "https://example.com/vulnerability/3",
                      "to": ["https://example.com/recipe/busybox"],
                      "security_withdrawnTime": "2024-02-01T00:00:00Z"
                    },
                    {
                      "type": "security_VexAffectedVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/affected",
                      "relationshipType": "affects",
                      "from": "https://example.com/vulnerability/3",
                      "to": ["https://example.com/recipe/busybox"],
                      "security_actionStatement": "Upgrade to 1.37.0"
                    },
                    {
                      "type": "security_VexUnderInvestigationVulnAssessmentRelationship",
                      "spdxId": "https://example.com/vex/under-investigation",
                      "relationshipType": "underInvestigationFor",
                      "from": "https://example.com/vulnerability/3",
                      "to": ["https://example.com/recipe/busybox"]
                    }
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_3_JSON_LD);

        assertThat(convertedBom.bom().getVulnerabilities())
                .extracting(
                        Vulnerability::getId,
                        vuln -> vuln.getSource() != null ? vuln.getSource().getName() : null,
                        vuln -> vuln.getAnalysis().getState(),
                        vuln -> vuln.getAnalysis().getJustification(),
                        vuln -> vuln.getAnalysis().getDetail(),
                        SpdxBomConverterTest::affectedRefs)
                .containsExactly(
                        tuple(
                                "CVE-2099-0001",
                                "NVD",
                                Vulnerability.Analysis.State.NOT_AFFECTED,
                                Vulnerability.Analysis.Justification.CODE_NOT_PRESENT,
                                "not-applicable-platform\nUbuntu specific code",
                                List.of("https://example.com/recipe/busybox")),
                        tuple(
                                "CVE-2099-0002",
                                "NVD",
                                Vulnerability.Analysis.State.RESOLVED,
                                null,
                                "fix-file-included",
                                List.of("https://example.com/recipe/busybox")),
                        // Withdrawn, affects, and under investigation statements of CVE-2099-0003 are not imported.
                        tuple(
                                "ACME-2099-0004",
                                null,
                                Vulnerability.Analysis.State.RESOLVED,
                                null,
                                null,
                                List.of("https://example.com/package/busybox")));
    }

    @Test
    void shouldApplyFixedCvesOfYoctoRecipeToPackagesGeneratedFromIt() throws Exception {
        final byte[] archive = tar(Map.of(
                "acme-image.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "acme-image",
                          "documentNamespace": "http://spdx.org/spdxdocs/acme-image",
                          "externalDocumentRefs": [
                            {
                              "externalDocumentId": "DocumentRef-busybox",
                              "spdxDocument": "http://spdx.org/spdxdocs/busybox"
                            }
                          ],
                          "packages": [
                            {"SPDXID": "SPDXRef-Image-acme-image", "name": "acme-image", "versionInfo": "1.0"}
                          ],
                          "relationships": [
                            {
                              "spdxElementId": "SPDXRef-Image-acme-image",
                              "relationshipType": "CONTAINS",
                              "relatedSpdxElement": "DocumentRef-busybox:SPDXRef-Package-busybox"
                            }
                          ]
                        }
                        """,
                "busybox.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "busybox",
                          "documentNamespace": "http://spdx.org/spdxdocs/busybox",
                          "externalDocumentRefs": [
                            {
                              "externalDocumentId": "DocumentRef-recipe-busybox",
                              "spdxDocument": "http://spdx.org/spdxdocs/recipe-busybox"
                            }
                          ],
                          "packages": [
                            {"SPDXID": "SPDXRef-Package-busybox", "name": "busybox", "versionInfo": "1.36.1"}
                          ],
                          "relationships": [
                            {
                              "spdxElementId": "SPDXRef-Package-busybox",
                              "relationshipType": "GENERATED_FROM",
                              "relatedSpdxElement": "DocumentRef-recipe-busybox:SPDXRef-Recipe-busybox"
                            }
                          ]
                        }
                        """,
                "recipe-busybox.spdx.json", /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.2",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "name": "recipe-busybox",
                          "documentNamespace": "http://spdx.org/spdxdocs/recipe-busybox",
                          "packages": [
                            {
                              "SPDXID": "SPDXRef-Recipe-busybox",
                              "name": "busybox",
                              "versionInfo": "1.36.1",
                              "sourceInfo": "CVEs fixed: CVE-2099-0001 CVE-2099-0002"
                            }
                          ]
                        }
                        """));

        final Bom bom =
                SpdxBomConverter.convert(archive, BomFormat.SPDX_2_JSON_ARCHIVE).bom();

        // The recipe is not part of the image, so its statements apply to the package built from it.
        assertThat(bom.getComponents())
                .extracting(Component::getBomRef)
                .containsExactly("http://spdx.org/spdxdocs/busybox#SPDXRef-Package-busybox");
        assertThat(bom.getVulnerabilities())
                .extracting(
                        Vulnerability::getId,
                        vuln -> vuln.getSource().getName(),
                        vuln -> vuln.getAnalysis().getState(),
                        vuln -> vuln.getAnalysis().getDetail(),
                        SpdxBomConverterTest::affectedRefs)
                .containsExactly(
                        tuple(
                                "CVE-2099-0001",
                                "NVD",
                                Vulnerability.Analysis.State.RESOLVED,
                                "Fixed according to the SPDX document (sourceInfo: CVEs fixed)",
                                List.of("http://spdx.org/spdxdocs/busybox#SPDXRef-Package-busybox")),
                        tuple(
                                "CVE-2099-0002",
                                "NVD",
                                Vulnerability.Analysis.State.RESOLVED,
                                "Fixed according to the SPDX document (sourceInfo: CVEs fixed)",
                                List.of("http://spdx.org/spdxdocs/busybox#SPDXRef-Package-busybox")));
    }

    @Test
    void shouldApplyStatementsAboutDescribedPackageToWholeProject() throws Exception {
        final Bom bom = SpdxBomConverter.convert(
                        /* language=JSON */ """
                        {
                          "spdxVersion": "SPDX-2.3",
                          "SPDXID": "SPDXRef-DOCUMENT",
                          "documentNamespace": "https://example.com/ns",
                          "documentDescribes": ["SPDXRef-app"],
                          "packages": [
                            {"SPDXID": "SPDXRef-app", "name": "app", "sourceInfo": "cves fixed: cve-2099-0001"},
                            {"SPDXID": "SPDXRef-lib", "name": "lib"}
                          ]
                        }
                        """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_2_JSON)
                .bom();

        // Statements about the metadata component apply to every component of the project, as in CycloneDX VEX.
        assertThat(bom.getMetadata().getComponent().getBomRef()).isEqualTo("https://example.com/ns#SPDXRef-app");
        assertThat(bom.getVulnerabilities())
                .extracting(Vulnerability::getId, SpdxBomConverterTest::affectedRefs)
                .containsExactly(tuple("CVE-2099-0001", List.of("https://example.com/ns#SPDXRef-app")));
    }

    @Test
    void shouldNotAddVulnerabilitiesWhenDocumentHasNoVulnerabilityStatements() throws Exception {
        final ConvertedBom convertedBom = SpdxBomConverter.convert(
                /* language=JSON */ """
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "documentNamespace": "https://example.com/ns",
                  "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "a", "sourceInfo": "built from git"}
                  ]
                }
                """.getBytes(StandardCharsets.UTF_8), BomFormat.SPDX_2_JSON);

        assertThat(convertedBom.bom().getVulnerabilities()).isNull();
    }

    private static List<String> affectedRefs(Vulnerability vulnerability) {
        return vulnerability.getAffects().stream()
                .map(Vulnerability.Affect::getRef)
                .toList();
    }

    private static Map<String, List<String>> dependencyGraph(Bom bom) {
        final var graph = new LinkedHashMap<String, List<String>>();
        for (final Dependency dependency : bom.getDependencies()) {
            graph.put(
                    dependency.getRef(),
                    dependency.getDependencies().stream()
                            .map(Dependency::getRef)
                            .toList());
        }

        return graph;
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
