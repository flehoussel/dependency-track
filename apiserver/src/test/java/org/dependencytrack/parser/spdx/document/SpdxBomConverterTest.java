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

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.ExternalReference;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.Property;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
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
}
