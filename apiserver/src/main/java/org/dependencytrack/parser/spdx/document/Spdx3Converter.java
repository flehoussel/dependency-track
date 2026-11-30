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

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.ExternalReference;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.License;
import org.cyclonedx.model.LicenseChoice;
import org.cyclonedx.model.license.Expression;
import org.cyclonedx.model.vulnerability.Vulnerability;
import org.dependencytrack.parser.spdx.document.BomAssembler.VulnerabilityAssessment;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.dependencytrack.parser.spdx.document.SpdxMappings.addExternalReference;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.applyIdentifiers;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.assertedOrNull;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.mapSpdx3Hash;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.mapSpdx3Purpose;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.organizationalEntity;

/// Converts an SPDX 3.0 JSON-LD document into a CycloneDX BOM.
///
/// The `@graph` array is streamed, and only elements relevant for the conversion are retained.
/// Files and snippets, which make up most of the elements in build-generated SBOMs, are skipped.
final class Spdx3Converter {

    private static final Logger LOGGER = LoggerFactory.getLogger(Spdx3Converter.class);
    private static final JsonMapper JSON_MAPPER = new JsonMapper();

    private static final Set<String> PACKAGE_TYPES =
            Set.of("software_Package", "ai_AIPackage", "dataset_DatasetPackage");
    private static final Set<String> RELATIONSHIP_TYPES = Set.of("Relationship", "LifecycleScopedRelationship");
    private static final Set<String> COLLECTION_TYPES =
            Set.of("SpdxDocument", "software_Sbom", "Bom", "Bundle", "ElementCollection");
    private static final Set<String> RETAINED_TYPES = Set.of(
            "CreationInfo",
            "Tool",
            "Agent",
            "Person",
            "Organization",
            "SoftwareAgent",
            "simplelicensing_LicenseExpression",
            "expandedlicensing_ListedLicense",
            "expandedlicensing_CustomLicense",
            "security_Vulnerability");

    /// VEX relationships from a vulnerability to the elements it does not affect,
    /// mapped to the analysis state they assert.
    ///
    /// `affects` and `underInvestigationFor` are not imported. Producers such as the Yocto Project
    /// emit them for every unpatched vulnerability, and applying them would overwrite analyses
    /// that users already made.
    private static final Map<String, Vulnerability.Analysis.State> VEX_STATES_BY_RELATIONSHIP_TYPE = Map.of(
            "doesNotAffect", Vulnerability.Analysis.State.NOT_AFFECTED,
            "fixedIn", Vulnerability.Analysis.State.RESOLVED);

    private static final Map<String, Vulnerability.Analysis.Justification> VEX_JUSTIFICATIONS = Map.of(
            "componentNotPresent", Vulnerability.Analysis.Justification.CODE_NOT_PRESENT,
            "vulnerableCodeNotPresent", Vulnerability.Analysis.Justification.CODE_NOT_PRESENT,
            "vulnerableCodeNotInExecutePath", Vulnerability.Analysis.Justification.CODE_NOT_REACHABLE,
            "vulnerableCodeCannotBeControlledByAdversary", Vulnerability.Analysis.Justification.REQUIRES_ENVIRONMENT,
            "inlineMitigationsAlreadyExist", Vulnerability.Analysis.Justification.PROTECTED_BY_MITIGATING_CONTROL);

    /// Relationships from a package to the packages generated from it, e.g. from a recipe to its binary packages.
    private static final String GENERATES = "generates";

    /// Relationships where `from` depends on, or contains, each of `to`.
    private static final Set<String> DEPENDENCY_RELATIONSHIP_TYPES = Set.of(
            "dependsOn",
            "contains",
            "hasDynamicLink",
            "hasStaticLink",
            "hasOptionalDependency",
            "hasProvidedDependency",
            "hasPrerequisite");
    private static final String CONCLUDED_LICENSE = "hasConcludedLicense";
    private static final String DECLARED_LICENSE = "hasDeclaredLicense";

    private static final List<String> LISTED_LICENSE_PREFIXES =
            List.of("https://spdx.org/licenses/", "http://spdx.org/licenses/");

    private final Map<String, JsonNode> elementsById = new HashMap<>();
    private final List<JsonNode> packages = new ArrayList<>();
    private final List<JsonNode> relationships = new ArrayList<>();
    private final List<JsonNode> vexRelationships = new ArrayList<>();
    private final List<JsonNode> collections = new ArrayList<>();

    private Spdx3Converter() {}

    static ConvertedBom convert(byte[] bytes) throws IOException {
        final var converter = new Spdx3Converter();
        converter.readElements(bytes);
        return converter.convert();
    }

    private void readElements(byte[] bytes) throws IOException {
        try (final JsonParser parser = JSON_MAPPER.createParser(bytes)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                throw new IOException("Expected an SPDX 3 JSON-LD document to be a JSON object");
            }

            final ObjectNode topLevelFields = JSON_MAPPER.createObjectNode();
            boolean hasGraph = false;
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                final String fieldName = parser.currentName();
                parser.nextToken();
                if ("@graph".equals(fieldName) && parser.currentToken() == JsonToken.START_ARRAY) {
                    hasGraph = true;
                    JsonToken token;
                    while ((token = parser.nextToken()) != JsonToken.END_ARRAY && token != null) {
                        if (token == JsonToken.START_OBJECT) {
                            retainIfRelevant(parser.readValueAsTree());
                        } else {
                            // E.g. bare IRIs, which carry no information on their own.
                            parser.skipChildren();
                        }
                    }
                } else {
                    topLevelFields.set(fieldName, parser.readValueAsTree());
                }
            }

            // Without @graph, the document consists of a single element.
            if (!hasGraph) {
                retainIfRelevant(topLevelFields);
            }
        }
    }

    private void retainIfRelevant(JsonNode element) {
        final String type = typeOf(element);
        if (type == null) {
            return;
        }

        if (PACKAGE_TYPES.contains(type)) {
            packages.add(element);
        } else if (COLLECTION_TYPES.contains(type)) {
            collections.add(element);
        } else if (RELATIONSHIP_TYPES.contains(type)) {
            final String relationshipType = element.path("relationshipType").asText();
            if (!DEPENDENCY_RELATIONSHIP_TYPES.contains(relationshipType)
                    && !CONCLUDED_LICENSE.equals(relationshipType)
                    && !DECLARED_LICENSE.equals(relationshipType)
                    && !GENERATES.equals(relationshipType)) {
                return;
            }

            relationships.add(element);
        } else if (type.startsWith("security_Vex")
                && VEX_STATES_BY_RELATIONSHIP_TYPE.containsKey(
                        element.path("relationshipType").asText())) {
            vexRelationships.add(element);
        } else if (!RETAINED_TYPES.contains(type)) {
            return;
        }

        final String id = idOf(element);
        if (id != null) {
            elementsById.put(id, element);
        }
    }

    private ConvertedBom convert() {
        final JsonNode document = collections.stream()
                .filter(collection -> "SpdxDocument".equals(typeOf(collection)))
                .findFirst()
                .orElse(null);
        final String documentId = document != null ? idOf(document) : null;
        final JsonNode creationInfo = document != null ? resolve(document.get("creationInfo")) : null;

        final var assembler = new BomAssembler(documentId != null ? documentId : "urn:spdx-document");
        assembler.setDocumentName(document != null ? textOrNull(document, "name") : null);
        assembler.setSerialNumber(documentId);
        assembler.setTimestamp(parseTimestamp(creationInfo));
        addToolNames(assembler, creationInfo);

        final var concludedLicenseByRef = new HashMap<String, JsonNode>();
        final var declaredLicenseByRef = new HashMap<String, JsonNode>();
        for (final JsonNode relationship : relationships) {
            final String fromRef = idOf(relationship.get("from"));
            if (fromRef == null) {
                continue;
            }

            final String relationshipType =
                    relationship.path("relationshipType").asText();
            for (final JsonNode toNode : arrayOf(relationship.get("to"))) {
                final String toRef = idOf(toNode);
                if (toRef == null) {
                    continue;
                }

                switch (relationshipType) {
                    case CONCLUDED_LICENSE -> concludedLicenseByRef.putIfAbsent(fromRef, toNode);
                    case DECLARED_LICENSE -> declaredLicenseByRef.putIfAbsent(fromRef, toNode);
                    case GENERATES -> assembler.addGeneratedFrom(toRef, fromRef);
                    default -> assembler.addDependency(fromRef, toRef);
                }
            }
        }

        addVulnerabilityAssessments(assembler);

        final boolean buildSbom = isBuildSbom();
        final Set<String> rootRefs = rootRefs(document);
        int packagesWithAmbiguousIdentity = 0;
        for (final JsonNode pkg : packages) {
            final String ref = idOf(pkg);
            if (ref == null) {
                continue;
            }

            // Build SBOMs describe the source archives a build uses. They carry no identity to match vulnerabilities.
            if (buildSbom && !rootRefs.contains(ref) && "source".equals(textOrNull(pkg, "software_primaryPurpose"))) {
                continue;
            }

            final var component = new Component();
            component.setBomRef(ref);
            if (applyIdentifiers(
                    component,
                    textOrNull(pkg, "name"),
                    textOrNull(pkg, "software_packageVersion"),
                    purlsOf(pkg),
                    externalIdentifiers(pkg, "cpe23", "cpe22"))) {
                packagesWithAmbiguousIdentity++;
            }

            component.setType(mapSpdx3Purpose(textOrNull(pkg, "software_primaryPurpose")));
            component.setSupplier(organizationalEntity(agentName(pkg.get("suppliedBy"))));
            final String description = assertedOrNull(textOrNull(pkg, "description"));
            component.setDescription(description != null ? description : assertedOrNull(textOrNull(pkg, "summary")));
            component.setCopyright(assertedOrNull(textOrNull(pkg, "software_copyrightText")));
            addExternalReference(component, ExternalReference.Type.WEBSITE, textOrNull(pkg, "software_homePage"));
            addExternalReference(
                    component, ExternalReference.Type.DISTRIBUTION, textOrNull(pkg, "software_downloadLocation"));

            for (final JsonNode integrityMethod : arrayOf(pkg.get("verifiedUsing"))) {
                final Hash hash = mapSpdx3Hash(
                        textOrNull(integrityMethod, "algorithm"), textOrNull(integrityMethod, "hashValue"));
                if (hash != null) {
                    component.addHash(hash);
                }
            }

            LicenseChoice licenseChoice = convertLicense(concludedLicenseByRef.get(ref));
            if (licenseChoice == null) {
                licenseChoice = convertLicense(declaredLicenseByRef.get(ref));
            }
            component.setLicenses(licenseChoice);

            assembler.addComponent(component);
        }

        for (final String rootRef : rootRefs) {
            assembler.addRootRef(rootRef);
        }

        // Build SBOMs also describe the inputs of the build, like recipes and build tools.
        // Packages of the artifact are required, the others are kept as excluded.
        assembler.setPruneUnreachable(buildSbom);
        assembler.setKeepUnreachableAsExcluded(buildSbom);

        if (packagesWithAmbiguousIdentity > 0) {
            LOGGER.info(
                    "{} SPDX packages carry more than one PURL or CPE; The first valid one of each was used",
                    packagesWithAmbiguousIdentity);
        }

        final String specVersion = creationInfo != null ? textOrNull(creationInfo, "specVersion") : null;
        return new ConvertedBom(assembler.build(), specVersion);
    }

    private void addVulnerabilityAssessments(BomAssembler assembler) {
        for (final JsonNode vexRelationship : vexRelationships) {
            final Vulnerability.Analysis.State state = VEX_STATES_BY_RELATIONSHIP_TYPE.get(
                    vexRelationship.path("relationshipType").asText());
            final String vulnId = vulnerabilityId(resolve(vexRelationship.get("from")));
            if (state == null || vulnId == null || textOrNull(vexRelationship, "security_withdrawnTime") != null) {
                continue;
            }

            final String justificationType = textOrNull(vexRelationship, "security_justificationType");
            final Vulnerability.Analysis.Justification justification =
                    justificationType != null ? VEX_JUSTIFICATIONS.get(justificationType) : null;
            final String detail = vexDetail(vexRelationship);

            // The assessed element, if any, is the part of the related software that the statement is about.
            final String assessedElementRef = idOf(vexRelationship.get("security_assessedElement"));
            final List<String> targetRefs = assessedElementRef != null
                    ? List.of(assessedElementRef)
                    : arrayOf(vexRelationship.get("to")).stream()
                            .map(Spdx3Converter::idOf)
                            .filter(Objects::nonNull)
                            .toList();
            for (final String targetRef : targetRefs) {
                assembler.addVulnerabilityAssessment(
                        new VulnerabilityAssessment(vulnId, targetRef, state, justification, detail));
            }
        }
    }

    /// The ID of a vulnerability is its CVE identifier, or else any other identifier, or else its name.
    private static @Nullable String vulnerabilityId(@Nullable JsonNode vulnerability) {
        if (vulnerability == null) {
            return null;
        }

        String otherId = null;
        for (final JsonNode externalIdentifier : arrayOf(vulnerability.get("externalIdentifier"))) {
            final String identifier = assertedOrNull(textOrNull(externalIdentifier, "identifier"));
            if (identifier == null) {
                continue;
            }
            if ("cve".equals(textOrNull(externalIdentifier, "externalIdentifierType"))) {
                return identifier;
            }
            if (otherId == null) {
                otherId = identifier;
            }
        }

        return otherId != null ? otherId : assertedOrNull(textOrNull(vulnerability, "name"));
    }

    private static @Nullable String vexDetail(JsonNode vexRelationship) {
        final var statements = new ArrayList<String>();
        for (final String fieldName :
                List.of("security_statusNotes", "security_impactStatement", "security_actionStatement")) {
            final String statement = assertedOrNull(textOrNull(vexRelationship, fieldName));
            if (statement != null) {
                statements.add(statement);
            }
        }

        return statements.isEmpty() ? null : String.join("\n", statements);
    }

    private boolean isBuildSbom() {
        return collections.stream()
                .filter(collection -> "software_Sbom".equals(typeOf(collection)))
                .flatMap(sbom -> arrayOf(sbom.get("software_sbomType")).stream())
                .anyMatch(sbomType -> "build".equals(sbomType.asText()));
    }

    /// Resolves the packages that the document is about.
    ///
    /// The root elements of an `SpdxDocument` are usually SBOMs, whose own root elements are the packages.
    private Set<String> rootRefs(@Nullable JsonNode document) {
        final var rootRefs = new LinkedHashSet<String>();
        final var visitedCollectionRefs = new LinkedHashSet<String>();

        final List<JsonNode> startCollections = document != null
                ? List.of(document)
                : collections.stream()
                        .filter(collection -> "software_Sbom".equals(typeOf(collection)))
                        .toList();
        for (final JsonNode collection : startCollections) {
            collectRootRefs(collection, rootRefs, visitedCollectionRefs);
        }

        return rootRefs;
    }

    private void collectRootRefs(JsonNode collection, Set<String> rootRefs, Set<String> visitedCollectionRefs) {
        final String collectionId = idOf(collection);
        if (collectionId != null && !visitedCollectionRefs.add(collectionId)) {
            return;
        }

        for (final JsonNode rootElementNode : arrayOf(collection.get("rootElement"))) {
            final String rootRef = idOf(rootElementNode);
            if (rootRef == null) {
                continue;
            }

            final JsonNode rootElement = findCollection(rootRef);
            if (rootElement != null) {
                collectRootRefs(rootElement, rootRefs, visitedCollectionRefs);
            } else {
                rootRefs.add(rootRef);
            }
        }
    }

    private @Nullable JsonNode findCollection(String ref) {
        for (final JsonNode collection : collections) {
            if (ref.equals(idOf(collection))) {
                return collection;
            }
        }

        return null;
    }

    private List<String> purlsOf(JsonNode pkg) {
        final var purls = new ArrayList<String>();
        final String packageUrl = assertedOrNull(textOrNull(pkg, "software_packageUrl"));
        if (packageUrl != null) {
            purls.add(packageUrl);
        }

        for (final String purl : externalIdentifiers(pkg, "packageUrl")) {
            if (!purls.contains(purl)) {
                purls.add(purl);
            }
        }

        return purls;
    }

    private static List<String> externalIdentifiers(JsonNode element, String... types) {
        final var identifiersByType = new LinkedHashMap<String, List<String>>();
        for (final String type : types) {
            identifiersByType.put(type, new ArrayList<>());
        }

        for (final JsonNode externalIdentifier : arrayOf(element.get("externalIdentifier"))) {
            final List<String> identifiers = identifiersByType.get(
                    externalIdentifier.path("externalIdentifierType").asText());
            final String identifier = assertedOrNull(textOrNull(externalIdentifier, "identifier"));
            if (identifiers != null && identifier != null && !identifiers.contains(identifier)) {
                identifiers.add(identifier);
            }
        }

        // Preserve the precedence of the requested types, e.g. CPE 2.3 before CPE 2.2.
        final var result = new ArrayList<String>();
        identifiersByType.values().forEach(result::addAll);
        return result;
    }

    private @Nullable LicenseChoice convertLicense(@Nullable JsonNode licenseNode) {
        if (licenseNode == null) {
            return null;
        }

        final String licenseRef = idOf(licenseNode);
        final JsonNode license = resolve(licenseNode);
        final String licenseType = license != null ? typeOf(license) : null;

        if (license != null && "simplelicensing_LicenseExpression".equals(licenseType)) {
            final String expression = assertedOrNull(textOrNull(license, "simplelicensing_licenseExpression"));
            return expression != null ? expressionChoice(expression) : null;
        }

        if (license != null && "expandedlicensing_CustomLicense".equals(licenseType)) {
            final String name = assertedOrNull(textOrNull(license, "name"));
            if (name == null) {
                return null;
            }

            final var cdxLicense = new License();
            cdxLicense.setName(name);
            final var licenseChoice = new LicenseChoice();
            licenseChoice.addLicense(cdxLicense);
            return licenseChoice;
        }

        // Listed licenses are identified by their IRI, and are usually not part of the document.
        if (licenseRef != null) {
            for (final String prefix : LISTED_LICENSE_PREFIXES) {
                if (licenseRef.startsWith(prefix) && licenseRef.length() > prefix.length()) {
                    return expressionChoice(licenseRef.substring(prefix.length()));
                }
            }
        }

        // Includes the NoAssertionLicense and NoneLicense individuals.
        return null;
    }

    private static LicenseChoice expressionChoice(String expression) {
        final var licenseChoice = new LicenseChoice();
        licenseChoice.setExpression(new Expression(expression));
        return licenseChoice;
    }

    private @Nullable String agentName(@Nullable JsonNode agentNode) {
        final JsonNode agent = resolve(agentNode);
        return agent != null ? assertedOrNull(textOrNull(agent, "name")) : null;
    }

    private void addToolNames(BomAssembler assembler, @Nullable JsonNode creationInfo) {
        if (creationInfo == null) {
            return;
        }

        for (final JsonNode toolNode : arrayOf(creationInfo.get("createdUsing"))) {
            final String toolName = agentName(toolNode);
            if (toolName != null) {
                assembler.addToolName(toolName);
            }
        }
    }

    private static @Nullable Date parseTimestamp(@Nullable JsonNode creationInfo) {
        final String created = creationInfo != null ? textOrNull(creationInfo, "created") : null;
        if (created == null) {
            return null;
        }

        try {
            return Date.from(Instant.parse(created.trim()));
        } catch (DateTimeParseException e) {
            LOGGER.debug("Failed to parse creation timestamp {}", created, e);
            return null;
        }
    }

    /// Resolves a reference to the element it points to. Inline elements are returned as-is.
    private @Nullable JsonNode resolve(@Nullable JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isObject()) {
            return node;
        }

        return node.isTextual() ? elementsById.get(node.asText()) : null;
    }

    private static @Nullable String idOf(@Nullable JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isTextual()) {
            return node.asText();
        }

        final String spdxId = textOrNull(node, "spdxId");
        return spdxId != null ? spdxId : textOrNull(node, "@id");
    }

    private static @Nullable String typeOf(JsonNode element) {
        final String type = textOrNull(element, "type");
        return type != null ? type : textOrNull(element, "@type");
    }

    private static @Nullable String textOrNull(JsonNode node, String fieldName) {
        final JsonNode fieldNode = node.get(fieldName);
        return fieldNode != null && fieldNode.isTextual() ? fieldNode.asText() : null;
    }

    private static List<JsonNode> arrayOf(@Nullable JsonNode node) {
        if (node == null || node.isNull()) {
            return List.of();
        }
        if (!node.isArray()) {
            return List.of(node);
        }

        final var items = new ArrayList<JsonNode>(node.size());
        node.forEach(items::add);
        return items;
    }
}
