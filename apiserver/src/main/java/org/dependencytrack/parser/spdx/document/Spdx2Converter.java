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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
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

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static org.dependencytrack.parser.spdx.document.SpdxMappings.addExternalReference;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.applyIdentifiers;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.assertedOrNull;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.mapSpdx2Hash;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.mapSpdx2Purpose;
import static org.dependencytrack.parser.spdx.document.SpdxMappings.parseSpdx2Actor;

/// Converts one or more SPDX 2.2 / 2.3 JSON documents into a single CycloneDX BOM.
///
/// Several documents are merged when they reference each other through `externalDocumentRefs`,
/// as in the archives produced by the Yocto Project.
final class Spdx2Converter {

    private static final Logger LOGGER = LoggerFactory.getLogger(Spdx2Converter.class);

    private static final String DOCUMENT_REF_PREFIX = "DocumentRef-";
    private static final Pattern LICENSE_REF_PATTERN = Pattern.compile("^LicenseRef-[A-Za-z0-9.\\-]+$");
    private static final Pattern EXTERNAL_LICENSE_REF_PATTERN =
            Pattern.compile("DocumentRef-[A-Za-z0-9.\\-]+:(LicenseRef-[A-Za-z0-9.\\-]+)");

    /// The Yocto Project lists the CVEs that patches of a recipe fix in its `sourceInfo`,
    /// e.g. `CVEs fixed: CVE-2023-42363 CVE-2023-42364`.
    private static final Pattern CVES_FIXED_PATTERN = Pattern.compile("CVEs fixed:([^\\n]*)", Pattern.CASE_INSENSITIVE);

    private static final Pattern CVE_ID_PATTERN = Pattern.compile("CVE-\\d{4}-\\d+", Pattern.CASE_INSENSITIVE);
    private static final String CVES_FIXED_DETAIL = "Fixed according to the SPDX document (sourceInfo: CVEs fixed)";

    /// Relationships where the element depends on, or contains, the related element.
    private static final Set<String> FORWARD_DEPENDENCY_TYPES =
            Set.of("DEPENDS_ON", "CONTAINS", "HAS_PREREQUISITE", "DYNAMIC_LINK", "STATIC_LINK");

    /// Relationships where the related element depends on, or contains, the element.
    private static final Set<String> REVERSE_DEPENDENCY_TYPES = Set.of(
            "DEPENDENCY_OF",
            "CONTAINED_BY",
            "PREREQUISITE_FOR",
            "BUILD_DEPENDENCY_OF",
            "DEV_DEPENDENCY_OF",
            "OPTIONAL_DEPENDENCY_OF",
            "PROVIDED_DEPENDENCY_OF",
            "RUNTIME_DEPENDENCY_OF",
            "TEST_DEPENDENCY_OF");

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Document(
            @Nullable String spdxVersion,
            @JsonProperty("SPDXID") @Nullable String spdxId,
            @Nullable String name,
            @Nullable String documentNamespace,
            @Nullable CreationInfo creationInfo,
            @Nullable List<String> documentDescribes,
            @Nullable List<ExternalDocumentRef> externalDocumentRefs,
            @Nullable List<Package> packages,
            @Nullable List<Relationship> relationships,
            @Nullable List<ExtractedLicensingInfo> hasExtractedLicensingInfos) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record CreationInfo(@Nullable String created, @Nullable List<String> creators) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ExternalDocumentRef(
            @Nullable String externalDocumentId, @Nullable String spdxDocument) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Package(
            @JsonProperty("SPDXID") @Nullable String spdxId,
            @Nullable String name,
            @Nullable String versionInfo,
            @Nullable String supplier,
            @Nullable String downloadLocation,
            @Nullable String homepage,
            @Nullable String summary,
            @Nullable String description,
            @Nullable String copyrightText,
            @Nullable String licenseConcluded,
            @Nullable String licenseDeclared,
            @Nullable String primaryPackagePurpose,
            @Nullable String sourceInfo,
            @Nullable List<Checksum> checksums,
            @Nullable List<ExternalRef> externalRefs) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Checksum(@Nullable String algorithm, @Nullable String checksumValue) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ExternalRef(
            @Nullable String referenceCategory,
            @Nullable String referenceType,
            @Nullable String referenceLocator) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record Relationship(
            @Nullable String spdxElementId,
            @Nullable String relationshipType,
            @Nullable String relatedSpdxElement) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    record ExtractedLicensingInfo(
            @Nullable String licenseId, @Nullable String name) {}

    /// Resolves element IDs of one document into refs that are unique across all documents.
    private record DocumentScope(String namespace, Map<String, String> namespacesByExternalDocumentId) {

        @Nullable
        String resolve(@Nullable String elementId) {
            if (elementId == null || elementId.isBlank()) {
                return null;
            }

            final String trimmedId = elementId.trim();
            final int separatorIndex = trimmedId.indexOf(':');
            if (trimmedId.startsWith(DOCUMENT_REF_PREFIX) && separatorIndex > 0) {
                final String externalNamespace =
                        namespacesByExternalDocumentId.get(trimmedId.substring(0, separatorIndex));
                return externalNamespace != null
                        ? externalNamespace + "#" + trimmedId.substring(separatorIndex + 1)
                        : null;
            }

            return namespace + "#" + trimmedId;
        }
    }

    private Spdx2Converter() {}

    static ConvertedBom convert(List<Document> documents) {
        if (documents.isEmpty()) {
            throw new IllegalArgumentException("At least one SPDX document is required");
        }

        final List<DocumentScope> scopes = createScopes(documents);
        final int rootDocumentIndex = selectRootDocumentIndex(documents, scopes);
        final Document rootDocument = documents.get(rootDocumentIndex);
        final DocumentScope rootScope = scopes.get(rootDocumentIndex);

        final var assembler = new BomAssembler(rootScope.namespace() + "#SPDXRef-DOCUMENT");
        assembler.setDocumentName(rootDocument.name());
        assembler.setSerialNumber(rootDocument.documentNamespace());
        assembler.setTimestamp(parseTimestamp(rootDocument.creationInfo()));
        assembler.setPruneUnreachable(documents.size() > 1);
        addToolNames(assembler, rootDocument.creationInfo());

        int packagesWithAmbiguousIdentity = 0;
        for (int i = 0; i < documents.size(); i++) {
            packagesWithAmbiguousIdentity += addPackages(assembler, documents.get(i), scopes.get(i));
        }

        final var generatedFromByRef = new HashMap<String, String>();
        for (int i = 0; i < documents.size(); i++) {
            addRelationships(assembler, documents.get(i), scopes.get(i), generatedFromByRef);
        }

        for (final String rootRef : rootRefs(rootDocument, rootScope)) {
            assembler.addRootRef(rootRef);
        }

        inheritIdentifiersFromSources(assembler, generatedFromByRef);
        generatedFromByRef.forEach(assembler::addGeneratedFrom);

        if (packagesWithAmbiguousIdentity > 0) {
            LOGGER.info(
                    "{} SPDX packages carry more than one PURL or CPE; The first valid one of each was used",
                    packagesWithAmbiguousIdentity);
        }

        final String spdxVersion =
                rootDocument.spdxVersion() != null ? rootDocument.spdxVersion().replaceFirst("^SPDX-", "") : null;
        return new ConvertedBom(assembler.build(), spdxVersion);
    }

    private static List<DocumentScope> createScopes(List<Document> documents) {
        final var scopes = new ArrayList<DocumentScope>(documents.size());
        for (int i = 0; i < documents.size(); i++) {
            final Document document = documents.get(i);
            final String namespace = document.documentNamespace() != null
                            && !document.documentNamespace().isBlank()
                    ? document.documentNamespace().trim()
                    : "urn:spdx-document:" + i;

            final var namespacesByExternalDocumentId = new HashMap<String, String>();
            if (document.externalDocumentRefs() != null) {
                for (final ExternalDocumentRef externalRef : document.externalDocumentRefs()) {
                    if (externalRef.externalDocumentId() != null && externalRef.spdxDocument() != null) {
                        namespacesByExternalDocumentId.put(
                                externalRef.externalDocumentId().trim(),
                                externalRef.spdxDocument().trim());
                    }
                }
            }

            scopes.add(new DocumentScope(namespace, namespacesByExternalDocumentId));
        }

        return scopes;
    }

    /// Selects the document that describes the artifact as a whole.
    ///
    /// For a single document, that is the document itself. In an archive of documents,
    /// the root document is not referenced by any other document, and defines packages of its own.
    /// Documents that only amend others, such as Yocto's runtime documents, contain no packages.
    private static int selectRootDocumentIndex(List<Document> documents, List<DocumentScope> scopes) {
        if (documents.size() == 1) {
            return 0;
        }

        final var referencedNamespaces = new HashSet<String>();
        scopes.forEach(scope -> referencedNamespaces.addAll(
                scope.namespacesByExternalDocumentId().values()));

        final var candidateIndexes = new ArrayList<Integer>();
        for (int i = 0; i < documents.size(); i++) {
            final Document document = documents.get(i);
            final DocumentScope scope = scopes.get(i);
            if (referencedNamespaces.contains(scope.namespace())) {
                continue;
            }

            if (document.packages() != null && !document.packages().isEmpty()) {
                candidateIndexes.add(i);
            }
        }

        if (candidateIndexes.size() != 1) {
            LOGGER.warn("""
                    Expected exactly one root document in the archive, but found {}; \
                    The dependency graph may be incomplete\
                    """, candidateIndexes.size());
        }

        return candidateIndexes.isEmpty() ? 0 : candidateIndexes.getFirst();
    }

    /// Resolves the packages the document is about.
    ///
    /// These are the elements the document describes. Documents without a `DESCRIBES` relationship,
    /// such as Yocto's image documents, are taken to be about the packages they define.
    private static Set<String> rootRefs(Document document, DocumentScope scope) {
        final Set<String> describedRefs = describedRefs(document, scope);
        if (!describedRefs.isEmpty() || document.packages() == null) {
            return describedRefs;
        }

        final var packageRefs = new LinkedHashSet<String>();
        for (final Package pkg : document.packages()) {
            addIfNotNull(packageRefs, scope.resolve(pkg.spdxId()));
        }

        return packageRefs;
    }

    private static Set<String> describedRefs(Document document, DocumentScope scope) {
        final var describedRefs = new LinkedHashSet<String>();
        if (document.documentDescribes() != null) {
            for (final String elementId : document.documentDescribes()) {
                addIfNotNull(describedRefs, scope.resolve(elementId));
            }
        }

        if (document.relationships() == null) {
            return describedRefs;
        }

        final String documentRef = scope.resolve(document.spdxId() != null ? document.spdxId() : "SPDXRef-DOCUMENT");
        for (final Relationship relationship : document.relationships()) {
            final String type = normalizeType(relationship.relationshipType());
            final String fromRef = scope.resolve(relationship.spdxElementId());
            final String toRef = scope.resolve(relationship.relatedSpdxElement());
            if ("DESCRIBES".equals(type) && documentRef != null && documentRef.equals(fromRef)) {
                addIfNotNull(describedRefs, toRef);
            } else if ("DESCRIBED_BY".equals(type) && documentRef != null && documentRef.equals(toRef)) {
                addIfNotNull(describedRefs, fromRef);
            }
        }

        return describedRefs;
    }

    private static int addPackages(BomAssembler assembler, Document document, DocumentScope scope) {
        if (document.packages() == null) {
            return 0;
        }

        final var licenseNamesById = new HashMap<String, String>();
        if (document.hasExtractedLicensingInfos() != null) {
            for (final ExtractedLicensingInfo licensingInfo : document.hasExtractedLicensingInfos()) {
                final String licenseName = assertedOrNull(licensingInfo.name());
                if (licensingInfo.licenseId() != null && licenseName != null) {
                    licenseNamesById.put(licensingInfo.licenseId().trim(), licenseName);
                }
            }
        }

        int packagesWithAmbiguousIdentity = 0;
        for (final Package pkg : document.packages()) {
            final String ref = scope.resolve(pkg.spdxId());
            if (ref == null) {
                continue;
            }

            final var component = new Component();
            component.setBomRef(ref);
            if (applyIdentifiers(component, pkg.name(), pkg.versionInfo(), purlsOf(pkg), cpesOf(pkg))) {
                packagesWithAmbiguousIdentity++;
            }

            component.setType(mapSpdx2Purpose(pkg.primaryPackagePurpose()));
            component.setSupplier(parseSpdx2Actor(pkg.supplier()));
            final String description = assertedOrNull(pkg.description());
            component.setDescription(description != null ? description : assertedOrNull(pkg.summary()));
            component.setCopyright(assertedOrNull(pkg.copyrightText()));
            component.setLicenses(convertLicense(pkg, licenseNamesById));
            addExternalReference(component, ExternalReference.Type.WEBSITE, pkg.homepage());
            addExternalReference(component, ExternalReference.Type.DISTRIBUTION, pkg.downloadLocation());

            if (pkg.checksums() != null) {
                for (final Checksum checksum : pkg.checksums()) {
                    final Hash hash = mapSpdx2Hash(checksum.algorithm(), checksum.checksumValue());
                    if (hash != null) {
                        component.addHash(hash);
                    }
                }
            }

            assembler.addComponent(component);
            addFixedVulnerabilities(assembler, ref, pkg.sourceInfo());
        }

        return packagesWithAmbiguousIdentity;
    }

    private static void addFixedVulnerabilities(BomAssembler assembler, String ref, @Nullable String sourceInfo) {
        if (sourceInfo == null) {
            return;
        }

        final var cvesFixedMatcher = CVES_FIXED_PATTERN.matcher(sourceInfo);
        while (cvesFixedMatcher.find()) {
            final var cveIdMatcher = CVE_ID_PATTERN.matcher(cvesFixedMatcher.group(1));
            while (cveIdMatcher.find()) {
                assembler.addVulnerabilityAssessment(new VulnerabilityAssessment(
                        cveIdMatcher.group().toUpperCase(Locale.ROOT),
                        ref,
                        Vulnerability.Analysis.State.RESOLVED,
                        null,
                        CVES_FIXED_DETAIL));
            }
        }
    }

    private static List<String> purlsOf(Package pkg) {
        return externalRefLocators(pkg, Set.of("purl"));
    }

    private static List<String> cpesOf(Package pkg) {
        // CPE 2.3 identifiers are more precise, so they take precedence over CPE 2.2 ones.
        final List<String> cpes = new ArrayList<>(externalRefLocators(pkg, Set.of("cpe23type")));
        cpes.addAll(externalRefLocators(pkg, Set.of("cpe22type")));
        return cpes;
    }

    private static List<String> externalRefLocators(Package pkg, Set<String> lowerCaseTypes) {
        if (pkg.externalRefs() == null) {
            return List.of();
        }

        final var locators = new ArrayList<String>();
        for (final ExternalRef externalRef : pkg.externalRefs()) {
            if (!lowerCaseTypes.contains(normalizeReferenceType(externalRef.referenceType()))) {
                continue;
            }

            final String locator = assertedOrNull(externalRef.referenceLocator());
            if (locator != null && !locators.contains(locator)) {
                locators.add(locator);
            }
        }

        return locators;
    }

    /// SPDX 2.2 documents may use the full URI of a reference type,
    /// e.g. `http://spdx.org/rdf/references/cpe23Type` instead of `cpe23Type`.
    private static String normalizeReferenceType(@Nullable String referenceType) {
        if (referenceType == null) {
            return "";
        }

        final String trimmedType = referenceType.trim();
        final int separatorIndex = Math.max(trimmedType.lastIndexOf('/'), trimmedType.lastIndexOf('#'));
        return trimmedType.substring(separatorIndex + 1).toLowerCase(Locale.ROOT);
    }

    private static @Nullable LicenseChoice convertLicense(Package pkg, Map<String, String> licenseNamesById) {
        final String concluded = assertedOrNull(pkg.licenseConcluded());
        final String rawExpression = concluded != null ? concluded : assertedOrNull(pkg.licenseDeclared());
        if (rawExpression == null) {
            return null;
        }

        // License references into other documents (`DocumentRef-x:LicenseRef-y`) are valid SPDX,
        // but not supported by license expression parsing. The document prefix carries no license information.
        final String expression =
                EXTERNAL_LICENSE_REF_PATTERN.matcher(rawExpression).replaceAll("$1");

        final var licenseChoice = new LicenseChoice();
        final String extractedLicenseName = licenseNamesById.get(expression);
        if (extractedLicenseName != null
                && LICENSE_REF_PATTERN.matcher(expression).matches()) {
            final var license = new License();
            license.setName(extractedLicenseName);
            licenseChoice.addLicense(license);
            return licenseChoice;
        }

        licenseChoice.setExpression(new Expression(expression));
        return licenseChoice;
    }

    private static void addRelationships(
            BomAssembler assembler, Document document, DocumentScope scope, Map<String, String> generatedFromByRef) {
        if (document.relationships() == null) {
            return;
        }

        for (final Relationship relationship : document.relationships()) {
            final String type = normalizeType(relationship.relationshipType());
            final String fromRef = scope.resolve(relationship.spdxElementId());
            final String toRef = scope.resolve(relationship.relatedSpdxElement());
            if (type == null || fromRef == null || toRef == null) {
                continue;
            }

            if (FORWARD_DEPENDENCY_TYPES.contains(type)) {
                assembler.addDependency(fromRef, toRef);
            } else if (REVERSE_DEPENDENCY_TYPES.contains(type)) {
                assembler.addDependency(toRef, fromRef);
            } else if ("GENERATED_FROM".equals(type) && assembler.getComponent(fromRef) != null) {
                generatedFromByRef.putIfAbsent(fromRef, toRef);
            } else if ("GENERATES".equals(type) && assembler.getComponent(toRef) != null) {
                generatedFromByRef.putIfAbsent(toRef, fromRef);
            }
        }
    }

    /// Fills in missing PURLs and CPEs of packages from the packages they were generated from.
    ///
    /// The Yocto Project only assigns CPEs to recipes (sources), not to the binary packages built from them.
    /// Without this, binary packages could not be matched against vulnerability databases.
    private static void inheritIdentifiersFromSources(BomAssembler assembler, Map<String, String> generatedFromByRef) {
        for (final Map.Entry<String, String> entry : generatedFromByRef.entrySet()) {
            final Component component = assembler.getComponent(entry.getKey());
            final Component source = assembler.getComponent(entry.getValue());
            if (component == null || source == null) {
                continue;
            }

            if (component.getCpe() == null && source.getCpe() != null) {
                component.setCpe(source.getCpe());
            }
            if (component.getPurl() == null && source.getPurl() != null) {
                component.setPurl(source.getPurl());
            }
        }
    }

    private static void addToolNames(BomAssembler assembler, @Nullable CreationInfo creationInfo) {
        if (creationInfo == null || creationInfo.creators() == null) {
            return;
        }

        for (final String creator : creationInfo.creators()) {
            if (creator != null && creator.trim().startsWith("Tool:")) {
                assembler.addToolName(creator.trim().substring("Tool:".length()));
            }
        }
    }

    private static @Nullable Date parseTimestamp(@Nullable CreationInfo creationInfo) {
        if (creationInfo == null || creationInfo.created() == null) {
            return null;
        }

        try {
            return Date.from(Instant.parse(creationInfo.created().trim()));
        } catch (DateTimeParseException e) {
            LOGGER.debug("Failed to parse creation timestamp {}", creationInfo.created(), e);
            return null;
        }
    }

    private static @Nullable String normalizeType(@Nullable String relationshipType) {
        return relationshipType != null ? relationshipType.trim().toUpperCase(Locale.ROOT) : null;
    }

    private static void addIfNotNull(Set<String> refs, @Nullable String ref) {
        if (ref != null) {
            refs.add(ref);
        }
    }
}
