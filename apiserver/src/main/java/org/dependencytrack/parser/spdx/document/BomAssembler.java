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
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.metadata.ToolInformation;
import org.cyclonedx.model.vulnerability.Vulnerability;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static java.util.Objects.requireNonNull;

/// Assembles a CycloneDX BOM from packages, relationships, and root elements collected from SPDX documents.
final class BomAssembler {

    /// A statement of an SPDX document about whether a vulnerability affects one of its elements.
    ///
    /// @param vulnId    ID of the vulnerability, e.g. `CVE-2024-1234`.
    /// @param targetRef Ref of the element the statement is about.
    record VulnerabilityAssessment(
            String vulnId,
            String targetRef,
            Vulnerability.Analysis.State state,
            Vulnerability.Analysis.@Nullable Justification justification,
            @Nullable String detail) {}

    /// Identifies statements that only differ in their target, so they become a single vulnerability.
    private record AnalysisKey(
            String vulnId,
            Vulnerability.Analysis.State state,
            Vulnerability.Analysis.@Nullable Justification justification,
            @Nullable String detail) {}

    private static final Logger LOGGER = LoggerFactory.getLogger(BomAssembler.class);
    private static final int MAX_SERIAL_NUMBER_LENGTH = 255;
    private static final Pattern CVE_ID_PATTERN = Pattern.compile("^CVE-\\d{4}-\\d+$");
    private static final String NVD_SOURCE_NAME = "NVD";

    private final Map<String, Component> componentsByRef = new LinkedHashMap<>();
    private final Map<String, Set<String>> dependenciesByRef = new HashMap<>();
    private final Map<String, Set<String>> generatedRefsBySourceRef = new HashMap<>();
    private final List<VulnerabilityAssessment> assessments = new ArrayList<>();
    private final Set<String> rootRefs = new LinkedHashSet<>();
    private final Set<String> toolNames = new LinkedHashSet<>();
    private final String documentRef;
    private @Nullable String documentName;
    private @Nullable String serialNumber;
    private @Nullable Date timestamp;
    private boolean pruneUnreachable;

    /// @param documentRef BOM ref of the synthetic root component,
    ///                    used when the documents do not describe exactly one package.
    BomAssembler(String documentRef) {
        this.documentRef = documentRef;
    }

    /// Adds a component, unless one with the same ref was already added.
    void addComponent(Component component) {
        componentsByRef.putIfAbsent(component.getBomRef(), component);
    }

    @Nullable
    Component getComponent(String ref) {
        return componentsByRef.get(ref);
    }

    void addDependency(String fromRef, String toRef) {
        if (fromRef.equals(toRef)) {
            return;
        }

        dependenciesByRef.computeIfAbsent(fromRef, _ -> new LinkedHashSet<>()).add(toRef);
    }

    void addRootRef(String ref) {
        rootRefs.add(ref);
    }

    /// Records that a package was generated from another one, e.g. a binary package from its recipe.
    void addGeneratedFrom(String generatedRef, String sourceRef) {
        if (!generatedRef.equals(sourceRef)) {
            generatedRefsBySourceRef
                    .computeIfAbsent(sourceRef, _ -> new LinkedHashSet<>())
                    .add(generatedRef);
        }
    }

    void addVulnerabilityAssessment(VulnerabilityAssessment assessment) {
        assessments.add(assessment);
    }

    void addToolName(String toolName) {
        if (!toolName.isBlank()) {
            toolNames.add(toolName.trim());
        }
    }

    void setDocumentName(@Nullable String documentName) {
        this.documentName = documentName;
    }

    void setSerialNumber(@Nullable String serialNumber) {
        this.serialNumber = serialNumber;
    }

    void setTimestamp(@Nullable Date timestamp) {
        this.timestamp = timestamp;
    }

    /// Only keep components reachable from the root.
    ///
    /// Used for archives of many documents, which also describe sources and build tools
    /// that do not end up in the final artifact.
    void setPruneUnreachable(boolean pruneUnreachable) {
        this.pruneUnreachable = pruneUnreachable;
    }

    Bom build() {
        rootRefs.retainAll(componentsByRef.keySet());

        final Component rootComponent;
        if (rootRefs.size() == 1) {
            rootComponent =
                    requireNonNull(componentsByRef.get(rootRefs.iterator().next()));
        } else {
            rootComponent = new Component();
            rootComponent.setBomRef(documentRef);
            rootComponent.setType(Component.Type.APPLICATION);
            rootComponent.setName(documentName != null && !documentName.isBlank() ? documentName : "SPDX document");
            for (final String rootRef : rootRefs) {
                addDependency(documentRef, rootRef);
            }
        }

        final String rootRef = rootComponent.getBomRef();
        final Set<String> includedRefs = pruneUnreachable && !rootRefs.isEmpty()
                ? reachableFrom(rootRef)
                : new HashSet<>(componentsByRef.keySet());
        includedRefs.add(rootRef);

        final var components = new ArrayList<Component>();
        for (final Map.Entry<String, Component> entry : componentsByRef.entrySet()) {
            if (entry.getKey().equals(rootRef) || !includedRefs.contains(entry.getKey())) {
                continue;
            }

            components.add(entry.getValue());
        }

        final var bom = new Bom();
        // SPDX document namespaces are arbitrary URIs, while serial numbers are recorded with at most 255 characters.
        bom.setSerialNumber(
                serialNumber != null && serialNumber.length() <= MAX_SERIAL_NUMBER_LENGTH ? serialNumber : null);
        bom.setMetadata(createMetadata(rootComponent));
        bom.setComponents(components);
        bom.setDependencies(createDependencies(rootRef, components, includedRefs));

        final List<Vulnerability> vulnerabilities = createVulnerabilities(includedRefs);
        if (!vulnerabilities.isEmpty()) {
            bom.setVulnerabilities(vulnerabilities);
        }

        return bom;
    }

    /// Converts vulnerability assessments into CycloneDX vulnerabilities with an analysis.
    ///
    /// Assessments usually target recipes. When the recipe is not part of the BOM,
    /// the assessment is applied to the packages generated from it instead.
    private List<Vulnerability> createVulnerabilities(Set<String> includedRefs) {
        final var affectedRefsByKey = new LinkedHashMap<AnalysisKey, Set<String>>();
        int unresolvableAssessments = 0;
        for (final VulnerabilityAssessment assessment : assessments) {
            final Set<String> affectedRefs = affectedRefs(assessment.targetRef(), includedRefs);
            if (affectedRefs.isEmpty()) {
                unresolvableAssessments++;
                continue;
            }

            affectedRefsByKey
                    .computeIfAbsent(
                            new AnalysisKey(
                                    assessment.vulnId(),
                                    assessment.state(),
                                    assessment.justification(),
                                    assessment.detail()),
                            _ -> new LinkedHashSet<>())
                    .addAll(affectedRefs);
        }

        if (unresolvableAssessments > 0) {
            LOGGER.debug(
                    "{} vulnerability assessments target elements that are not components of the BOM; Skipping them",
                    unresolvableAssessments);
        }

        final var vulnerabilities = new ArrayList<Vulnerability>(affectedRefsByKey.size());
        for (final Map.Entry<AnalysisKey, Set<String>> entry : affectedRefsByKey.entrySet()) {
            final AnalysisKey key = entry.getKey();

            final var analysis = new Vulnerability.Analysis();
            analysis.setState(key.state());
            analysis.setJustification(key.justification());
            analysis.setDetail(key.detail());

            final var vulnerability = new Vulnerability();
            vulnerability.setId(key.vulnId());
            if (CVE_ID_PATTERN.matcher(key.vulnId()).matches()) {
                final var source = new Vulnerability.Source();
                source.setName(NVD_SOURCE_NAME);
                vulnerability.setSource(source);
            }
            vulnerability.setAnalysis(analysis);
            vulnerability.setAffects(entry.getValue().stream()
                    .map(ref -> {
                        final var affect = new Vulnerability.Affect();
                        affect.setRef(ref);
                        return affect;
                    })
                    .toList());
            vulnerabilities.add(vulnerability);
        }

        return vulnerabilities;
    }

    private Set<String> affectedRefs(String targetRef, Set<String> includedRefs) {
        if (includedRefs.contains(targetRef)) {
            return Set.of(targetRef);
        }

        final var affectedRefs = new LinkedHashSet<String>();
        for (final String generatedRef : generatedRefsBySourceRef.getOrDefault(targetRef, Set.of())) {
            if (includedRefs.contains(generatedRef)) {
                affectedRefs.add(generatedRef);
            }
        }

        return affectedRefs;
    }

    private Set<String> reachableFrom(String rootRef) {
        final var reachableRefs = new HashSet<String>();
        final var queue = new ArrayDeque<String>();
        queue.add(rootRef);

        while (!queue.isEmpty()) {
            final String ref = queue.poll();
            if (!reachableRefs.add(ref)) {
                continue;
            }

            queue.addAll(dependenciesByRef.getOrDefault(ref, Set.of()));
        }

        reachableRefs.retainAll(componentsByRef.keySet());
        return reachableRefs;
    }

    private Metadata createMetadata(Component rootComponent) {
        final var metadata = new Metadata();
        metadata.setComponent(rootComponent);
        metadata.setTimestamp(timestamp);

        if (!toolNames.isEmpty()) {
            final var toolComponents = new ArrayList<Component>(toolNames.size());
            for (final String toolName : toolNames) {
                final var toolComponent = new Component();
                toolComponent.setType(Component.Type.APPLICATION);
                toolComponent.setName(toolName);
                toolComponents.add(toolComponent);
            }

            final var toolInformation = new ToolInformation();
            toolInformation.setComponents(toolComponents);
            metadata.setToolChoice(toolInformation);
        }

        return metadata;
    }

    private List<Dependency> createDependencies(String rootRef, List<Component> components, Set<String> includedRefs) {
        final var refs = new ArrayList<String>(components.size() + 1);
        refs.add(rootRef);
        components.forEach(component -> refs.add(component.getBomRef()));

        final var dependencies = new ArrayList<Dependency>();
        for (final String ref : refs) {
            final var dependency = new Dependency(ref);
            for (final String dependencyRef : componentDependencyRefs(ref, includedRefs)) {
                dependency.addDependency(new Dependency(dependencyRef));
            }

            if (dependency.getDependencies() != null
                    && !dependency.getDependencies().isEmpty()) {
                dependencies.add(dependency);
            }
        }

        return dependencies;
    }

    /// Resolves the components a component depends on.
    ///
    /// Relationships may pass through elements that are not components, like files
    /// (package contains file, file links to library). Such elements are traversed,
    /// so that the components behind them stay connected to the graph.
    private Set<String> componentDependencyRefs(String ref, Set<String> includedRefs) {
        final var dependencyRefs = new LinkedHashSet<String>();
        final var visitedRefs = new HashSet<String>();
        visitedRefs.add(ref);

        final var queue = new ArrayDeque<String>(dependenciesByRef.getOrDefault(ref, Set.of()));
        while (!queue.isEmpty()) {
            final String nextRef = queue.poll();
            if (!visitedRefs.add(nextRef)) {
                continue;
            }

            if (componentsByRef.containsKey(nextRef) || nextRef.equals(documentRef)) {
                if (includedRefs.contains(nextRef)) {
                    dependencyRefs.add(nextRef);
                }
                continue;
            }

            queue.addAll(dependenciesByRef.getOrDefault(nextRef, Set.of()));
        }

        return dependencyRefs;
    }
}
