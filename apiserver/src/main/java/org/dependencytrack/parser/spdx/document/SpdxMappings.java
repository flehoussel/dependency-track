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

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.ExternalReference;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Property;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import static java.util.Map.entry;

/// Mappings between SPDX and CycloneDX vocabularies, shared by the SPDX 2 and SPDX 3 converters.
final class SpdxMappings {

    static final String PROPERTY_GROUP = "spdx";

    private static final Pattern ACTOR_PATTERN =
            Pattern.compile("^\\s*(?:Person|Organization|Tool)\\s*:\\s*(.*?)\\s*(?:\\(.*\\))?\\s*$");

    /// SPDX 2 checksum algorithms, keyed by their SPDX name, mapped to CycloneDX algorithm names.
    private static final Map<String, String> SPDX2_HASH_ALGORITHMS = Map.ofEntries(
            entry("MD5", "MD5"),
            entry("SHA1", "SHA-1"),
            entry("SHA256", "SHA-256"),
            entry("SHA384", "SHA-384"),
            entry("SHA512", "SHA-512"),
            entry("SHA3-256", "SHA3-256"),
            entry("SHA3-384", "SHA3-384"),
            entry("SHA3-512", "SHA3-512"),
            entry("BLAKE2B-256", "BLAKE2b-256"),
            entry("BLAKE2B-384", "BLAKE2b-384"),
            entry("BLAKE2B-512", "BLAKE2b-512"),
            entry("BLAKE3", "BLAKE3"));

    /// SPDX 3 hash algorithms mapped to CycloneDX algorithm names.
    private static final Map<String, String> SPDX3_HASH_ALGORITHMS = Map.ofEntries(
            entry("md5", "MD5"),
            entry("sha1", "SHA-1"),
            entry("sha256", "SHA-256"),
            entry("sha384", "SHA-384"),
            entry("sha512", "SHA-512"),
            entry("sha3_256", "SHA3-256"),
            entry("sha3_384", "SHA3-384"),
            entry("sha3_512", "SHA3-512"),
            entry("blake2b256", "BLAKE2b-256"),
            entry("blake2b384", "BLAKE2b-384"),
            entry("blake2b512", "BLAKE2b-512"),
            entry("blake3", "BLAKE3"));

    private SpdxMappings() {}

    /// @return Whether the value carries information, i.e. is neither blank, `NOASSERTION`, nor `NONE`.
    static boolean isAsserted(@Nullable String value) {
        return assertedOrNull(value) != null;
    }

    /// @return The trimmed value, or `null` when it carries no information.
    static @Nullable String assertedOrNull(@Nullable String value) {
        if (value == null) {
            return null;
        }

        final String trimmed = value.trim();
        return trimmed.isEmpty() || "NOASSERTION".equals(trimmed) || "NONE".equals(trimmed) ? null : trimmed;
    }

    /// Maps an SPDX 2 `primaryPackagePurpose` to a component type.
    ///
    /// Purposes without a CycloneDX equivalent (e.g. `SOURCE`, `ARCHIVE`, `INSTALL`) yield `null`,
    /// and the component falls back to the default type.
    static Component.@Nullable Type mapSpdx2Purpose(@Nullable String purpose) {
        if (purpose == null) {
            return null;
        }

        return switch (purpose.trim().toUpperCase(Locale.ROOT)) {
            case "APPLICATION" -> Component.Type.APPLICATION;
            case "FRAMEWORK" -> Component.Type.FRAMEWORK;
            case "LIBRARY" -> Component.Type.LIBRARY;
            case "CONTAINER" -> Component.Type.CONTAINER;
            // The SPDX 2.3 JSON schema has the underscore, section 7.24 of the specification and SPDX 2.3.1 the hyphen.
            case "OPERATING-SYSTEM", "OPERATING_SYSTEM" -> Component.Type.OPERATING_SYSTEM;
            case "DEVICE" -> Component.Type.DEVICE;
            case "FIRMWARE" -> Component.Type.FIRMWARE;
            case "FILE" -> Component.Type.FILE;
            default -> null;
        };
    }

    /// Maps an SPDX 3 `software_primaryPurpose` to a component type.
    static Component.@Nullable Type mapSpdx3Purpose(@Nullable String purpose) {
        if (purpose == null) {
            return null;
        }

        return switch (purpose.trim()) {
            case "application" -> Component.Type.APPLICATION;
            case "framework" -> Component.Type.FRAMEWORK;
            case "library" -> Component.Type.LIBRARY;
            case "container" -> Component.Type.CONTAINER;
            case "operatingSystem" -> Component.Type.OPERATING_SYSTEM;
            case "device" -> Component.Type.DEVICE;
            case "deviceDriver" -> Component.Type.DEVICE_DRIVER;
            case "firmware" -> Component.Type.FIRMWARE;
            case "file" -> Component.Type.FILE;
            case "platform" -> Component.Type.PLATFORM;
            case "data" -> Component.Type.DATA;
            case "model" -> Component.Type.MACHINE_LEARNING_MODEL;
            default -> null;
        };
    }

    static @Nullable Hash mapSpdx2Hash(@Nullable String algorithm, @Nullable String value) {
        if (algorithm == null || value == null || value.isBlank()) {
            return null;
        }

        final String cdxAlgorithm = SPDX2_HASH_ALGORITHMS.get(algorithm.trim().toUpperCase(Locale.ROOT));
        return cdxAlgorithm != null ? new Hash(cdxAlgorithm, value.trim()) : null;
    }

    static @Nullable Hash mapSpdx3Hash(@Nullable String algorithm, @Nullable String value) {
        if (algorithm == null || value == null || value.isBlank()) {
            return null;
        }

        final String cdxAlgorithm = SPDX3_HASH_ALGORITHMS.get(algorithm.trim());
        return cdxAlgorithm != null ? new Hash(cdxAlgorithm, value.trim()) : null;
    }

    /// Parses an SPDX 2 actor, e.g. `Organization: ACME Inc. (contact@acme.example)`.
    static @Nullable OrganizationalEntity parseSpdx2Actor(@Nullable String actor) {
        final String assertedActor = assertedOrNull(actor);
        if (assertedActor == null) {
            return null;
        }

        final var matcher = ACTOR_PATTERN.matcher(assertedActor);
        return organizationalEntity(matcher.matches() ? matcher.group(1) : assertedActor);
    }

    static @Nullable OrganizationalEntity organizationalEntity(@Nullable String name) {
        if (name == null || name.isBlank()) {
            return null;
        }

        final var entity = new OrganizationalEntity();
        entity.setName(name.trim());
        return entity;
    }

    static void addExternalReference(Component component, ExternalReference.Type type, @Nullable String url) {
        final String assertedUrl = assertedOrNull(url);
        if (assertedUrl == null) {
            return;
        }

        final var externalReference = new ExternalReference();
        externalReference.setType(type);
        externalReference.setUrl(assertedUrl);
        component.addExternalReference(externalReference);
    }

    /// Applies the identifiers of a package to the component.
    ///
    /// SPDX allows a package to carry several PURLs and CPEs, and does not say which one identifies it.
    /// The first valid one of each is used. The others are kept as properties, so they are not lost.
    ///
    /// When a PURL is used, the component's group and name are taken from it. Package names in SPDX are
    /// free text, and often embed the ecosystem or namespace (e.g. `npm:lodash`, `org.acme:lib`).
    ///
    /// @return Whether the package carried more than one PURL or CPE.
    static boolean applyIdentifiers(
            Component component,
            @Nullable String name,
            @Nullable String version,
            List<String> purls,
            List<String> cpes) {
        component.setName(name != null ? name.trim() : null);
        component.setVersion(version != null ? version.trim() : null);

        PackageURL usedPurl = null;
        for (final String purl : purls) {
            if (usedPurl == null) {
                usedPurl = tryParsePurl(purl);
                if (usedPurl != null) {
                    continue;
                }
            }

            component.addProperty(new Property(PROPERTY_GROUP + ":externalRef:purl", purl));
        }

        if (usedPurl != null) {
            component.setPurl(usedPurl.canonicalize());
            component.setGroup(usedPurl.getNamespace());
            component.setName(usedPurl.getName());
            if (component.getVersion() == null) {
                component.setVersion(usedPurl.getVersion());
            }
        }

        for (int i = 0; i < cpes.size(); i++) {
            if (i == 0) {
                component.setCpe(cpes.getFirst());
                continue;
            }

            component.addProperty(new Property(PROPERTY_GROUP + ":externalRef:cpe", cpes.get(i)));
        }

        return purls.size() > 1 || cpes.size() > 1;
    }

    private static @Nullable PackageURL tryParsePurl(String purl) {
        try {
            return new PackageURL(purl.trim());
        } catch (MalformedPackageURLException e) {
            return null;
        }
    }
}
