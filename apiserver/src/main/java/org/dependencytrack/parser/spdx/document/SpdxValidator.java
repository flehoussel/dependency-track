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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import org.dependencytrack.parser.cyclonedx.InvalidBomException;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/// Validates SPDX documents against the official SPDX JSON schemas.
///
/// @since 5.3.0
public final class SpdxValidator {

    private static final SpdxValidator INSTANCE = new SpdxValidator();

    private static final String SCHEMA_SPDX_2_3 = "spdx-schema-2.3.json";
    private static final String SCHEMA_SPDX_3_0_1 = "spdx-json-schema-3.0.1.json";
    private static final String SPDX_3_0_1_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";

    private final JsonMapper jsonMapper = new JsonMapper();
    private final SchemaRegistry schemaRegistry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    private final Map<String, Schema> schemaCache = new ConcurrentHashMap<>();

    SpdxValidator() {}

    public static SpdxValidator getInstance() {
        return INSTANCE;
    }

    /// @throws InvalidBomException When the document is not valid JSON, or violates its schema.
    public void validate(byte[] bytes, BomFormat format) {
        final List<String> validationErrors =
                switch (format) {
                    case SPDX_2_JSON -> validateSpdx2(readTree(bytes));
                    case SPDX_3_JSON_LD -> validateSpdx3(readTree(bytes));
                    case SPDX_2_JSON_ARCHIVE -> validateArchive(bytes);
                    default -> throw new IllegalArgumentException("Format %s is not an SPDX format".formatted(format));
                };

        if (!validationErrors.isEmpty()) {
            throw new InvalidBomException("Schema validation failed", validationErrors);
        }
    }

    private List<String> validateArchive(byte[] bytes) {
        final var validationErrors = new ArrayList<String>();
        int documentCount = 0;

        try (final var archiveReader = new SpdxArchiveReader(bytes)) {
            SpdxArchiveReader.Entry entry;
            while ((entry = archiveReader.nextJsonEntry()) != null) {
                final JsonNode documentNode = readTree(entry.content(), entry.name());

                // Archives may contain other JSON files, such as an index of the documents.
                if (!documentNode.has("spdxVersion")) {
                    continue;
                }

                documentCount++;
                for (final String error : validateSpdx2(documentNode)) {
                    validationErrors.add("%s: %s".formatted(entry.name(), error));
                }
            }
        } catch (IOException e) {
            throw new InvalidBomException("Failed to read archive", e);
        }

        if (documentCount == 0) {
            throw new InvalidBomException("Archive does not contain any SPDX 2 JSON document");
        }

        return validationErrors;
    }

    private List<String> validateSpdx2(JsonNode documentNode) {
        final String spdxVersion = documentNode.path("spdxVersion").asText();
        return switch (spdxVersion) {
            // The official SPDX 2.2 schema lacks relationship types defined by the 2.2 specification,
            // e.g. AMENDS, which the Yocto Project emits. The 2.3 schema fixes this, and requires the same fields.
            case "SPDX-2.2", "SPDX-2.3" -> validateAgainst(documentNode, SCHEMA_SPDX_2_3);
            default ->
                List.of("Unsupported spdxVersion %s; Supported versions are SPDX-2.2 and SPDX-2.3"
                        .formatted(spdxVersion));
        };
    }

    private List<String> validateSpdx3(JsonNode documentNode) {
        // Only SPDX 3.0.1 publishes a JSON schema. It pins the JSON-LD context to its own version.
        final String context = documentNode.path("@context").asText();
        if (!SPDX_3_0_1_CONTEXT.equals(context)) {
            return List.of("Unsupported @context %s; Only SPDX 3.0.1 (%s) is supported"
                    .formatted(context, SPDX_3_0_1_CONTEXT));
        }

        return validateAgainst(documentNode, SCHEMA_SPDX_3_0_1);
    }

    private List<String> validateAgainst(JsonNode documentNode, String schemaName) {
        final Schema schema = schemaCache.computeIfAbsent(schemaName, this::loadSchema);
        return schema.validate(documentNode).stream()
                .map(SpdxValidator::formatError)
                .toList();
    }

    private static String formatError(Error error) {
        return error.getInstanceLocation() != null
                        && error.getInstanceLocation().getNameCount() > 0
                ? "%s: %s".formatted(error.getInstanceLocation(), error.getMessage())
                : error.getMessage();
    }

    private Schema loadSchema(String schemaName) {
        final String resourcePath = "/schema/spdx/" + schemaName;
        try (final InputStream schemaStream = SpdxValidator.class.getResourceAsStream(resourcePath)) {
            if (schemaStream == null) {
                throw new IllegalStateException("Schema %s not found on the classpath".formatted(resourcePath));
            }

            return schemaRegistry.getSchema(schemaStream);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to load schema " + resourcePath, e);
        }
    }

    private JsonNode readTree(byte[] bytes) {
        try {
            return jsonMapper.readTree(bytes);
        } catch (IOException e) {
            throw new InvalidBomException("SPDX document is not valid JSON", e);
        }
    }

    private JsonNode readTree(InputStream inputStream, String entryName) {
        try {
            return jsonMapper.readTree(inputStream);
        } catch (IOException e) {
            throw new InvalidBomException("Archive entry %s is not valid JSON".formatted(entryName), e);
        }
    }
}
