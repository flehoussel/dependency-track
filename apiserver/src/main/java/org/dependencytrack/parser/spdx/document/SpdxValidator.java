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
import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import org.dependencytrack.parser.cyclonedx.InvalidBomException;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/// Validates SPDX documents against the official SPDX JSON schemas.
///
/// @since 5.3.0
public final class SpdxValidator {

    private static final SpdxValidator INSTANCE = new SpdxValidator();

    private static final String SCHEMA_SPDX_2_3 = "spdx-schema-2.3.json";
    private static final String SCHEMA_SPDX_3_0_1 = "spdx-json-schema-3.0.1.json";
    private static final String SPDX_3_0_1_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
    private static final String SPDX_3_ANY_CLASS_REF = "#/$defs/AnyClass";
    private static final int MAX_VALIDATION_ERRORS = 100;

    private final JsonMapper jsonMapper = new JsonMapper();
    private final SchemaRegistry schemaRegistry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    private final Map<String, Schema> schemaCache = new ConcurrentHashMap<>();
    private final JsonNode spdx3DocumentSchema = readSchemaNode(SCHEMA_SPDX_3_0_1);
    private final Set<String> spdx3ClassNames = readSpdx3ClassNames(spdx3DocumentSchema);
    private final Map<String, Schema> spdx3ElementSchemaByRef = new ConcurrentHashMap<>();

    SpdxValidator() {}

    public static SpdxValidator getInstance() {
        return INSTANCE;
    }

    /// @throws InvalidBomException When the document is not valid JSON, or violates its schema.
    public void validate(byte[] bytes, BomFormat format) {
        final List<String> validationErrors =
                switch (format) {
                    case SPDX_2_JSON -> validateSpdx2(readTree(bytes));
                    case SPDX_3_JSON_LD -> validateSpdx3(bytes);
                    default -> throw new IllegalArgumentException("Format %s is not an SPDX format".formatted(format));
                };

        if (!validationErrors.isEmpty()) {
            throw new InvalidBomException("Schema validation failed", validationErrors);
        }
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

    // Validating the document as a whole needs GBs of memory for documents of a few MB,
    // because the validator keeps the annotations of all elements until it is done.
    // The elements of the @graph are therefore read and validated one at a time.
    private List<String> validateSpdx3(byte[] bytes) {
        try (final JsonParser parser = jsonMapper.createParser(bytes)) {
            return validateSpdx3(parser, bytes);
        } catch (IOException e) {
            throw new InvalidBomException("SPDX document is not valid JSON", e);
        }
    }

    private List<String> validateSpdx3(JsonParser parser, byte[] bytes) throws IOException {
        if (parser.nextToken() != JsonToken.START_OBJECT) {
            return List.of("The document must be a JSON object");
        }

        String context = "";
        boolean hasGraph = false;
        final var unknownFields = new ArrayList<String>();
        final var errors = new ArrayList<String>();
        while (parser.nextToken() == JsonToken.FIELD_NAME) {
            final String fieldName = parser.currentName();
            final JsonToken valueToken = parser.nextToken();
            switch (fieldName) {
                case "@context" -> context = valueToken.isScalarValue() ? parser.getText() : "";
                case "@graph" -> {
                    hasGraph = true;
                    validateSpdx3Graph(parser, valueToken, errors);
                }
                default -> {
                    unknownFields.add(fieldName);
                    parser.skipChildren();
                }
            }
            if ("@context".equals(fieldName) && !SPDX_3_0_1_CONTEXT.equals(context)) {
                return List.of(unsupportedContextError(context));
            }
            if (errors.size() > MAX_VALIDATION_ERRORS) {
                return truncated(errors);
            }
        }

        if (!hasGraph) {
            // Without @graph, the document is a single element.
            return validateSpdx3Document(readTree(bytes));
        }
        if (!SPDX_3_0_1_CONTEXT.equals(context)) {
            return List.of(unsupportedContextError(context));
        }
        for (final String fieldName : unknownFields) {
            errors.add("property '%s' is not evaluated and the schema does not allow unevaluated properties"
                    .formatted(fieldName));
        }
        return truncated(errors);
    }

    private void validateSpdx3Graph(JsonParser parser, JsonToken valueToken, List<String> errors) throws IOException {
        if (valueToken != JsonToken.START_ARRAY) {
            errors.add("/@graph: must be an array");
            parser.skipChildren();
            return;
        }

        int index = 0;
        while (parser.nextToken() != JsonToken.END_ARRAY && errors.size() <= MAX_VALIDATION_ERRORS) {
            final JsonNode elementNode = jsonMapper.readTree(parser);
            final String location = "/@graph/" + index++;
            if (!elementNode.isObject()) {
                errors.add(location + ": must be an object");
                continue;
            }

            for (final Error error : spdx3ElementSchema(elementNode).validate(elementNode)) {
                errors.add("%s%s: %s".formatted(location, error.getInstanceLocation(), error.getMessage()));
            }
        }
    }

    // A @graph item must match AnyClass, which tries every class of the model.
    // The schema of a class only accepts objects whose type names that class,
    // so an element whose type names a class is validated against that class alone.
    private Schema spdx3ElementSchema(JsonNode elementNode) {
        final String type = elementNode.path("type").asText("");
        final String ref = spdx3ClassNames.contains(type) ? "#/$defs/" + type : SPDX_3_ANY_CLASS_REF;
        return spdx3ElementSchemaByRef.computeIfAbsent(ref, this::loadSpdx3ElementSchema);
    }

    // The schema of a @graph item, with its reference to AnyClass replaced by the given one.
    private Schema loadSpdx3ElementSchema(String ref) {
        final ObjectNode elementSchema = jsonMapper.createObjectNode();
        elementSchema.set("$schema", spdx3DocumentSchema.get("$schema"));
        elementSchema.setAll((ObjectNode) spdx3DocumentSchema.at("/then/properties/@graph/items"));
        elementSchema.put("$ref", ref);
        elementSchema.set("$defs", spdx3DocumentSchema.get("$defs"));
        return schemaRegistry.getSchema(elementSchema);
    }

    private static Set<String> readSpdx3ClassNames(JsonNode documentSchema) {
        final var classNames = new HashSet<String>();
        for (final JsonNode classRef : documentSchema.at(SPDX_3_ANY_CLASS_REF.substring(1) + "/anyOf")) {
            final String ref = classRef.path("$ref").asText();
            classNames.add(ref.substring(ref.lastIndexOf('/') + 1));
        }
        return Set.copyOf(classNames);
    }

    private List<String> validateSpdx3Document(JsonNode documentNode) {
        // Only SPDX 3.0.1 publishes a JSON schema. It pins the JSON-LD context to its own version.
        final String context = documentNode.path("@context").asText();
        if (!SPDX_3_0_1_CONTEXT.equals(context)) {
            return List.of(unsupportedContextError(context));
        }

        return truncated(validateAgainst(documentNode, SCHEMA_SPDX_3_0_1));
    }

    private static String unsupportedContextError(String context) {
        return "Unsupported @context %s; Only SPDX 3.0.1 (%s) is supported".formatted(context, SPDX_3_0_1_CONTEXT);
    }

    private static List<String> truncated(List<String> errors) {
        if (errors.size() <= MAX_VALIDATION_ERRORS) {
            return errors;
        }

        final var truncatedErrors = new ArrayList<>(errors.subList(0, MAX_VALIDATION_ERRORS));
        truncatedErrors.add("Validation stopped after %d errors".formatted(MAX_VALIDATION_ERRORS));
        return truncatedErrors;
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
        return schemaRegistry.getSchema(readSchemaNode(schemaName));
    }

    private JsonNode readSchemaNode(String schemaName) {
        final String resourcePath = "/schema/spdx/" + schemaName;
        try (final InputStream schemaStream = SpdxValidator.class.getResourceAsStream(resourcePath)) {
            if (schemaStream == null) {
                throw new IllegalStateException("Schema %s not found on the classpath".formatted(resourcePath));
            }

            return jsonMapper.readTree(schemaStream);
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
}
