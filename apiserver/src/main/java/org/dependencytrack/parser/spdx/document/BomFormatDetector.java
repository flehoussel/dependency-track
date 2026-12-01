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
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/// Detects the format of an uploaded BOM without fully parsing it.
///
/// @since 5.3.0
public final class BomFormatDetector {

    private static final JsonMapper JSON_MAPPER = new JsonMapper();
    private static final int TAR_MAGIC_OFFSET = 257;
    private static final byte[] TAR_MAGIC = "ustar".getBytes(StandardCharsets.US_ASCII);

    private BomFormatDetector() {}

    public static BomFormat detect(byte[] bytes) {
        if (isTar(bytes)) {
            return BomFormat.SPDX_2_JSON_ARCHIVE;
        }

        final int firstCharIndex = indexOfFirstNonWhitespace(bytes);
        if (firstCharIndex < 0) {
            return BomFormat.UNKNOWN;
        }

        return switch (bytes[firstCharIndex]) {
            case '{' -> detectJsonFormat(bytes);
            case '<' -> BomFormat.CYCLONEDX_XML;
            default -> BomFormat.UNKNOWN;
        };
    }

    static boolean isTar(byte[] bytes) {
        return bytes.length >= TAR_MAGIC_OFFSET + TAR_MAGIC.length
                && Arrays.equals(
                        bytes, TAR_MAGIC_OFFSET, TAR_MAGIC_OFFSET + TAR_MAGIC.length, TAR_MAGIC, 0, TAR_MAGIC.length);
    }

    private static int indexOfFirstNonWhitespace(byte[] bytes) {
        for (int i = 0; i < bytes.length; i++) {
            if (!Character.isWhitespace(bytes[i])) {
                return i;
            }
        }

        return -1;
    }

    private static BomFormat detectJsonFormat(byte[] bytes) {
        try (final JsonParser parser = JSON_MAPPER.createParser(bytes)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                return BomFormat.CYCLONEDX_JSON;
            }

            // Only top-level fields are inspected. Nested objects and arrays are skipped,
            // so that detection stays cheap even for very large documents.
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                final String fieldName = parser.currentName();
                final JsonToken valueToken = parser.nextToken();
                switch (fieldName) {
                    case "spdxVersion" -> {
                        return BomFormat.SPDX_2_JSON;
                    }
                    case "@context" -> {
                        if (isSpdx3Context(parser, valueToken)) {
                            return BomFormat.SPDX_3_JSON_LD;
                        }
                    }
                    case "bomFormat", "specVersion" -> {
                        return BomFormat.CYCLONEDX_JSON;
                    }
                    default -> parser.skipChildren();
                }
            }
        } catch (IOException e) {
            // Malformed JSON. Let the CycloneDX validation report it, as it did before SPDX was supported.
            return BomFormat.CYCLONEDX_JSON;
        }

        return BomFormat.CYCLONEDX_JSON;
    }

    private static boolean isSpdx3Context(JsonParser parser, JsonToken valueToken) throws IOException {
        if (valueToken == JsonToken.VALUE_STRING) {
            return isSpdx3ContextUrl(parser.getText());
        }
        if (valueToken != JsonToken.START_ARRAY) {
            parser.skipChildren();
            return false;
        }

        boolean isSpdx3 = false;
        JsonToken token;
        while ((token = parser.nextToken()) != JsonToken.END_ARRAY && token != null) {
            if (token == JsonToken.VALUE_STRING) {
                isSpdx3 |= isSpdx3ContextUrl(parser.getText());
            } else {
                parser.skipChildren();
            }
        }

        return isSpdx3;
    }

    private static boolean isSpdx3ContextUrl(String url) {
        return url.contains("spdx.org/rdf/3.");
    }
}
