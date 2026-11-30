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

/// Serialization formats accepted for BOM uploads.
///
/// @since 5.3.0
public enum BomFormat {
    CYCLONEDX_JSON("CycloneDX", "application/vnd.cyclonedx+json"),
    CYCLONEDX_XML("CycloneDX", "application/vnd.cyclonedx+xml"),
    SPDX_2_JSON("SPDX", "application/spdx+json"),
    SPDX_3_JSON_LD("SPDX", "application/spdx+json; version=3"),

    /// A tar archive of SPDX 2 JSON documents that reference each other,
    /// as produced by the Yocto Project's `create-spdx` class.
    SPDX_2_JSON_ARCHIVE("SPDX", "application/x-tar"),

    /// Neither CycloneDX nor SPDX could be recognized.
    /// Treated as CycloneDX, so that the existing CycloneDX error reporting applies.
    UNKNOWN("CycloneDX", "application/octet-stream");

    private final String specName;
    private final String mediaType;

    BomFormat(String specName, String mediaType) {
        this.specName = specName;
        this.mediaType = mediaType;
    }

    /// @return The name of the specification, as recorded for BOM imports and notifications.
    public String specName() {
        return specName;
    }

    public String mediaType() {
        return mediaType;
    }

    public boolean isSpdx() {
        return this == SPDX_2_JSON || this == SPDX_3_JSON_LD || this == SPDX_2_JSON_ARCHIVE;
    }
}
