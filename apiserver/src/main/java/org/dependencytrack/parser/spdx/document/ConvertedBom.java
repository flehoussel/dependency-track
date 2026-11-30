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
import org.jspecify.annotations.Nullable;

import static java.util.Objects.requireNonNull;

/// A CycloneDX BOM converted from an SPDX document.
///
/// @param bom         The converted BOM.
/// @param specVersion Version of the SPDX specification the source document conforms to, e.g. `2.3`.
/// @since 5.3.0
public record ConvertedBom(Bom bom, @Nullable String specVersion) {

    public ConvertedBom {
        requireNonNull(bom, "bom must not be null");
    }
}
