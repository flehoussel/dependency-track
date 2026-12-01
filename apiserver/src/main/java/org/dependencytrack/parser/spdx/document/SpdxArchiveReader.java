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

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.io.input.CloseShieldInputStream;
import org.jspecify.annotations.Nullable;

import java.io.ByteArrayInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;

/// Iterates over the JSON files of a tar archive, one at a time.
///
/// Entries are streamed and never extracted to disk.
final class SpdxArchiveReader implements Closeable {

    record Entry(String name, InputStream content) {}

    private final TarArchiveInputStream tarInputStream;

    SpdxArchiveReader(byte[] tarBytes) {
        this.tarInputStream = new TarArchiveInputStream(new ByteArrayInputStream(tarBytes));
    }

    /// @return The next JSON entry, or `null` when the archive has no more of them.
    /// The entry's content is only readable until the next call.
    @Nullable
    Entry nextJsonEntry() throws IOException {
        TarArchiveEntry tarEntry;
        while ((tarEntry = tarInputStream.getNextEntry()) != null) {
            if (!tarEntry.isFile()
                    || !tarEntry.getName().toLowerCase(Locale.ROOT).endsWith(".json")) {
                continue;
            }

            // Jackson closes the streams it reads from. The archive stream must stay open for the next entry.
            return new Entry(tarEntry.getName(), CloseShieldInputStream.wrap(tarInputStream));
        }

        return null;
    }

    @Override
    public void close() throws IOException {
        tarInputStream.close();
    }
}
