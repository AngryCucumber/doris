// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.
// Modified for MassDB SQL. See MODIFICATIONS.md for details.

package org.apache.doris.persist.meta;

import org.apache.doris.common.FeConstants;
import org.apache.doris.common.io.Text;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.RandomAccessFile;

public class MetaJsonHeader {
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    public static final String IMAGE_VERSION = FeConstants.meta_format.getVersion();
    public static final int MASSDB_LICENSE_FORMAT_V1 = 1;
    // the version of image format
    public String imageVersion;
    // Decoupled MassDB license image gate; omitted when absent so legacy and upstream headers stay unchanged.
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public Integer massdbLicenseFormat;

    public static MetaJsonHeader read(RandomAccessFile raf) throws IOException {
        String jsonHeader = Text.readString(raf);
        return MetaJsonHeader.fromJson(jsonHeader);
    }

    public static void write(RandomAccessFile raf) throws IOException {
        write(raf, null);
    }

    public static void write(RandomAccessFile raf, Integer massdbLicenseFormat) throws IOException {
        MetaJsonHeader metaJsonHeader = new MetaJsonHeader();
        metaJsonHeader.imageVersion = IMAGE_VERSION;
        metaJsonHeader.massdbLicenseFormat = massdbLicenseFormat;
        String jsonHeader = MetaJsonHeader.toJson(metaJsonHeader);
        Text.writeString(raf, jsonHeader);
    }

    private static MetaJsonHeader fromJson(String json) throws IOException {
        return (MetaJsonHeader) OBJECT_MAPPER.readValue(json, MetaJsonHeader.class);
    }

    private static String toJson(MetaJsonHeader jsonHeader) throws IOException {
        return OBJECT_MAPPER.writeValueAsString(jsonHeader);
    }
}
