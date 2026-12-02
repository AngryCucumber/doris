// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.datasource.massdb;

import org.apache.doris.common.DdlException;
import org.apache.doris.datasource.CatalogFactory;
import org.apache.doris.datasource.CatalogIf;
import org.apache.doris.datasource.CatalogLog;
import org.apache.doris.datasource.paimon.PaimonExternalCatalog;
import org.apache.doris.datasource.paimon.PaimonMetadataOps;
import org.apache.doris.datasource.property.metastore.AbstractPaimonProperties;
import org.apache.doris.datasource.property.metastore.MetastoreProperties;
import org.apache.doris.nereids.trees.plans.commands.CreateCatalogCommand;
import org.apache.doris.persist.gson.GsonUtils;

import com.google.common.collect.Maps;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * "massdb-lake" is accepted as a catalog type and behaves as a Paimon catalog, while reporting the type it was
 * created with; "paimon" catalogs are unchanged.
 */
public class MassdbLakeCatalogTypeTest {
    private static String warehouse;

    @BeforeAll
    public static void createWarehouse() throws Exception {
        Path warehousePath = Files.createTempDirectory("massdb_lake_warehouse_");
        warehouse = "file://" + warehousePath.toAbsolutePath() + "/";
    }

    private static Map<String, String> props(String type) {
        Map<String, String> props = new HashMap<>();
        props.put("type", type);
        props.put("paimon.catalog.type", "filesystem");
        props.put("warehouse", warehouse);
        return props;
    }

    private static PaimonExternalCatalog create(long id, String name, String type) throws DdlException {
        CreateCatalogCommand command = new CreateCatalogCommand(name, true, "", "comment", props(type));
        CatalogIf catalog = CatalogFactory.createFromCommand(id, command);
        Assertions.assertTrue(catalog instanceof PaimonExternalCatalog, catalog.getClass().getName());
        return (PaimonExternalCatalog) catalog;
    }

    @Test
    public void testMetastoreTypeAlias() {
        Assertions.assertEquals(Optional.of(MetastoreProperties.Type.PAIMON),
                MetastoreProperties.Type.fromString("massdb-lake"));
        Assertions.assertEquals(Optional.of(MetastoreProperties.Type.PAIMON),
                MetastoreProperties.Type.fromString(" MassDB-Lake "));
        Assertions.assertEquals(Optional.of(MetastoreProperties.Type.PAIMON),
                MetastoreProperties.Type.fromString("paimon"));
    }

    @Test
    public void testCreateReportsItsTypeAndSharesThePaimonWarehouse() throws Exception {
        PaimonExternalCatalog lake = create(101L, "lake_ctl", "massdb-lake");
        PaimonExternalCatalog paimon = create(102L, "paimon_ctl", "paimon");
        PaimonExternalCatalog upper = create(103L, "upper_ctl", "MASSDB-LAKE");

        Assertions.assertEquals("massdb-lake", lake.getType());
        Assertions.assertEquals("massdb-lake", upper.getType());
        Assertions.assertEquals("paimon", paimon.getType());
        Assertions.assertEquals("massdb-lake", lake.getProperties().get("type"));

        lake.makeSureInitialized();
        paimon.makeSureInitialized();
        Assertions.assertTrue(lake.getCatalogProperty().getMetastoreProperties() instanceof AbstractPaimonProperties);
        Assertions.assertEquals(MetastoreProperties.Type.PAIMON,
                lake.getCatalogProperty().getMetastoreProperties().getType());

        // A database created through the Paimon catalog is visible through the MassDB Lake catalog and back.
        PaimonMetadataOps paimonOps = (PaimonMetadataOps) paimon.getMetadataOps();
        PaimonMetadataOps lakeOps = (PaimonMetadataOps) lake.getMetadataOps();
        paimonOps.createDbImpl("from_paimon", true, Maps.newHashMap());
        lakeOps.createDbImpl("from_lake", true, Maps.newHashMap());
        Assertions.assertTrue(lakeOps.listDatabaseNames().contains("from_paimon"));
        Assertions.assertTrue(paimonOps.listDatabaseNames().contains("from_lake"));
    }

    @Test
    public void testReplayFromEditLog() throws Exception {
        CatalogLog log = new CatalogLog();
        log.setCatalogId(201L);
        log.setCatalogName("replayed_lake");
        log.setResource("");
        log.setComment("");
        log.setProps(props("massdb-lake"));
        CatalogIf catalog = CatalogFactory.createFromLog(log);
        Assertions.assertTrue(catalog instanceof PaimonExternalCatalog);
        Assertions.assertEquals("massdb-lake", catalog.getType());
    }

    @Test
    public void testImageRoundTripKeepsTheType() throws Exception {
        PaimonExternalCatalog lake = create(301L, "image_lake", "massdb-lake");
        String json = GsonUtils.GSON.toJson(lake, CatalogIf.class);
        CatalogIf restored = GsonUtils.GSON.fromJson(json, CatalogIf.class);
        Assertions.assertTrue(restored instanceof PaimonExternalCatalog, restored.getClass().getName());
        Assertions.assertEquals("massdb-lake", restored.getType());
        Assertions.assertEquals("massdb-lake", restored.getProperties().get("type"));

        PaimonExternalCatalog paimon = create(302L, "image_paimon", "paimon");
        CatalogIf restoredPaimon = GsonUtils.GSON.fromJson(GsonUtils.GSON.toJson(paimon, CatalogIf.class),
                CatalogIf.class);
        Assertions.assertEquals("paimon", restoredPaimon.getType());
    }

    @Test
    public void testOtherSpellingsStayUnknown() {
        DdlException e = Assertions.assertThrows(DdlException.class,
                () -> create(401L, "bad_ctl", "massdb_lake"));
        Assertions.assertTrue(e.getMessage().contains("Unknown catalog type"), e.getMessage());
    }
}
