// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package org.apache.doris.master;

import org.apache.doris.catalog.Env;
import org.apache.doris.catalog.Replica;
import org.apache.doris.catalog.Replica.ReplicaState;
import org.apache.doris.catalog.TabletInvertedIndex;
import org.apache.doris.catalog.TabletMeta;
import org.apache.doris.common.Config;
import org.apache.doris.common.jmockit.Deencapsulation;
import org.apache.doris.cooldown.CooldownConf;
import org.apache.doris.system.Backend;
import org.apache.doris.system.SystemInfoService;
import org.apache.doris.thrift.TBackend;
import org.apache.doris.thrift.TMasterResult;
import org.apache.doris.thrift.TPartitionVersionInfo;
import org.apache.doris.thrift.TReportRequest;
import org.apache.doris.thrift.TStatusCode;
import org.apache.doris.thrift.TStorageMedium;
import org.apache.doris.thrift.TTablet;
import org.apache.doris.thrift.TTabletInfo;
import org.apache.doris.thrift.TTabletMetaInfo;
import org.apache.doris.thrift.TTaskType;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.LinkedHashMultimap;
import com.google.common.collect.LinkedListMultimap;
import com.google.common.collect.ListMultimap;
import com.google.common.collect.Lists;
import com.google.common.collect.Maps;
import com.google.common.collect.SetMultimap;
import com.google.common.collect.Sets;
import mockit.Mock;
import mockit.MockUp;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;

public class ReportHandlerTest {
    private SystemInfoService systemInfoService;

    @Before
    public void setUp() {
        systemInfoService = new SystemInfoService();
        new MockUp<Env>() {
            @Mock
            public SystemInfoService getCurrentSystemInfo() {
                return systemInfoService;
            }
        };
    }

    private Backend addBackend(long beId) {
        Backend backend = new Backend(beId, "192.168.7." + (beId % 250), 9050);
        backend.setBePort(9060);
        systemInfoService.addBackend(backend);
        return backend;
    }

    private TReportRequest buildTaskReport(Backend backend) {
        return buildTaskReport(backend, -1);
    }

    private TReportRequest buildTaskReport(Backend backend, long runningTasks) {
        TReportRequest request = new TReportRequest();
        request.setBackend(new TBackend(backend.getHost(), backend.getBePort(), backend.getHttpPort()));
        Map<TTaskType, Set<Long>> tasks = Maps.newHashMap();
        request.setTasks(tasks);
        if (runningTasks >= 0) {
            request.setRunningTasks(runningTasks);
        }
        return request;
    }

    @Test
    public void testPutToQueueDedup() throws Exception {
        ReportHandler handler = new ReportHandler();
        Backend backend = addBackend(10001L);

        TMasterResult result1 = handler.handleReport(buildTaskReport(backend, 1));
        Assert.assertEquals(TStatusCode.OK, result1.getStatus().getStatusCode());
        TMasterResult result2 = handler.handleReport(buildTaskReport(backend, 2));
        Assert.assertEquals(TStatusCode.OK, result2.getStatus().getStatusCode());

        // a report of the same (backend, type) replaces the pending payload instead of
        // enqueueing a duplicated key
        int totalQueueSize = Deencapsulation.invoke(handler, "getTotalQueueSize");
        Assert.assertEquals(1, totalQueueSize);
        Map<?, ?> reportTasks = Deencapsulation.getField(handler, "reportTasks");
        Assert.assertEquals(1, reportTasks.size());

        // the consumer must take the latest payload of the backend, never the superseded one
        List<BlockingQueue<?>> queues = Deencapsulation.getField(handler, "reportQueues");
        int shard = (int) (10001L % queues.size());
        Object takenTask = Deencapsulation.invoke(handler, "takeReportTask", shard);
        Assert.assertNotNull(takenTask);
        long runningTasks = Deencapsulation.getField(takenTask, "runningTasks");
        Assert.assertEquals(2L, runningTasks);

        // after consumption nothing is left pending
        int remainingQueueSize = Deencapsulation.invoke(handler, "getTotalQueueSize");
        Assert.assertEquals(0, remainingQueueSize);
        Assert.assertEquals(0, ((Map<?, ?>) Deencapsulation.getField(handler, "reportTasks")).size());
    }

    @Test
    public void testShardRoutingByBackendId() throws Exception {
        ReportHandler handler = new ReportHandler();
        List<BlockingQueue<?>> queues = Deencapsulation.getField(handler, "reportQueues");
        int workerNum = queues.size();
        Assert.assertEquals(Math.max(1, Config.report_handler_worker_num), workerNum);

        long beId1 = 20000L;
        long beId2 = 20001L;
        handler.handleReport(buildTaskReport(addBackend(beId1)));
        handler.handleReport(buildTaskReport(addBackend(beId2)));

        int shard1 = (int) (beId1 % workerNum);
        int shard2 = (int) (beId2 % workerNum);
        if (shard1 == shard2) {
            Assert.assertEquals(2, queues.get(shard1).size());
        } else {
            Assert.assertEquals(1, queues.get(shard1).size());
            Assert.assertEquals(1, queues.get(shard2).size());
        }

        int totalQueueSize = Deencapsulation.invoke(handler, "getTotalQueueSize");
        Assert.assertEquals(2, totalQueueSize);
    }

    @Test
    public void testInterruptedCallerDoesNotOrphanQueueKey() throws Exception {
        ReportHandler handler = new ReportHandler();
        Backend backend = addBackend(30001L);

        Thread.currentThread().interrupt();
        try {
            TMasterResult res = handler.handleReport(buildTaskReport(backend, 1));
            Assert.assertEquals(TStatusCode.OK, res.getStatus().getStatusCode());
        } finally {
            Thread.interrupted();
        }

        int totalQueueSize = Deencapsulation.invoke(handler, "getTotalQueueSize");
        Assert.assertEquals(1, totalQueueSize);
        List<BlockingQueue<?>> queues = Deencapsulation.getField(handler, "reportQueues");
        int shard = (int) Math.floorMod(30001L, (long) queues.size());
        Object takenTask = Deencapsulation.invoke(handler, "takeReportTask", shard);
        Assert.assertNotNull(takenTask);
        Assert.assertEquals(0, (int) Deencapsulation.invoke(handler, "getTotalQueueSize"));
    }

    @Test
    public void testStaleTabletReportDoesNotOverwriteNewerQueuedReport() throws Exception {
        ReportHandler handler = new ReportHandler();
        Backend backend = addBackend(30002L);

        TReportRequest newer = new TReportRequest();
        newer.setBackend(new TBackend(backend.getHost(), backend.getBePort(), backend.getHttpPort()));
        newer.setTablets(Maps.newHashMap());
        newer.setReportVersion(11L);

        TReportRequest older = new TReportRequest();
        older.setBackend(new TBackend(backend.getHost(), backend.getBePort(), backend.getHttpPort()));
        older.setTablets(Maps.newHashMap());
        older.setReportVersion(10L);

        Assert.assertEquals(TStatusCode.OK, handler.handleReport(newer).getStatus().getStatusCode());
        Assert.assertEquals(TStatusCode.OK, handler.handleReport(older).getStatus().getStatusCode());

        List<BlockingQueue<?>> queues = Deencapsulation.getField(handler, "reportQueues");
        int shard = (int) Math.floorMod(30002L, (long) queues.size());
        Object takenTask = Deencapsulation.invoke(handler, "takeReportTask", shard);
        Assert.assertNotNull(takenTask);
        long reportVersion = Deencapsulation.getField(takenTask, "reportVersion");
        Assert.assertEquals(11L, reportVersion);
    }

    @Test
    public void testMultiChunkTabletReportLockFreeAggregation() {
        TabletInvertedIndex invertedIndex = new TabletInvertedIndex();
        long backendId = 40001L;
        long dbId = 100L;
        long tableId = 200L;
        long partitionId = 300L;
        long indexId = 400L;
        int totalTablets = 2500; // Exceeds 500-tablet chunk floor to exercise parallel chunk workers.

        Map<Long, TTablet> backendTablets = Maps.newHashMapWithExpectedSize(totalTablets);
        int expectedFound = 0;
        int expectedDeleted = 0;
        int expectedMigration = 0;
        for (int i = 0; i < totalTablets; i++) {
            long tabletId = 100000L + i;
            long replicaId = 200000L + i;
            TabletMeta meta = new TabletMeta(dbId, tableId, partitionId, indexId, 1, TStorageMedium.SSD);
            invertedIndex.addTablet(tabletId, meta);
            Replica replica = new Replica(replicaId, backendId, 1L, 1, 0L, 0L, 0L, ReplicaState.NORMAL, -1L, 1L);
            invertedIndex.addReplica(tabletId, replica);

            if (i % 10 == 0) {
                expectedDeleted++;
                continue;
            }
            expectedFound++;
            TTabletInfo info = new TTabletInfo();
            info.setTabletId(tabletId);
            info.setSchemaHash(1);
            info.setVersion(1L);
            info.setTotalVersionCount(1L);
            info.setReplicaId(replicaId);
            info.setPartitionId(partitionId);
            info.setUsed(true);
            info.setIsInMemory(false);
            if (i % 5 == 1) {
                info.setStorageMedium(TStorageMedium.SSD);
                expectedMigration++;
            } else {
                info.setStorageMedium(TStorageMedium.HDD);
            }
            TTablet tablet = new TTablet();
            tablet.setTabletInfos(Collections.singletonList(info));
            backendTablets.put(tabletId, tablet);
        }

        invertedIndex.setPartitionCollectInfoMap(ImmutableMap.of(
                partitionId, new PartitionInfoCollector.PartitionCollectInfo(5L, false)));
        Map<Long, Long> backendPartitionsVersion = Collections.singletonMap(partitionId, 2L);
        Map<Long, TStorageMedium> storageMediumMap = Collections.singletonMap(partitionId, TStorageMedium.HDD);

        ListMultimap<Long, Long> tabletSyncMap = LinkedListMultimap.create();
        ListMultimap<Long, Long> tabletDeleteFromMeta = LinkedListMultimap.create();
        Set<Long> tabletFoundInMeta = Sets.newHashSetWithExpectedSize(backendTablets.size());
        ListMultimap<TStorageMedium, Long> tabletMigrationMap = LinkedListMultimap.create();
        Map<Long, Long> partitionVersionSyncMap = Maps.newHashMap();
        Map<Long, SetMultimap<Long, TPartitionVersionInfo>> transactionsToPublish = Maps.newHashMap();
        SetMultimap<Long, Long> transactionsToClear = LinkedHashMultimap.create();
        ListMultimap<Long, Long> tabletRecoveryMap = LinkedListMultimap.create();
        List<TTabletMetaInfo> tabletToUpdate = Lists.newArrayList();
        List<CooldownConf> cooldownConfToPush = Lists.newArrayList();
        List<CooldownConf> cooldownConfToUpdate = Lists.newArrayList();

        boolean originalDisableCheck = Config.disable_storage_medium_check;
        Config.disable_storage_medium_check = false;
        try {
            invertedIndex.tabletReport(backendId, backendTablets, backendPartitionsVersion, storageMediumMap,
                    tabletSyncMap, tabletDeleteFromMeta, tabletFoundInMeta, tabletMigrationMap,
                    partitionVersionSyncMap, transactionsToPublish, transactionsToClear, tabletRecoveryMap,
                    tabletToUpdate, cooldownConfToPush, cooldownConfToUpdate);
        } finally {
            Config.disable_storage_medium_check = originalDisableCheck;
        }

        Assert.assertEquals(expectedFound, tabletFoundInMeta.size());
        Assert.assertEquals(expectedDeleted, tabletDeleteFromMeta.size());
        Assert.assertEquals(expectedMigration, tabletMigrationMap.get(TStorageMedium.HDD).size());
        Assert.assertEquals(Long.valueOf(5L), partitionVersionSyncMap.get(partitionId));
    }

    @Test
    public void testStorageMediumCollectorPublishRespectsInvalidationGeneration() {
        int originalCacheSec = Config.storage_medium_map_cache_second;
        boolean originalDisableCheck = Config.disable_storage_medium_check;
        Config.storage_medium_map_cache_second = 60;
        Config.disable_storage_medium_check = false;
        try {
            Env env = Env.getCurrentEnv();
            env.invalidateStorageMediumMapCache();
            long gen1 = env.getStorageMediumCacheGeneration();
            Map<Long, TStorageMedium> first = new HashMap<>();
            first.put(9001L, TStorageMedium.SSD);
            env.publishStorageMediumMapFromCollector(gen1, first, Collections.emptyMap(), System.currentTimeMillis());
            Assert.assertEquals(TStorageMedium.SSD, env.getPartitionIdToStorageMediumMap().get(9001L));

            // Simulate concurrent ALTER invalidation before an older collector scan finishes.
            env.invalidateStorageMediumMapCache();
            long gen2 = env.getStorageMediumCacheGeneration();
            Assert.assertTrue(gen2 > gen1);

            Map<Long, TStorageMedium> stale = new HashMap<>();
            stale.put(9001L, TStorageMedium.HDD);
            env.publishStorageMediumMapFromCollector(gen1, stale, Collections.emptyMap(), System.currentTimeMillis());
            Assert.assertNull(Deencapsulation.getField(env, "storageMediumMapCache"));

            // Publishing with the current generation populates the cache cleanly.
            Map<Long, TStorageMedium> fresh = new HashMap<>();
            fresh.put(9001L, TStorageMedium.HDD);
            env.publishStorageMediumMapFromCollector(gen2, fresh, Collections.emptyMap(), System.currentTimeMillis());
            Assert.assertEquals(TStorageMedium.HDD, env.getPartitionIdToStorageMediumMap().get(9001L));
        } finally {
            Config.storage_medium_map_cache_second = originalCacheSec;
            Config.disable_storage_medium_check = originalDisableCheck;
        }
    }
}
