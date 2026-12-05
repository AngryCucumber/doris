// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.

package org.apache.doris.massdb.license;

import org.apache.doris.catalog.Env;
import org.apache.doris.common.Config;
import org.apache.doris.common.util.NetUtils;
import org.apache.doris.ha.BDBHA;
import org.apache.doris.ha.FrontendNodeType;
import org.apache.doris.ha.HAProtocol;
import org.apache.doris.service.ExecuteEnv;
import org.apache.doris.system.Backend;
import org.apache.doris.system.Frontend;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.net.HostAndPort;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.HttpsURLConnection;

/**
 * FE-only proof, before the one-time deployment initialization, that every registered FE carries the license
 * module and can therefore replay license journal records. Package bytes and installed trust are not compared;
 * imports never probe other FEs because every licensed FE version can replay the records they write. Members of
 * the BDBJE replication group that the frontends map does not list (an ADD FRONTEND this FE skipped) are probed
 * as well, so an FE on an older package never learns about licensing from a record it cannot replay.
 */
public final class LicenseFeCompatibility {
    private static final Logger LOG = LogManager.getLogger(LicenseFeCompatibility.class);
    public static final String CLUSTER_TOKEN_HEADER = "X-MassDB-License-Cluster-Token";
    public static final int IMAGE_HEADER_GATE_VERSION = 1;
    private static final int MAX_CAPABILITY_BYTES = 64 * 1024;
    private static final long PROBE_BUDGET_NANOS = TimeUnit.SECONDS.toNanos(10);
    private static final DiagnosticLimiter DIAGNOSTICS = new DiagnosticLimiter();
    private static final DiagnosticLimiter HEADER_GATE_DIAGNOSTICS = new DiagnosticLimiter();
    private static final List<Integer> OPCODES = Arrays.asList(6200, 6201, 6202, 6203, 6204, 6205);
    private static final ObjectMapper JSON = LicenseCodec.strictMapper(8, MAX_CAPABILITY_BYTES, 4096, 128);
    private static final JsonNode OPCODES_NODE = JSON.valueToTree(OPCODES);
    private static final ExecutorService PROBE_EXECUTOR = createProbeExecutor();

    private LicenseFeCompatibility() {
    }

    private static ExecutorService createProbeExecutor() {
        AtomicInteger counter = new AtomicInteger();
        return new ThreadPoolExecutor(0, 8, 60L, TimeUnit.SECONDS, new SynchronousQueue<>(),
                runnable -> {
                    Thread thread = new Thread(runnable, "license-fe-probe-" + counter.incrementAndGet());
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.CallerRunsPolicy());
    }

    private static final class ProbeOutcome {
        private final Frontend frontend;
        private final JsonNode capability;
        private final long beforeMillis;
        private final long afterMillis;
        private final Throwable error;

        private ProbeOutcome(Frontend frontend, JsonNode capability, long beforeMillis, long afterMillis,
                Throwable error) {
            this.frontend = frontend;
            this.capability = capability;
            this.beforeMillis = beforeMillis;
            this.afterMillis = afterMillis;
            this.error = error;
        }
    }

    private static ProbeOutcome probeOne(Frontend frontend, String token, long deadline, int port) {
        long before = LicenseClock.SYSTEM.wallTimeMillis();
        try {
            JsonNode capability = probe(frontend, token, deadline, port);
            long after = LicenseClock.SYSTEM.wallTimeMillis();
            return new ProbeOutcome(frontend, capability, before, after, null);
        } catch (IOException | RuntimeException e) {
            return new ProbeOutcome(frontend, null, before, LicenseClock.SYSTEM.wallTimeMillis(), e);
        }
    }

    /**
     * Probes peer FEs concurrently across distinct HTTP endpoints under a shared deadline so one slow or
     * unreachable peer cannot starve others, while preserving sequential probes when multiple entries share an
     * endpoint.
     */
    private static List<ProbeOutcome> probePeers(List<Frontend> targets, String token, long deadline,
            Map<String, Integer> ports) {
        if (targets.isEmpty()) {
            return Collections.emptyList();
        }
        int defaultPort = Config.enable_https ? Config.https_port : Config.http_port;
        Map<String, List<Integer>> byEndpoint = new LinkedHashMap<>();
        int[] targetPorts = new int[targets.size()];
        for (int i = 0; i < targets.size(); i++) {
            Frontend frontend = targets.get(i);
            int port = managementPort(frontend, defaultPort, ports);
            targetPorts[i] = port;
            String endpoint = NetUtils.getHostPortInAccessibleFormat(frontend.getHost(), port);
            byEndpoint.computeIfAbsent(endpoint, ignored -> new ArrayList<>(1)).add(i);
        }
        ProbeOutcome[] results = new ProbeOutcome[targets.size()];
        if (byEndpoint.size() == 1) {
            for (int i = 0; i < targets.size(); i++) {
                results[i] = probeOne(targets.get(i), token, deadline, targetPorts[i]);
            }
            return Arrays.asList(results);
        }
        List<List<Integer>> groups = new ArrayList<>(byEndpoint.values());
        List<CompletableFuture<List<ProbeOutcome>>> futures = new ArrayList<>(groups.size());
        for (List<Integer> indices : groups) {
            futures.add(CompletableFuture.supplyAsync(() -> {
                List<ProbeOutcome> groupOutcomes = new ArrayList<>(indices.size());
                for (int idx : indices) {
                    groupOutcomes.add(probeOne(targets.get(idx), token, deadline, targetPorts[idx]));
                }
                return groupOutcomes;
            }, PROBE_EXECUTOR));
        }
        for (int g = 0; g < groups.size(); g++) {
            List<Integer> indices = groups.get(g);
            CompletableFuture<List<ProbeOutcome>> future = futures.get(g);
            List<ProbeOutcome> groupOutcomes = null;
            Throwable failure = null;
            long remainingNanos = deadline - System.nanoTime();
            try {
                if (remainingNanos <= 0) {
                    groupOutcomes = future.isDone() ? future.getNow(null) : null;
                    if (groupOutcomes == null) {
                        failure = new ProbeFailure("PROBE_DEADLINE", 0);
                    }
                } else {
                    groupOutcomes = future.get(remainingNanos, TimeUnit.NANOSECONDS);
                }
            } catch (TimeoutException e) {
                failure = new ProbeFailure("PROBE_DEADLINE", 0);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                failure = new ProbeFailure("PROBE_UNAVAILABLE", 0);
            } catch (ExecutionException e) {
                failure = e.getCause();
            }
            for (int k = 0; k < indices.size(); k++) {
                int idx = indices.get(k);
                results[idx] = groupOutcomes != null ? groupOutcomes.get(k)
                        : new ProbeOutcome(targets.get(idx), null, 0, 0, failure);
            }
        }
        return Arrays.asList(results);
    }

    public static Map<String, Object> localCapability(Env env, String trustDigest) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("schema_version", 1);
        result.put("format_version", 1);
        result.put("image_header_gate", IMAGE_HEADER_GATE_VERSION);
        result.put("module", "massdbLicenseV1");
        result.put("journal_opcodes", OPCODES);
        result.put("fe_node_name", env.getNodeName());
        result.put("fe_host", env.getSelfNode() == null ? null : env.getSelfNode().getHost());
        result.put("edit_log_port", env.getSelfNode() == null ? 0 : env.getSelfNode().getPort());
        result.put("process_uuid", ExecuteEnv.getInstance().getProcessUUID());
        // Retained for earlier FEs and diagnostics; the package is no longer hashed or compared.
        result.put("package_sha256", null);
        result.put("trust_sha256", trustDigest);
        result.put("trust_ready", trustDigest != null);
        // For the master's peer clock check; earlier FEs do not report it and count as unavailable.
        // The license time source, as the peer clock check below; it is the OS clock outside the clock drills.
        result.put("wall_time_millis", LicenseClock.SYSTEM.wallTimeMillis());
        return Collections.unmodifiableMap(result);
    }

    /**
     * Compare this FE's wall clock with the other registered FEs. AGREE when a majority of the responding FEs
     * (this one included) is within the tolerance of ours; OUTLIER when a majority disagrees with ours and
     * agrees among itself; UNKNOWN otherwise, including fewer than three FEs or too few answers. Probes run on
     * the verification executor, never on the member/import queue.
     */
    public static LicenseClock.PeerVerdict peerClockVerdict(Env env, long selfWallMillis, long toleranceMillis) {
        List<Frontend> frontends = env.getFrontends(null);
        if (env.getNodeName() == null || frontends.size() < 3) {
            return LicenseClock.PeerVerdict.UNKNOWN;
        }
        Map<String, Integer> ports;
        try {
            ports = managementPorts(Config.massdb_license_fe_management_ports);
        } catch (IOException e) {
            return LicenseClock.PeerVerdict.UNKNOWN;
        }
        List<Frontend> targets = remoteFrontends(env, frontends);
        long deadline = System.nanoTime() + PROBE_BUDGET_NANOS;
        List<Long> peers = new ArrayList<>(targets.size());
        for (ProbeOutcome outcome : probePeers(targets, env.getToken(), deadline, ports)) {
            if (outcome.error != null || outcome.capability == null) {
                continue;
            }
            JsonNode wall = outcome.capability.get("wall_time_millis");
            if (wall == null || !wall.isIntegralNumber() || !wall.canConvertToLong() || wall.longValue() < 0
                    || wall.longValue() > LicenseClock.MAX_MILLIS) {
                continue;
            }
            // The peer read its clock during this round trip: compare it with ours at the round trip's midpoint
            // and carry the difference to the moment selfWallMillis was read (review L8).
            peers.add(selfWallMillis + (wall.longValue() - (outcome.beforeMillis
                    + (outcome.afterMillis - outcome.beforeMillis) / 2)));
        }
        return peerVerdict(selfWallMillis, peers, toleranceMillis);
    }

    /**
     * Registered FEs (other than this one) whose effective trust digest differs from ours, as "node=digest prefix".
     * Unreachable FEs and FEs without a digest are skipped; this is a periodic warning, never a gate.
     */
    public static List<String> trustDigestMismatches(Env env, String localDigest) {
        List<String> mismatches = new ArrayList<>();
        if (env.getNodeName() == null || localDigest == null) {
            return mismatches;
        }
        Map<String, Integer> ports;
        try {
            ports = managementPorts(Config.massdb_license_fe_management_ports);
        } catch (IOException e) {
            return mismatches;
        }
        List<Frontend> targets = remoteFrontends(env, env.getFrontends(null));
        long deadline = System.nanoTime() + PROBE_BUDGET_NANOS;
        for (ProbeOutcome outcome : probePeers(targets, env.getToken(), deadline, ports)) {
            if (outcome.error != null || outcome.capability == null) {
                continue;
            }
            JsonNode digest = outcome.capability.get("trust_sha256");
            if (digest == null || !digest.isTextual() || !LicenseText.isHex64(digest.textValue())) {
                continue;
            }
            if (!localDigest.equals(digest.textValue())) {
                mismatches.add(safeIdentity(outcome.frontend.getNodeName()) + "="
                        + digest.textValue().substring(0, 12));
            }
        }
        return mismatches;
    }

    private static List<Frontend> remoteFrontends(Env env, List<Frontend> frontends) {
        List<Frontend> targets = new ArrayList<>(Math.max(0, frontends.size() - 1));
        for (Frontend frontend : frontends) {
            if (!frontend.getNodeName().equals(env.getNodeName())) {
                targets.add(frontend);
            }
        }
        return targets;
    }

    static LicenseClock.PeerVerdict peerVerdict(long selfWallMillis, List<Long> peers, long toleranceMillis) {
        int total = peers.size() + 1;
        if (total < 3) {
            return LicenseClock.PeerVerdict.UNKNOWN;
        }
        int agree = 1;
        List<Long> disagreeing = new ArrayList<>();
        for (long peer : peers) {
            if (Math.abs(peer - selfWallMillis) <= toleranceMillis) {
                agree++;
            } else {
                disagreeing.add(peer);
            }
        }
        if (agree * 2 > total) {
            return LicenseClock.PeerVerdict.AGREE;
        }
        if (disagreeing.size() * 2 > total) {
            Collections.sort(disagreeing);
            long median = disagreeing.get(disagreeing.size() / 2);
            for (long peer : disagreeing) {
                if (Math.abs(peer - median) > toleranceMillis) {
                    return LicenseClock.PeerVerdict.UNKNOWN;
                }
            }
            return LicenseClock.PeerVerdict.OUTLIER;
        }
        return LicenseClock.PeerVerdict.UNKNOWN;
    }

    /** Registered FE identity proof is independent of BE capacity and heartbeat liveness. */
    public static long frontendVersion(Env env) {
        return membershipVersion(frontendIdentities(env.getFrontends(null)));
    }

    public static LicenseManager.Membership membership(Env env) {
        List<String> identities = frontendIdentities(env.getFrontends(null));
        int feCount = identities.size();
        List<Long> backendIds = env.getClusterInfo().getAllBackendIds(false);
        for (Long id : backendIds) {
            Backend backend = env.getClusterInfo().getBackend(id);
            if (backend == null) {
                // The caller retries if membership changes across verification/commit.
                identities.add("be:" + id + ":removed");
            } else {
                identities.add("be:" + id + ":" + backend.getHost() + ":" + backend.getHeartbeatPort());
            }
        }
        Collections.sort(identities);
        return new LicenseManager.Membership(feCount, backendIds.size(), membershipVersion(identities));
    }

    public static boolean checkAll(Env env, Map<String, Object> local) {
        return checkAll(env, local, DIAGNOSTICS);
    }

    /**
     * Returns true when every remote registered FE and every unregistered BDBJE replication-group member
     * advertises {@code image_header_gate >= 1}, making it safe for checkpoints to leave legacy
     * {@code FeMetaVersion = 141} and write {@code MetaJsonHeader.massdbLicenseFormat = 1}.
     */
    public static boolean allPeersSupportImageHeaderGate(Env env) {
        return allPeersSupportImageHeaderGate(env, HEADER_GATE_DIAGNOSTICS);
    }

    static boolean allPeersSupportImageHeaderGate(Env env, DiagnosticLimiter diagnostics) {
        if (env == null) {
            return true;
        }
        List<Frontend> frontends = env.getFrontends(null);
        if (frontends.isEmpty()) {
            return true;
        }
        if (env.getNodeName() == null) {
            return reject(env, null, "IMAGE_HEADER_GATE_LOCAL_IDENTITY_UNAVAILABLE", "fe_node_name", 0, diagnostics);
        }
        List<String> before = frontendIdentities(frontends);
        Map<String, Integer> ports;
        try {
            ports = managementPorts(Config.massdb_license_fe_management_ports);
        } catch (IOException e) {
            return reject(env, null, "MANAGEMENT_PORTS_INVALID", "massdb_license_fe_management_ports", 0, diagnostics);
        }
        List<Frontend> remote = new ArrayList<>();
        boolean foundSelf = false;
        for (Frontend frontend : frontends) {
            if (frontend.getNodeName().equals(env.getNodeName())) {
                foundSelf = true;
            } else {
                remote.add(frontend);
            }
        }
        if (!foundSelf) {
            return reject(env, null, "IMAGE_HEADER_GATE_SELF_NOT_REGISTERED", "membership", 0, diagnostics);
        }
        List<Frontend> unknownMembers = new ArrayList<>();
        for (InetSocketAddress member : unregisteredGroupMembers(env, frontends)) {
            unknownMembers.add(new Frontend(FrontendNodeType.UNKNOWN, "replication-group-member",
                    member.getHostString(), member.getPort()));
        }
        if (remote.isEmpty() && unknownMembers.isEmpty()) {
            return before.equals(frontendIdentities(env.getFrontends(null)));
        }
        long deadline = System.nanoTime() + PROBE_BUDGET_NANOS;
        for (ProbeOutcome outcome : probePeers(remote, env.getToken(), deadline, ports)) {
            if (outcome.error != null) {
                return rejectProbeError(env, outcome.frontend, outcome.error, diagnostics);
            }
            String mismatch = moduleMismatchField(outcome.capability, outcome.frontend);
            if (mismatch != null) {
                return reject(env, outcome.frontend, "IMAGE_HEADER_GATE_UNSUPPORTED", mismatch, 0, diagnostics);
            }
            if (!supportsImageHeaderGate(outcome.capability)) {
                return reject(env, outcome.frontend, "IMAGE_HEADER_GATE_UNSUPPORTED",
                        "image_header_gate", 0, diagnostics);
            }
        }
        for (ProbeOutcome outcome : probePeers(unknownMembers, env.getToken(), deadline, ports)) {
            if (outcome.error != null) {
                return rejectProbeError(env, outcome.frontend, outcome.error, diagnostics);
            }
            String mismatch = moduleMismatchField(outcome.capability, outcome.frontend);
            if (mismatch != null) {
                return reject(env, outcome.frontend, "IMAGE_HEADER_GATE_UNSUPPORTED", mismatch, 0, diagnostics);
            }
            if (!supportsImageHeaderGate(outcome.capability)) {
                return reject(env, outcome.frontend, "IMAGE_HEADER_GATE_UNSUPPORTED",
                        "image_header_gate", 0, diagnostics);
            }
        }
        return before.equals(frontendIdentities(env.getFrontends(null)))
                || reject(env, null, "MEMBERSHIP_CHANGED", "membership", 0, diagnostics);
    }

    static boolean supportsImageHeaderGate(JsonNode capability) {
        if (capability == null || !capability.isObject()) {
            return false;
        }
        JsonNode node = capability.path("image_header_gate");
        return node.isIntegralNumber() && node.canConvertToInt() && node.asInt() >= IMAGE_HEADER_GATE_VERSION;
    }

    static boolean checkAll(Env env, Map<String, Object> local, DiagnosticLimiter diagnostics) {
        if (env.getNodeName() == null) {
            return reject(env, null, "LOCAL_IDENTITY_UNAVAILABLE", "fe_node_name", 0, diagnostics);
        }
        List<Frontend> frontends = env.getFrontends(null);
        List<String> before = frontendIdentities(frontends);
        if (frontends.isEmpty()) {
            return reject(env, null, "EMPTY_MEMBERSHIP", "membership", 0, diagnostics);
        }
        Map<String, Integer> ports;
        try {
            ports = managementPorts(Config.massdb_license_fe_management_ports);
        } catch (IOException e) {
            return reject(env, null, "MANAGEMENT_PORTS_INVALID", "massdb_license_fe_management_ports", 0, diagnostics);
        }
        Map<String, Integer> hostCounts = new LinkedHashMap<>();
        List<Frontend> remote = new ArrayList<>();
        boolean foundSelf = false;
        for (Frontend frontend : frontends) {
            hostCounts.merge(frontend.getHost(), 1, Integer::sum);
            if (frontend.getNodeName().equals(env.getNodeName())) {
                foundSelf = true;
                String mismatch = mismatchField(JSON.valueToTree(local), frontend, local, false);
                if (mismatch != null) {
                    return reject(env, frontend, "CAPABILITY_MISMATCH", mismatch, 0, diagnostics);
                }
            } else {
                remote.add(frontend);
            }
        }
        if (!foundSelf) {
            return reject(env, null, "SELF_NOT_REGISTERED", "membership", 0, diagnostics);
        }
        long deadline = System.nanoTime() + PROBE_BUDGET_NANOS;
        for (ProbeOutcome outcome : probePeers(remote, env.getToken(), deadline, ports)) {
            if (outcome.error != null) {
                return rejectProbeError(env, outcome.frontend, outcome.error, diagnostics);
            }
            boolean reliableHeartbeat = hostCounts.get(outcome.frontend.getHost()) == 1;
            String mismatch = mismatchField(outcome.capability, outcome.frontend, local, reliableHeartbeat);
            if (mismatch != null) {
                return reject(env, outcome.frontend, "CAPABILITY_MISMATCH", mismatch, 0, diagnostics);
            }
        }
        List<Frontend> unknownMembers = new ArrayList<>();
        for (InetSocketAddress member : unregisteredGroupMembers(env, frontends)) {
            unknownMembers.add(new Frontend(FrontendNodeType.UNKNOWN, "replication-group-member",
                    member.getHostString(), member.getPort()));
        }
        for (ProbeOutcome outcome : probePeers(unknownMembers, env.getToken(), deadline, ports)) {
            if (outcome.error != null) {
                return rejectProbeError(env, outcome.frontend, outcome.error, diagnostics);
            }
            String mismatch = moduleMismatchField(outcome.capability, outcome.frontend);
            if (mismatch != null) {
                return reject(env, outcome.frontend, "CAPABILITY_MISMATCH", mismatch, 0, diagnostics);
            }
        }
        return before.equals(frontendIdentities(env.getFrontends(null)))
                || reject(env, null, "MEMBERSHIP_CHANGED", "membership", 0, diagnostics);
    }

    private static boolean rejectProbeError(Env env, Frontend frontend, Throwable error,
            DiagnosticLimiter diagnostics) {
        if (error instanceof ProbeFailure) {
            ProbeFailure failure = (ProbeFailure) error;
            return reject(env, frontend, failure.reason, "probe", failure.httpStatus, diagnostics);
        }
        if (error instanceof SocketTimeoutException) {
            return reject(env, frontend, "PROBE_TIMEOUT", "probe", 0, diagnostics);
        }
        if (error instanceof JsonProcessingException) {
            return reject(env, frontend, "INVALID_CAPABILITY_JSON", "response", 0, diagnostics);
        }
        return reject(env, frontend, "PROBE_UNAVAILABLE", "probe", 0, diagnostics);
    }

    /**
     * Replication group members (electable and observer nodes) without a frontends entry of the same host and
     * edit-log port. A host written differently in the two places only costs one extra probe of a known FE.
     */
    static List<InetSocketAddress> unregisteredGroupMembers(Env env, List<Frontend> frontends) {
        List<InetSocketAddress> result = new ArrayList<>();
        HAProtocol protocol = env.getHaProtocol();
        if (!(protocol instanceof BDBHA)) {
            return result;
        }
        BDBHA bdbha = (BDBHA) protocol;
        List<InetSocketAddress> members = new ArrayList<>(bdbha.getElectableNodes(true));
        members.addAll(bdbha.getObserverNodes());
        for (InetSocketAddress member : members) {
            boolean registered = false;
            for (Frontend frontend : frontends) {
                if (frontend.getEditLogPort() == member.getPort() && (frontend.getHost().equals(member.getHostString())
                        || (member.getAddress() != null
                            && frontend.getHost().equals(member.getAddress().getHostAddress())))) {
                    registered = true;
                    break;
                }
            }
            if (!registered && result.size() < 1024) {
                result.add(member);
            }
        }
        return result;
    }

    /** Module proof for a member whose node name is unknown here; the edit-log port ties the answer to the member. */
    private static String moduleMismatchField(JsonNode capability, Frontend member) {
        if (capability == null || !capability.isObject()) {
            return "response";
        }
        if (!intEquals(capability.path("schema_version"), 1)) {
            return "schema_version";
        }
        if (!intEquals(capability.path("format_version"), 1)) {
            return "format_version";
        }
        if (!"massdbLicenseV1".equals(capability.path("module").asText())) {
            return "module";
        }
        if (!OPCODES_NODE.equals(capability.path("journal_opcodes"))) {
            return "journal_opcodes";
        }
        if (!intEquals(capability.path("edit_log_port"), member.getEditLogPort())) {
            return "edit_log_port";
        }
        return null;
    }

    private static boolean intEquals(JsonNode node, int expected) {
        return node.isIntegralNumber() && node.canConvertToInt() && node.asInt() == expected;
    }

    static boolean matches(JsonNode capability, Frontend frontend, Map<String, Object> local,
            boolean checkHeartbeatProcess) {
        return mismatchField(capability, frontend, local, checkHeartbeatProcess) == null;
    }

    private static String mismatchField(JsonNode capability, Frontend frontend, Map<String, Object> local,
            boolean checkHeartbeatProcess) {
        String moduleError = moduleMismatchField(capability, frontend);
        if (moduleError != null) {
            return moduleError;
        }
        if (!frontend.getNodeName().equals(capability.path("fe_node_name").asText())) {
            return "fe_node_name";
        }
        if (!frontend.getHost().equals(capability.path("fe_host").asText())) {
            return "fe_host";
        }
        JsonNode uuid = capability.path("process_uuid");
        if (!uuid.isIntegralNumber() || !uuid.canConvertToLong() || uuid.asLong() == 0) {
            return "process_uuid";
        }
        return !checkHeartbeatProcess || frontend.getProcessUUID() == 0
                || frontend.getProcessUUID() == uuid.asLong() ? null : "process_uuid";
    }

    private static boolean reject(Env env, Frontend frontend, String reason, String field, int httpStatus,
            DiagnosticLimiter diagnostics) {
        if (diagnostics.acquire(System.nanoTime())) {
            String node = frontend == null ? env.getNodeName() : frontend.getNodeName();
            String host = frontend == null ? env.getSelfNode() == null ? null : env.getSelfNode().getHost()
                    : frontend.getHost();
            int port = frontend == null ? env.getSelfNode() == null ? 0 : env.getSelfNode().getPort()
                    : frontend.getEditLogPort();
            // Never include a capability value, cluster token, HTTP body or exception/provider message.
            LOG.warn("License FE compatibility proof failed: node={}, host={}, editLogPort={}, "
                            + "reason={}, field={}, httpStatus={}",
                    safeIdentity(node), safeIdentity(host), port, reason, field, httpStatus);
        }
        return false;
    }

    private static String safeIdentity(String value) {
        if (value == null) {
            return "unavailable";
        }
        StringBuilder safe = new StringBuilder(Math.min(value.length(), 128));
        for (int i = 0; i < value.length() && i < 128; i++) {
            char c = value.charAt(i);
            safe.append(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
                    || c == '_' || c == '-' || c == '.' || c == ':' || c == '%' ? c : '_');
        }
        return safe.toString();
    }

    /** A single bounded warning stream per FE process; only management-time failures enter this lock. */
    static final class DiagnosticLimiter {
        private boolean emitted;
        private long lastNanos;

        synchronized boolean acquire(long nowNanos) {
            if (emitted && nowNanos - lastNanos < TimeUnit.SECONDS.toNanos(60)) {
                return false;
            }
            emitted = true;
            lastNanos = nowNanos;
            return true;
        }
    }

    private static final class ProbeFailure extends IOException {
        private final String reason;
        private final int httpStatus;

        private ProbeFailure(String reason, int httpStatus) {
            super(reason);
            this.reason = reason;
            this.httpStatus = httpStatus;
        }
    }

    static Map<String, Integer> managementPorts(String[] entries) throws IOException {
        if (entries == null || entries.length > 1024) {
            throw new IOException("Invalid license FE management port map");
        }
        Map<String, Integer> ports = new LinkedHashMap<>();
        for (String entry : entries) {
            try {
                if (entry == null || entry.length() > 1024) {
                    throw new IllegalArgumentException();
                }
                int separator = entry.indexOf('=');
                if (separator < 1 || separator != entry.lastIndexOf('=')) {
                    throw new IllegalArgumentException();
                }
                String identity = entry.substring(0, separator).trim();
                HostAndPort address = HostAndPort.fromString(identity).requireBracketsForIPv6();
                String host = address.getHost();
                if (!address.hasPort() || address.getPort() < 1 || host.isEmpty()
                        || !isHostChars(host)
                        || !identity.equals(NetUtils.getHostPortInAccessibleFormat(host, address.getPort()))) {
                    throw new IllegalArgumentException();
                }
                String value = entry.substring(separator + 1).trim();
                int port = parseBoundedPort(value);
                if (port < 1 || ports.put(identity, port) != null) {
                    throw new IllegalArgumentException();
                }
            } catch (IllegalArgumentException e) {
                throw new IOException("Invalid license FE management port map");
            }
        }
        return Collections.unmodifiableMap(ports);
    }

    private static boolean isHostChars(String host) {
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')
                    && c != '_' && c != '.' && c != ':' && c != '%' && c != '-') {
                return false;
            }
        }
        return true;
    }

    private static int parseBoundedPort(String value) {
        if (value.isEmpty() || value.length() > 5) {
            return -1;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
        }
        int port = Integer.parseInt(value);
        return port >= 1 && port <= 65535 ? port : -1;
    }

    public static int managementPort(Frontend frontend, int defaultPort) throws IOException {
        return managementPort(frontend, defaultPort, managementPorts(Config.massdb_license_fe_management_ports));
    }

    static int managementPort(Frontend frontend, int defaultPort, Map<String, Integer> ports) {
        String identity = NetUtils.getHostPortInAccessibleFormat(frontend.getHost(), frontend.getEditLogPort());
        return ports.getOrDefault(identity, defaultPort);
    }

    private static JsonNode probe(Frontend frontend, String token, long deadline, int port) throws IOException {
        long remainingMillis = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (remainingMillis <= 0) {
            throw new ProbeFailure("PROBE_DEADLINE", 0);
        }
        if (token == null || token.isEmpty()) {
            throw new ProbeFailure("CLUSTER_TOKEN_UNAVAILABLE", 0);
        }
        String scheme = Config.enable_https ? "https" : "http";
        URL url = new URL(scheme + "://" + NetUtils.getHostPortInAccessibleFormat(frontend.getHost(), port)
                + "/api/license/capability");
        HttpURLConnection connection = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        LicenseFeTls.Call tls = null;
        try {
            if (connection instanceof HttpsURLConnection) {
                // Trust this FE's key store, not only the JVM default trust store (review L11).
                try {
                    tls = LicenseFeTls.call();
                } catch (LicenseFeTls.TrustUnavailable e) {
                    throw new ProbeFailure(LicenseFeTls.TRUST_UNAVAILABLE, 0);
                }
                ((HttpsURLConnection) connection).setSSLSocketFactory(tls.context.getSocketFactory());
                ((HttpsURLConnection) connection).setHostnameVerifier(tls.verifier);
            }
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout((int) Math.min(2000, remainingMillis));
            connection.setReadTimeout((int) Math.min(2000, remainingMillis));
            connection.setRequestProperty(CLUSTER_TOKEN_HEADER, token);
            connection.setRequestProperty("Accept", "application/json");
            int status;
            try {
                status = connection.getResponseCode();
            } catch (IOException e) {
                String reason = LicenseFeTls.failureReason(e, tls);
                if (reason != null) {
                    throw new ProbeFailure(reason, 0);
                }
                throw e;
            }
            if (status != HttpURLConnection.HTTP_OK) {
                throw new ProbeFailure("HTTP_STATUS", status);
            }
            if (connection.getContentLengthLong() > MAX_CAPABILITY_BYTES) {
                throw new ProbeFailure("CAPABILITY_TOO_LARGE", status);
            }
            try (InputStream input = connection.getInputStream()) {
                return LicenseCodec.parseStrictObject(JSON, readBounded(input, deadline));
            } catch (JsonProcessingException e) {
                throw e;
            } catch (IOException e) {
                if (e instanceof ProbeFailure) {
                    throw e;
                }
                throw new ProbeFailure("INVALID_CAPABILITY_JSON", 0);
            }
        } finally {
            connection.disconnect();
        }
    }

    static byte[] readBounded(InputStream input, long deadline) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = input.read(buffer)) != -1) {
            if (System.nanoTime() - deadline > 0) {
                throw new ProbeFailure("PROBE_DEADLINE", 0);
            }
            if (output.size() + read > MAX_CAPABILITY_BYTES) {
                throw new ProbeFailure("CAPABILITY_TOO_LARGE", 0);
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static List<String> frontendIdentities(List<Frontend> frontends) {
        List<String> result = new ArrayList<>();
        for (Frontend frontend : frontends) {
            String name = frontend.getNodeName();
            String host = frontend.getHost();
            result.add("fe:" + name.length() + ":" + name + host.length() + ":" + host + ":"
                    + frontend.getEditLogPort() + ":" + frontend.getRole());
        }
        Collections.sort(result);
        return result;
    }

    static long membershipVersion(List<String> identities) {
        MessageDigest digest = LicenseCodec.sha256Digest();
        for (String identity : identities) {
            digest.update(identity.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
        }
        byte[] bytes = digest.digest();
        long result = 0;
        for (int i = 0; i < Long.BYTES; i++) {
            result = (result << 8) | (bytes[i] & 0xffL);
        }
        return result & Long.MAX_VALUE;
    }
}
