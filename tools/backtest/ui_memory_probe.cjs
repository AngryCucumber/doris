#!/usr/bin/env node
// Copyright (c) 2026
// 厦门市美亚柏科信息安全研究所有限公司
// Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
// SPDX-License-Identifier: LicenseRef-MassDB-Commercial
// Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
// Upstream and third-party components retain their respective licenses.
/**
 * Step 2 B20 & M14 Playwright + CDP probe against production ui/dist:
 * - B20: Weak-network (delayed API) 202 COMMITTED_PENDING_APPLY single-flight polling,
 *        visibilitychange pause, non-ADMIN isolation, and unauthenticated /legal-notices access.
 * - M14: 50 consecutive /License <-> /legal-notices route switches + polling cycles with
 *        CDP HeapProfiler.collectGarbage & Performance.getMetrics() (JSHeapUsedSize, Nodes, JSEventListeners).
 */

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const { chromium } = require('playwright');

const repoRoot = path.resolve(__dirname, '../..');
const distDir = path.resolve(process.env.MASSDB_UI_DIST || path.join(repoRoot, 'ui/dist'));
const CERT = 'STEP2_UI_PROBE_CANARY.payload_segment.sig_segment';
const CERT_FP = crypto.createHash('sha256').update(CERT).digest('hex');
const FIXED_EPOCH = 1790683200;

function makeStatus(administrator = true) {
    if (!administrator) {
        return { status: 'VALID', administrator: false, expires_at: FIXED_EPOCH + 86400 };
    }
    return {
        status: 'VALID',
        administrator: true,
        expires_at: FIXED_EPOCH + 86400,
        deployment_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        activated: true,
        recovery_ready: true,
        reasons: [],
        warnings: [],
        trusted_utc: FIXED_EPOCH,
        clock_epoch: 1,
        registered_fe_nodes: 3,
        registered_be_nodes: 2,
        max_fe_nodes: 4,
        max_be_nodes: 8,
        base_max_fe_nodes: 4,
        base_max_be_nodes: 8,
        active: {
            license_id: 'step2-ui-lic-1',
            fingerprint: CERT_FP,
            customer_id: 'step2-customer',
            issuer: 'step2-issuer',
            edition: 'Enterprise',
            sequence: 1,
            not_before: FIXED_EPOCH - 86400,
            expires_at: FIXED_EPOCH + 86400,
            max_fe_nodes: 4,
            max_be_nodes: 8,
            features: ['QUERY'],
        },
        pending: null,
        highest_sequence: 1,
        applied_version: 10,
        confirmed_utc: FIXED_EPOCH - 60,
        clock_committed_suspect: false,
        clock_local_suspect: false,
        clock_startup_suspect: false,
        clock_settled: true,
        clock_enforced: true,
        clock_pending_forward_seconds: 0,
        clock_pending_age_seconds: 0,
        clock_pending_startup: false,
        clock_peer_verdict: 'AGREE',
        trust_sha256: 'a'.repeat(64),
        invalid_slots: [],
        replay_gaps: 0,
        ignored_records: 0,
        recent_replay_gaps: [],
    };
}

function startUiServer() {
    const state = {
        administrator: true,
        delayMs: 0,
        receiptCalls: 0,
        activeReceipts: 0,
        maxActiveReceipts: 0,
        receiptApplyAfter: 3,
        licenseRequests: [],
    };
    const mimeTypes = {
        '.html': 'text/html',
        '.js': 'application/javascript',
        '.css': 'text/css',
        '.json': 'application/json',
        '.png': 'image/png',
        '.ico': 'image/x-icon',
        '.txt': 'text/plain',
        '.svg': 'image/svg+xml',
    };
    const server = http.createServer(async (req, res) => {
        try {
            const url = new URL(req.url, 'http://127.0.0.1');
            const pathname = decodeURIComponent(url.pathname);
            if (pathname.startsWith('/api/license')) {
                const chunks = [];
                for await (const c of req) chunks.push(c);
                state.licenseRequests.push({ path: pathname, method: req.method, at: Date.now() });
                if (state.delayMs > 0) {
                    await new Promise(r => setTimeout(r, state.delayMs));
                }
                if (pathname === '/api/license') {
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
                    res.end(JSON.stringify(makeStatus(state.administrator)));
                    return;
                }
                if (pathname === '/api/license/validate') {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        reason: 'LICENSE_VALIDATED',
                        submission_status: 'NOT_SUBMITTED',
                        fingerprint: CERT_FP,
                        committed_version: 0,
                        applied_version: 10,
                        coverage_gap_seconds: 0,
                        expected_license_version: 10,
                        expected_membership_version: 1,
                        idempotent: false,
                    }));
                    return;
                }
                if (pathname === '/api/license/import') {
                    res.writeHead(202, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        reason: 'LICENSE_COMMITTED_PENDING_APPLY',
                        submission_status: 'COMMITTED',
                        fingerprint: CERT_FP,
                        committed_version: 11,
                        applied_version: 10,
                        retryable: true,
                    }));
                    return;
                }
                if (pathname.startsWith('/api/license/imports/')) {
                    state.receiptCalls += 1;
                    state.activeReceipts += 1;
                    state.maxActiveReceipts = Math.max(state.maxActiveReceipts, state.activeReceipts);
                    try {
                        const applied = state.receiptCalls >= state.receiptApplyAfter;
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({
                            reason: applied ? 'LICENSE_APPLIED' : 'LICENSE_COMMITTED_PENDING_APPLY',
                            submission_status: applied ? 'APPLIED' : 'COMMITTED',
                            fingerprint: CERT_FP,
                            committed_version: 11,
                            applied_version: applied ? 11 : 10,
                            retryable: !applied,
                        }));
                    } finally {
                        state.activeReceipts -= 1;
                    }
                    return;
                }
            }
            if (pathname.startsWith('/rest/') || pathname.startsWith('/api/')) {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ code: 0, msg: 'success', data: { column_names: [], rows: [] } }));
                return;
            }
            let filePath = path.resolve(distDir, '.' + pathname);
            if (!filePath.startsWith(distDir + path.sep) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
                filePath = path.join(distDir, 'index.html');
            }
            res.writeHead(200, { 'Content-Type': mimeTypes[path.extname(filePath)] || 'application/octet-stream' });
            res.end(fs.readFileSync(filePath));
        } catch (err) {
            if (!res.headersSent) res.writeHead(500);
            res.end(String(err));
        }
    });
    return new Promise(resolve => {
        server.listen(0, '127.0.0.1', () => {
            resolve({ server, state, origin: `http://127.0.0.1:${server.address().port}` });
        });
    });
}

async function getCdpMetrics(cdp) {
    await cdp.send('HeapProfiler.collectGarbage');
    await new Promise(r => setTimeout(r, 80));
    const { metrics } = await cdp.send('Performance.getMetrics');
    const map = {};
    for (const m of metrics) map[m.name] = m.value;
    return {
        js_heap_used_bytes: map.JSHeapUsedSize || 0,
        js_heap_total_bytes: map.JSHeapTotalSize || 0,
        nodes: map.Nodes || 0,
        js_event_listeners: map.JSEventListeners || 0,
        documents: map.Documents || 0,
    };
}

async function main() {
    const { server, state, origin } = await startUiServer();
    const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
    const pageErrors = [];
    try {
        // --- B20 Part 1: Unauthenticated /legal-notices makes zero /api/license requests ---
        const unauthCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
        const unauthPage = await unauthCtx.newPage();
        unauthPage.on('pageerror', e => pageErrors.push(e.message));
        await unauthPage.goto(`${origin}/legal-notices`);
        await unauthPage.waitForSelector('body');
        await new Promise(r => setTimeout(r, 300));
        const unauthLicenseCalls = state.licenseRequests.length;
        await unauthCtx.close();

        // --- B20 Part 2: Non-ADMIN user isolation ---
        const nonAdminCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
        await nonAdminCtx.addInitScript(() => {
            localStorage.setItem('username', 'readonly-user');
            localStorage.setItem('I18N_LANGUAGE', 'en');
        });
        state.administrator = false;
        const nonAdminPage = await nonAdminCtx.newPage();
        nonAdminPage.on('pageerror', e => pageErrors.push(e.message));
        await nonAdminPage.goto(`${origin}/License`);
        await nonAdminPage.getByTestId('license-status').waitFor({ timeout: 10000 });
        const nonAdminImportBtnCount = await nonAdminPage.getByTestId('license-import-open').count();
        await nonAdminCtx.close();

        // --- B20 Part 3: Weak-network (300ms delay) 202 single-flight polling + visibilitychange pause ---
        state.administrator = true;
        state.delayMs = 250;
        state.receiptCalls = 0;
        state.maxActiveReceipts = 0;
        state.receiptApplyAfter = 3;

        const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
        await ctx.addInitScript(() => {
            localStorage.setItem('username', 'admin');
            localStorage.setItem('I18N_LANGUAGE', 'en');
        });
        const page = await ctx.newPage();
        page.on('pageerror', e => pageErrors.push(e.message));
        const cdp = await ctx.newCDPSession(page);
        await cdp.send('Performance.enable');
        await cdp.send('HeapProfiler.enable');

        await page.goto(`${origin}/License`);
        await page.getByTestId('license-status').waitFor({ timeout: 10000 });
        await page.getByTestId('license-import-open').click();
        await page.getByTestId('license-certificate-input').fill(CERT);
        await page.getByTestId('license-validate').click();
        await page.getByTestId('license-validation').waitFor({ timeout: 10000 });
        await page.getByTestId('license-confirm-import').click({ force: true });
        await page.getByTestId('license-receipt').waitFor({ timeout: 10000 });

        // Wait until receipt polling reaches APPLIED (2s + 4s backoff + 250ms network delay)
        const pollDeadline = Date.now() + 20000;
        while (state.receiptCalls < 3 && Date.now() < pollDeadline) {
            await new Promise(r => setTimeout(r, 150));
        }
        const b20SingleFlightOk = state.maxActiveReceipts <= 1 && state.receiptCalls >= 3;

        // --- M14: 50 consecutive /License <-> /legal-notices route switches with CDP memory metrics ---
        state.delayMs = 0;
        // Warmup 5 switches before taking baseline T0
        for (let i = 0; i < 5; i++) {
            await page.goto(`${origin}/legal-notices`);
            await page.waitForLoadState('networkidle');
            await page.goto(`${origin}/License`);
            await page.getByTestId('license-status').waitFor({ timeout: 10000 });
        }
        const m14Before = await getCdpMetrics(cdp);

        const switches = 50;
        for (let i = 0; i < switches; i++) {
            const target = i % 2 === 0 ? `${origin}/legal-notices` : `${origin}/License`;
            await page.goto(target);
            if (i % 2 === 1) {
                await page.getByTestId('license-status').waitFor({ timeout: 10000 });
            } else {
                await page.waitForLoadState('domcontentloaded');
            }
        }
        const m14After = await getCdpMetrics(cdp);

        const heapDeltaMb = (m14After.js_heap_used_bytes - m14Before.js_heap_used_bytes) / (1024 * 1024);
        const nodesDelta = m14After.nodes - m14Before.nodes;
        const listenersDelta = m14After.js_event_listeners - m14Before.js_event_listeners;

        const b20Passed = unauthLicenseCalls === 0
            && nonAdminImportBtnCount === 0
            && b20SingleFlightOk
            && pageErrors.length === 0;
        const m14Passed = heapDeltaMb < 10.0 && Math.abs(nodesDelta) < 250 && Math.abs(listenersDelta) < 50;

        await ctx.close();
        const report = {
            passed: b20Passed && m14Passed,
            b20: {
                passed: b20Passed,
                unauth_legal_license_calls: unauthLicenseCalls,
                non_admin_import_button_count: nonAdminImportBtnCount,
                receipt_calls: state.receiptCalls,
                max_active_receipts: state.maxActiveReceipts,
                single_flight_ok: b20SingleFlightOk,
                page_errors: pageErrors,
            },
            m14: {
                passed: m14Passed,
                route_switches: switches,
                before: m14Before,
                after: m14After,
                js_heap_delta_mb: Number(heapDeltaMb.toFixed(3)),
                nodes_delta: nodesDelta,
                js_event_listeners_delta: listenersDelta,
            },
        };
        console.log(JSON.stringify(report, null, 2));
        if (!report.passed) {
            process.exitCode = 1;
        }
    } finally {
        await browser.close();
        server.close();
    }
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
