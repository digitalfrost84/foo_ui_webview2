import { EventEmitter } from "node:events";
import { PassThrough, Writable } from "node:stream";

import { describe, expect, it, vi, beforeEach } from "vitest";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const { mockCDP, mockList } = vi.hoisted(() => {
    const mockList = vi.fn();
    const mockCDP = vi.fn() as any;
    mockCDP.List = mockList;
    return { mockCDP, mockList };
});

vi.mock("chrome-remote-interface", () => ({ default: mockCDP }));

import { CdpClient } from "../src/cdp-client.js";
import { GuardedStdioServerTransport } from "../src/guarded-stdio-transport.js";
import { registerPageTools, type PageAccess } from "../src/page-tools.js";
import { CallRateLimiter } from "../src/rate-limit.js";
import { findRuntimeValueIssue } from "../src/tool-schema.js";

function makeFakeSocket() {
    const events = new EventEmitter();
    return {
        Runtime: {
            enable: vi.fn().mockResolvedValue(undefined),
            evaluate: vi.fn().mockResolvedValue({ result: { value: 1 } }),
        },
        Page: {
            enable: vi.fn().mockResolvedValue(undefined),
            captureScreenshot: vi.fn().mockResolvedValue({ data: "" }),
            getLayoutMetrics: vi.fn().mockResolvedValue({ contentSize: { width: 800, height: 1200 } }),
        },
        Emulation: {
            setDeviceMetricsOverride: vi.fn().mockResolvedValue(undefined),
            clearDeviceMetricsOverride: vi.fn().mockResolvedValue(undefined),
        },
        close: vi.fn().mockResolvedValue(undefined),
        on: (event: string, fn: (...args: unknown[]) => void) => events.on(event, fn),
        emit: (event: string, ...args: unknown[]) => events.emit(event, ...args),
    };
}

describe("MCP hardening regressions", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockList.mockResolvedValue([{ type: "page", url: "https://foo-ui-webview2.local/", id: "t1" }]);
    });

    it("deduplicates concurrent connect() calls into a single WebSocket", async () => {
        const socket = makeFakeSocket();
        let resolveCdp!: (s: unknown) => void;
        mockCDP.mockImplementation(() => new Promise((r) => { resolveCdp = r; }));

        const cdp = new CdpClient({ host: "localhost", port: 9222 });
        const p1 = cdp.connect();
        const p2 = cdp.connect();
        await Promise.resolve();
        resolveCdp(socket);
        await Promise.all([p1, p2]);

        expect(mockCDP).toHaveBeenCalledTimes(1);
        expect(cdp.connected).toBe(true);
    });

    it("closes socket on partial connect failure and ignores stale disconnect events", async () => {
        const s1 = makeFakeSocket();
        s1.Runtime.enable.mockRejectedValueOnce(new Error("domain failed"));
        const s2 = makeFakeSocket();
        mockCDP.mockResolvedValueOnce(s1).mockResolvedValueOnce(s2);

        const cdp = new CdpClient({ host: "localhost", port: 9222 });
        await expect(cdp.connect()).rejects.toThrow(/Failed to connect/);
        expect(s1.close).toHaveBeenCalledTimes(1);
        expect(cdp.connected).toBe(false);

        await cdp.connect();
        expect(cdp.connected).toBe(true);
        // Stale disconnect from socket 1 must not clobber active socket 2
        s1.emit("disconnect");
        expect(cdp.connected).toBe(true);
    });

    it("clears Emulation override in finally when fullPage screenshot fails", async () => {
        const socket = makeFakeSocket();
        socket.Page.captureScreenshot
            .mockResolvedValueOnce({ data: "" }) // warmup
            .mockRejectedValueOnce(new Error("capture crashed"));
        mockCDP.mockResolvedValue(socket);

        const cdp = new CdpClient({ host: "localhost", port: 9222 });
        await cdp.connect();
        await expect(cdp.screenshot({ fullPage: true })).rejects.toThrow(/capture crashed/);
        expect(socket.Emulation.setDeviceMetricsOverride).toHaveBeenCalledTimes(1);
        expect(socket.Emulation.clearDeviceMetricsOverride).toHaveBeenCalledTimes(1);
    });

    it("CallRateLimiter does not go negative when clock jumps backward", () => {
        let now = 10_000;
        const limiter = new CallRateLimiter({ burst: 2, perSecond: 10, now: () => now });
        expect(limiter.take()).toBe(0);
        expect(limiter.take()).toBe(0);
        // Simulate NTP backward jump of 60 seconds
        now = 10_000 - 60_000;
        const waitMs = limiter.take();
        expect(waitMs).toBeLessThanOrEqual(100);
        now += 200;
        expect(limiter.take()).toBe(0);
    });

    it("GuardedStdioServerTransport rejects oversized frames without OOM and closes on stdin EOF", async () => {
        const input = new PassThrough();
        const output = new Writable({ write(_c, _e, cb) { cb(); } });
        const transport = new GuardedStdioServerTransport(input, output, 64);
        const onerror = vi.fn();
        const onclose = vi.fn();
        const onmessage = vi.fn();
        transport.onerror = onerror;
        transport.onclose = onclose;
        transport.onmessage = onmessage;
        await transport.start();

        input.write("x".repeat(128) + "\n");
        await new Promise((r) => setImmediate(r));
        expect(onerror).toHaveBeenCalledWith(expect.objectContaining({
            message: expect.stringMatching(/exceeds maximum size/i),
        }));
        expect(onmessage).not.toHaveBeenCalled();

        input.end();
        await new Promise((r) => setImmediate(r));
        expect(onclose).toHaveBeenCalledTimes(1);
        // Second close() is idempotent
        await transport.close();
        expect(onclose).toHaveBeenCalledTimes(1);
    });

    it("findRuntimeValueIssue rejects deeply nested objects without stack overflow", () => {
        let obj: Record<string, unknown> = { leaf: 1 };
        for (let i = 0; i < 200; i += 1) {
            obj = { nested: obj };
        }
        expect(findRuntimeValueIssue(obj, "message")).toMatch(/maximum nesting depth/i);
    });

    it("page screenshot enforces maxImageBytes limit", async () => {
        const server = new McpServer({ name: "test", version: "0.0.1" });
        const handlers = new Map<string, (args: any) => Promise<any>>();
        const origRegister = server.registerTool.bind(server);
        vi.spyOn(server, "registerTool").mockImplementation(((name: string, config: any, cb: any) => {
            handlers.set(name, cb);
            return origRegister(name, config, cb);
        }) as any);

        const bigBase64 = Buffer.alloc(1024, 0x41).toString("base64");
        const page: PageAccess = {
            screenshot: vi.fn().mockResolvedValue(bigBase64),
            evaluate: vi.fn(),
            getConsoleMessages: vi.fn(),
        };
        registerPageTools(server, page, { maxImageBytes: 100 });
        const res = await handlers.get("fb2k_page_inspect")!({ action: "screenshot" });
        expect(res.content[0].type).toBe("text");
        expect(res.content[0].text).toMatch(/Screenshot not attached/i);
    });

    it("GuardedStdioServerTransport enforces maxLineBytes on subsequent frames and unterminated tails in multi-frame chunks", async () => {
        const input = new PassThrough();
        const output = new Writable({ write(_c, _e, cb) { cb(); } });
        const transport = new GuardedStdioServerTransport(input, output, 80);
        const errors: string[] = [];
        const messages: unknown[] = [];
        transport.onerror = (err) => errors.push(err.message);
        transport.onmessage = (msg) => messages.push(msg);
        await transport.start();

        const valid1 = JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" });
        const oversized = JSON.stringify({ jsonrpc: "2.0", method: "ping", params: { pad: "x".repeat(120) } });
        const valid2 = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" });

        // Bypass 1: valid frame + oversized frame + valid frame in a single chunk
        input.write(`${valid1}\n${oversized}\n${valid2}\n`);
        await new Promise((r) => setImmediate(r));
        expect(messages).toHaveLength(2);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toMatch(/exceeds maximum size/i);

        // Bypass 3 + Bypass 2: valid frame + oversized unterminated tail, followed by "\n" + oversized frame + valid frame
        const valid3 = JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" });
        const valid4 = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping" });
        input.write(`${valid3}\n` + "y".repeat(150));
        await new Promise((r) => setImmediate(r));
        expect(messages).toHaveLength(3);
        expect(errors).toHaveLength(2);

        input.write(`\n${oversized}\n${valid4}\n`);
        await new Promise((r) => setImmediate(r));
        expect(messages).toHaveLength(4);
        expect(errors).toHaveLength(3);

        await transport.close();
    });

    it("restores Emulation override before releasing screenshotTail when fullPage capture times out, and disconnects if clear hangs", async () => {
        const events: string[] = [];
        const socket1 = makeFakeSocket();
        socket1.Emulation.setDeviceMetricsOverride.mockImplementation(async () => {
            events.push("set1");
        });
        socket1.Emulation.clearDeviceMetricsOverride.mockImplementation(async () => {
            events.push("clear1");
        });
        socket1.Page.captureScreenshot
            .mockResolvedValueOnce({ data: "" }) // warmup
            .mockImplementationOnce(() => new Promise(() => { /* hang past screenshotTimeoutMs */ }))
            .mockImplementationOnce(async () => {
                events.push("shot2");
                return { data: "ok2" };
            });
        mockCDP.mockResolvedValueOnce(socket1);

        const cdp = new CdpClient({
            host: "localhost",
            port: 9222,
            screenshotTimeoutMs: 30,
            pingTimeoutMs: 30,
        });
        await cdp.connect();

        const first = cdp.screenshot({ fullPage: true });
        const second = cdp.screenshot({ fullPage: false });
        await expect(first).rejects.toThrow(/screenshot timed out/i);
        await expect(second).resolves.toBe("ok2");

        // clearDeviceMetricsOverride for call 1 MUST run before call 2's captureScreenshot
        expect(events).toEqual(["set1", "clear1", "shot2"]);

        // Now simulate a wedged socket where both captureScreenshot and clearDeviceMetricsOverride hang
        const socket2 = makeFakeSocket();
        socket2.Page.captureScreenshot
            .mockResolvedValueOnce({ data: "" }) // warmup
            .mockImplementationOnce(() => new Promise(() => {}));
        socket2.Emulation.clearDeviceMetricsOverride.mockImplementationOnce(() => new Promise(() => {}));
        mockCDP.mockResolvedValueOnce(socket2);

        const cdp2 = new CdpClient({
            host: "localhost",
            port: 9222,
            screenshotTimeoutMs: 25,
            pingTimeoutMs: 25,
        });
        await cdp2.connect();
        await expect(cdp2.screenshot({ fullPage: true })).rejects.toThrow(/screenshot timed out/i);
        expect(socket2.close).toHaveBeenCalledTimes(1);
        expect(cdp2.connected).toBe(false);
    });

    it("cancels an in-flight connect() cleanly when disconnect() is called", async () => {
        const socket = makeFakeSocket();
        let resolveCdp!: (s: unknown) => void;
        mockCDP.mockImplementationOnce(() => new Promise((r) => { resolveCdp = r; }));

        const cdp = new CdpClient({ host: "localhost", port: 9222 });
        const connecting = cdp.connect();
        await Promise.resolve();
        await cdp.disconnect();
        resolveCdp(socket);
        await connecting;

        expect(socket.close).toHaveBeenCalledTimes(1);
        expect(cdp.connected).toBe(false);
    });
});
