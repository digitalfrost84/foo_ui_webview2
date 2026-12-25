import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

describe('SDK bridge hardening regressions', () => {
    beforeEach(() => {
        vi.resetModules();
    });

    afterEach(() => {
        vi.unstubAllGlobals();
        vi.useRealTimers();
    });

    it('PlaybackClock recovers immediately after a backward system wall-clock jump', async () => {
        const handlers = new Map<string, Set<(data: unknown) => void>>();
        const clock = { wall: 1_000_000, mono: 5_000 };
        const native = {
            invoke: vi.fn(async (method: string) => {
                if (method === 'playback.getState') {
                    return { success: true, state: 'playing', canSeek: true, canPause: true };
                }
                return { success: true, position: 10, duration: 200, subsong: 0, path: '', hostTime: clock.wall };
            }),
            on: vi.fn((event: string, h: (data: unknown) => void) => {
                const set = handlers.get(event) ?? new Set();
                set.add(h);
                handlers.set(event, set);
            }),
            off: vi.fn((event: string, h: (data: unknown) => void) => {
                handlers.get(event)?.delete(h);
            }),
        };
        vi.stubGlobal('window', { fb2k: native });
        const { PlaybackClock } = await import('./media/PlaybackClock.js');
        const pc = new PlaybackClock({ now: () => clock.wall, monotonicNow: () => clock.mono });
        await pc.ready;

        // Simulate backward NTP clock step of 60 seconds while monotonic time moves forward 500ms.
        clock.wall -= 60_000;
        clock.mono += 500;
        for (const h of handlers.get('playback:timeHighRes') ?? []) {
            h({ position: 42, hostTime: clock.wall });
        }
        expect(pc.position()).toBeCloseTo(42, 4);
        pc.dispose();
    });

    it('Bridge.ready() rejects instead of hanging when no WebView2 host is present', async () => {
        vi.stubGlobal('window', {});
        const { Bridge } = await import('./Bridge.js');
        const b = new Bridge();
        await expect(b.ready()).rejects.toThrow(/No foobar2000 WebView2 host/i);
    });

    it('Bridge.ready() rejects after polling budget expires under chrome.webview', async () => {
        vi.useFakeTimers();
        vi.stubGlobal('window', { chrome: { webview: {} } });
        const { Bridge } = await import('./Bridge.js');
        const b = new Bridge();
        const readyPromise = b.ready();
        const assertion = expect(readyPromise).rejects.toThrow(/did not become ready/i);
        await vi.advanceTimersByTimeAsync(6_000);
        await assertion;
        // Calling ready() again after polling expired preserves the timeout diagnostic
        await expect(b.ready()).rejects.toThrow(/did not become ready within 5000ms/i);
    });

    it('PlaybackClock does not allow an in-flight pre-step lenient hostTime to poison post-step ticks', async () => {
        const handlers = new Map<string, Set<(data: unknown) => void>>();
        const clock = { wall: 1_000_000, mono: 5_000 };
        const native = {
            invoke: vi.fn(async (method: string) => {
                if (method === 'playback.getState') {
                    return { success: true, state: 'playing', canSeek: true, canPause: true };
                }
                return { success: true, position: 10, duration: 200, subsong: 0, path: '', hostTime: clock.wall };
            }),
            on: vi.fn((event: string, h: (data: unknown) => void) => {
                const set = handlers.get(event) ?? new Set();
                set.add(h);
                handlers.set(event, set);
            }),
            off: vi.fn((event: string, h: (data: unknown) => void) => {
                handlers.get(event)?.delete(h);
            }),
        };
        vi.stubGlobal('window', { fb2k: native });
        const { PlaybackClock } = await import('./media/PlaybackClock.js');
        const pc = new PlaybackClock({ now: () => clock.wall, monotonicNow: () => clock.mono });
        await pc.ready;

        const preStepHostTime = clock.wall;
        // NTP steps backward 60s before the pre-step playback:seeked arrives in JS
        clock.wall -= 60_000;
        clock.mono += 10;
        for (const h of handlers.get('playback:seeked') ?? []) {
            h({ position: 30, duration: 200, hostTime: preStepHostTime });
        }
        expect(pc.position()).toBeCloseTo(30, 4);

        // Next high-res tick stamped on the new wall clock must still be accepted
        clock.wall += 300;
        clock.mono += 300;
        for (const h of handlers.get('playback:timeHighRes') ?? []) {
            h({ position: 55, hostTime: clock.wall });
        }
        expect(pc.position()).toBeCloseTo(55, 4);
        pc.dispose();
    });

    it('Bridge.isAvailable reflects late window.fb2k injection synchronously', async () => {
        const win: Record<string, unknown> = {};
        vi.stubGlobal('window', win);
        const { Bridge } = await import('./Bridge.js');
        const b = new Bridge();
        expect(b.isAvailable).toBe(false);
        win.fb2k = { invoke: vi.fn(), on: vi.fn(), off: vi.fn() };
        expect(b.isAvailable).toBe(true);
    });
});
