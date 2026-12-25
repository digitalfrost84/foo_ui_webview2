/**
 * Structured logger writing JSON-formatted lines to stderr.
 *
 * Stdout is reserved for MCP JSON-RPC protocol transport, requiring all diagnostics
 * and operational logging to be routed to stderr.
 */

type LogLevel = "debug" | "info" | "warn" | "error";

const LEVEL_RANK: Record<LogLevel, number> = {
    debug: 0,
    info: 1,
    warn: 2,
    error: 3,
};

function minLevel(): LogLevel {
    const raw = (process.env.FB2K_LOG_LEVEL || "info").toLowerCase();
    return raw in LEVEL_RANK ? (raw as LogLevel) : "info";
}

interface LogEntry {
    ts: string;
    level: LogLevel;
    msg: string;
    [key: string]: unknown;
}

function emit(level: LogLevel, msg: string, data?: Record<string, unknown>): void {
    if (LEVEL_RANK[level] < LEVEL_RANK[minLevel()]) return;
    // Place structured header fields after `...data` so caller fields cannot overwrite ts/level/msg.
    const entry: LogEntry = {
        ...data,
        ts: new Date().toISOString(),
        level,
        msg,
    };
    let line: string;
    try {
        line = JSON.stringify(entry) + "\n";
    } catch {
        line = JSON.stringify({ ts: entry.ts, level, msg, serializationError: true }) + "\n";
    }
    try {
        process.stderr.write(line);
    } catch {
        // Ignore stderr EPIPE / closed pipe errors so logging never crashes the server.
    }
}

export const logger = {
    info: (msg: string, data?: Record<string, unknown>) => emit("info", msg, data),
    warn: (msg: string, data?: Record<string, unknown>) => emit("warn", msg, data),
    error: (msg: string, data?: Record<string, unknown>) => emit("error", msg, data),
    debug: (msg: string, data?: Record<string, unknown>) => emit("debug", msg, data),
};
