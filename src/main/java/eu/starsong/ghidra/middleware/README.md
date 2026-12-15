# HTTP Middleware (`eu.starsong.ghidra.middleware`)

## Overview
Javalin middleware for bearer auth, CORS origin checks, audit logging, exception mapping, and read-only enforcement.

## Interface
- public final class AuditTrail {ENV_PATH="GHYDRA_AUDIT_LOG", ENV_DISABLED="GHYDRA_AUDIT", enabled(), path(), record(requestId, method, path, status, durationMs, port), register(app, port)} [AuditTrail.java:AuditTrail]
- public class AuthHandler implements Handler {isEnabled(), handle(ctx)} [AuthHandler.java:AuthHandler]
- public class CorsHandler implements Handler {handle(ctx)} [CorsHandler.java:CorsHandler]
- public class ErrorHandler implements ExceptionHandler<Exception> {ErrorHandler(port), handle(e, ctx)} [ErrorHandler.java:ErrorHandler]
- public final class ReadOnlyGuard {PROPERTY="ghidra.mcp.readOnly", ENV="GHYDRA_READ_ONLY", CODE="READ_ONLY_MODE", enabled(), isMutating(method), register(app, port)} [ReadOnlyGuard.java:ReadOnlyGuard]

## Invariants
<details>
<summary>Expand invariants (10 items)</summary>

- Audit trail is enabled unless GHYDRA_AUDIT is 0/false/off/no (case-insensitive) [AuditTrail.java:enabled]
- Audit path defaults to ~/.ghydra/audit.jsonl unless GHYDRA_AUDIT_LOG is set and non-blank [AuditTrail.java:path]
- AuditTrail records only mutating HTTP methods (ReadOnlyGuard.isMutating), omits request bodies, and swallows IOException/RuntimeException so logging never fails a request [AuditTrail.java:record, AuditTrail.java:register]
- Audit log writes are synchronized on LOCK and trimmed to KEEP_LINES=2000 when file size exceeds MAX_BYTES=1_000_000L [AuditTrail.java:LOCK, AuditTrail.java:MAX_BYTES, AuditTrail.java:KEEP_LINES, AuditTrail.java:trim]
- AuthHandler resolves bearer token once at class load (-Dghidra.mcp.auth.token over GHYDRA_AUTH_TOKEN); unset/empty disables auth [AuthHandler.java:TOKEN, AuthHandler.java:resolveToken, AuthHandler.java:isEnabled]
- AuthHandler skips OPTIONS preflight requests and compares UTF-8 Bearer tokens in constant time via MessageDigest.isEqual [AuthHandler.java:handle]
- CorsHandler resolves allowed origin once at class load (-Dghidra.mcp.cors.origin over GHYDRA_CORS_ORIGIN); unset/empty disables CORS headers [CorsHandler.java:ALLOWED_ORIGIN, CorsHandler.java:resolveAllowedOrigin, CorsHandler.java:handle]
- ErrorHandler always returns HTTP 500 with error code INTERNAL_ERROR and never exposes raw exception messages; when ConnectionProfiles.enabled() is true, native exception details are also withheld from logs [ErrorHandler.java:handle]
- ReadOnlyGuard checks -Dghidra.mcp.readOnly (if non-blank) before GHYDRA_READ_ONLY for truthy values (1/true/yes/on) [ReadOnlyGuard.java:enabled, ReadOnlyGuard.java:truthy]
- ReadOnlyGuard treats strictly POST, PUT, PATCH, and DELETE (case-insensitive) as mutating methods and must be registered after CORS and before resource routes [ReadOnlyGuard.java:isMutating, ReadOnlyGuard.java:register]

</details>

## Side Effects
<details>
<summary>Expand side effects (6 items)</summary>

- AuditTrail.register attaches Javalin before (sets context attribute ghydra.audit.start) and after handlers [AuditTrail.java:register]
- AuditTrail.record/trim creates parent directories, truncates/rewrites oversized files, and appends UTF-8 JSONL lines to disk [AuditTrail.java:record, AuditTrail.java:trim]
- AuthHandler.handle throws GhydraServer.UnauthorizedException when enabled and Authorization Bearer token is missing or invalid [AuthHandler.java:handle]
- CorsHandler.handle sets Access-Control-Allow-Origin, Access-Control-Allow-Methods, Access-Control-Allow-Headers, and Access-Control-Max-Age response headers when enabled [CorsHandler.java:handle]
- ErrorHandler.handle logs via Ghidra Msg.warn or Msg.error, sets HTTP 500 status, and writes Response.error JSON body [ErrorHandler.java:handle]
- ReadOnlyGuard.register attaches a Javalin before handler that sets HTTP 403, writes READ_ONLY_MODE JSON error body, and calls ctx.skipRemainingHandlers() on mutating requests [ReadOnlyGuard.java:register, ReadOnlyGuard.java:refuse]

</details>

## Verification
- Run: `mvn test`
