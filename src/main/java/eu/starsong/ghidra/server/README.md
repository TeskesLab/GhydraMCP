# Embedded Javalin Server (`eu.starsong.ghidra.server`)

## Overview
Server lifecycle, port binding, program context resolution, active-program/managed-program guards, and Gson serialization.

## Interface
<details>
<summary>Expand interface (9 items)</summary>

- [ActiveProgram.java:ActiveProgram] Package-private final AutoCloseable class holding initial and selected Program/Project for headless servers; methods: program(), project(), hasSelection(), activate(Program, Project), close()
- [GhidraContext.java:GhidraContext] Public Javalin Context wrapper with constructors (Context, PluginTool, int, Map<Integer, ?>) and (..., Program, Project); request/response helpers ctx(), pathParam(String), queryParam(String), queryParam(String, String), queryParamAsInt(String, int), method(), path(), bodyAsClass(Class<T>), status(int), json(Object), pagination(); Ghidra helpers tool(), isHeadless(), port(), activeInstances(), program(), requireProgram(), programOptional(), project(), hasRepositorySelection(), activateProgram(Program, Project), projectOptional(), instanceUrl()
- [GhidraContext.java:Pagination] Public record Pagination(int offset, int limit, boolean counted) with secondary constructor Pagination(int offset, int limit)
- [GhidraContext.java:NoProgramException] Public static RuntimeException thrown by requireProgram() when no program is loaded
- [GhydraServer.java:GhydraServer] Public HTTP server lifecycle manager with constructors (PluginTool, int, Map<Integer, Object>, boolean) and (..., Program, Project); public methods register(Resource), register(Resource...), start(), stop(), app(), port(), isBaseInstance(), static findAvailablePort(Map<Integer, ?>); nested public exceptions NotFoundException, BadRequestException, HeadlessException, ConflictException, UnauthorizedException
- [GhydraServerFactory.java:GhydraServerFactory] Public final factory class with startForTool(PluginTool, int, Map<Integer, Object>, boolean), startHeadless(Program, Project, int, Map<Integer, Object>, boolean), and public record Handle(GhydraServer server, DecompilerService decompilerService, RepositoryService repositories) exposing port() and stop()
- [GsonMapper.java:GsonMapper] Public Javalin JsonMapper implementation with constructors GsonMapper() and GsonMapper(Gson); methods toJsonString(Object, Type), fromJsonString(String, Type), fromJsonStream(InputStream, Type), gson()
- [ManagedProgramGuard.java:ManagedProgramGuard] Public final utility class with static registerReadOnly(Program), isManaged(Program), validateMutation(Program), validateSave(Program)
- [Resource.java:Resource] Public @FunctionalInterface with void register(Javalin app, Function<io.javalin.http.Context, GhidraContext> contextFactory)

</details>

## Invariants
<details>
<summary>Expand invariants (13 items)</summary>

- [ActiveProgram.java:program] Returns selectedProgram when non-null, otherwise initialProgram; all methods are synchronized on the ActiveProgram instance
- [ActiveProgram.java:activate] No-ops if previous == program; throws ConnectionException(REPOSITORY_CONFLICT, 409) if the currently active program has unsaved changes (previous != null && previous.isChanged())
- [GhidraContext.java:Pagination] Clamps offset < 0 to 0, limit < 1 to 100, and limit > 1000 to 1000; default pagination() uses offset=0, limit=100, and counted=true unless query param count is false, 0, or no (case-insensitive)
- [GhidraContext.java:isHeadless] isHeadless() is true iff tool == null; headless instances resolve program()/project()/hasRepositorySelection() from ActiveProgram while GUI instances resolve from PluginTool/ProgramManager
- [GhidraContext.java:activateProgram] Runs under GhidraSwing.runRead; GUI mode throws IllegalStateException if ProgramManager is missing and ConnectionException(REPOSITORY_CONFLICT, 409) if switching away from a changed program
- [GhydraServer.java:start] Sets Jetty RequestHeaderSize to 512 * 1024, contextPath '/', disables banner, uses GsonMapper; resolves bind host from system property ghidra.mcp.bind.host, then env GHYDRA_BIND_HOST, then '127.0.0.1' if ConnectionProfiles.enabled(), else binds all interfaces
- [GhydraServer.java:configureMiddleware] Registers AuthHandler, CorsHandler, explicit OPTIONS /* -> 204 NO_CONTENT, lifecycle activeRequests gate (503 WORKER_STOPPING + skipRemainingHandlers while stopping), ReadOnlyGuard, AuditTrail, and exception mappers (ConnectionException/RepositoryException -> status/code, NoProgramException -> 503 NO_PROGRAM_LOADED, NoProjectException -> 503 NO_PROJECT_OPEN, NotFoundException -> 404, UnauthorizedException -> 401 AUTH_TOKEN_REQUIRED, ConflictException -> 409, HeadlessException -> 503 HEADLESS_LIMITATION, BadRequestException -> 400, TransactionException -> 409 TRANSACTION_FAILED, IllegalArgumentException -> 400 BAD_REQUEST, JsonSyntaxException -> 400 INVALID_JSON, IncompatibleGhidraBuildException -> 500 INCOMPATIBLE_GHIDRA_BUILD, Exception -> ErrorHandler); IllegalArgumentException/JsonSyntaxException messages are redacted when ConnectionProfiles.enabled()
- [GhydraServer.java:stopChecked] Waits for activeRequests == 0 up to 5 seconds in headless mode (throwing ConnectionException(REPOSITORY_CONFLICT, 409) on timeout or interrupt) or unbounded in GUI mode (deferring thread interruption until cleanup completes)
- [GhydraServer.java:findAvailablePort] Probes ports starting at ApiConstants.DEFAULT_PORT for ApiConstants.MAX_PORT_ATTEMPTS skipping activeInstances keys via ServerSocket, throwing RuntimeException if none is available
- [GhydraServerFactory.java:start] Both startForTool and startHeadless register the exact same 27 Resource implementations and shared FunctionService, DecompilerService, and RepositoryService; if server.start() throws RuntimeException, stop() and decompilerService.dispose() are invoked before rethrowing
- [GhydraServerFactory.java:Handle.stop] If invoked on the Swing EDT, re-dispatches stop() onto a new platform thread 'ghydra-server-close'; runs repositories.prepareClose(isHeadless) during stopChecked preflight, then disposes decompilerService, releases ActiveProgram, and closes repositories (close() if headless, closeAfterGuiDisposal() otherwise)
- [GsonMapper.java:GsonMapper] Default Gson disables HTML escaping, serializes nulls, and omits pretty printing; fromJsonStream reads using UTF-8
- [ManagedProgramGuard.java:validate] Returns false for unmanaged programs (neither in identity-based READ_ONLY set nor having a RepositoryService consumer); for managed programs throws ConnectionException(REPOSITORY_CONFLICT, 409) if closed, not actively owned by an open ProgramManager or ActiveProgram, a visible modal Dialog exists in GUI mode, or program.isLocked(), and throws ConnectionException(REPOSITORY_READ_ONLY, 403) when writing and (READ_ONLY || !isChangeable() || getDomainFile().isReadOnly())

</details>

## Side Effects
<details>
<summary>Expand side effects (11 items)</summary>

- [ActiveProgram.java:activate] Calls program.addConsumer(this) on the newly activated program and release(this) on the previously selected program
- [ActiveProgram.java:close] Releases this consumer from selectedProgram and clears selectedProgram/selectedProject
- [GhidraContext.java:status] Mutates HTTP response status code on the underlying Javalin Context
- [GhidraContext.java:json] Writes JSON response body to the underlying Javalin Context
- [GhidraContext.java:activateProgram] Activates headless selection via ActiveProgram or opens/switches current program in GUI ProgramManager
- [GhydraServer.java:start] Initializes WorkerTLS, logs compatibility info via CompatibilityService.logAtStartup(), binds and starts the embedded Javalin/Jetty HTTP server, and logs via Msg.info
- [GhydraServer.java:stopChecked] Executes preflight runnable, stops the Javalin HTTP server, and logs via Msg.info
- [GhydraServer.java:releaseActiveProgram] Closes the per-server ActiveProgram to release its program consumer
- [GhydraServer.java:configureMiddleware] Logs IncompatibleGhidraBuildException via Msg.error
- [GhydraServerFactory.java:Handle.stop] May spawn platform thread 'ghydra-server-close', stops HTTP server, disposes native DecompilerService, releases ActiveProgram, and closes RepositoryService
- [ManagedProgramGuard.java:registerReadOnly] Mutates static READ_ONLY identity set and attaches a close listener to remove the program on close

</details>

## Verification
- Run: `mvn test`
