# HTTP REST Resources (`eu.starsong.ghidra.resource`)

## Overview
Javalin endpoint handlers mapping HTTP routes to Ghidra services and HATEOAS responses.

## Interface
<details>
<summary>Expand interface (42 items)</summary>

- [AnalysisResource.java:AnalysisResource] public class implementing Resource; constructors AnalysisResource(), AnalysisResource(AnalysisService); registers GET /analysis/callgraph, GET /analysis/call-path, GET /analysis/callers/{address}, GET /analysis/callees/{address}, GET /analysis/status, POST /analysis/run (body RunRequest.background), GET /analysis/dataflow
- [BatchResource.java:BatchResource] public class implementing Resource; constructors BatchResource(), BatchResource(BatchService); registers POST /batch (body BatchRequest: operations, stopOnError)
- [BSimResource.java:BSimResource] public class implementing Resource; registers GET /bsim/status, POST /bsim/ingest, GET /bsim/query, GET /bsim/overview, GET /bsim/batch-query, POST /bsim/apply-names, GET /bsim/diff, GET /bsim/matches/{match_id}, GET /bsim/matches/{match_id}/validate, GET /bsim/matches/{match_id}/selection, POST /bsim/matches/{match_id}/prepare-apply, POST /bsim/matches/{match_id}/apply
- [ClassResource.java:ClassResource] public class implementing Resource; constructors ClassResource(), ClassResource(NamespaceService); registers GET /classes (optional query param name)
- [ConnectionResource.java:ConnectionResource] public final class implementing Resource; registers GET /connections returning read-only profile catalog from ConnectionProfiles.list()
- [DataResource.java:DataResource] public class implementing Resource; constructors DataResource(), DataResource(DataService); registers GET /data, GET /strings, GET /data/{address}, PUT /data/{address}, POST /data/{address} (201), PATCH /data/{address}, PATCH /data/{address}/type, DELETE /data/{address}
- [DataTypeResource.java:DataTypeResource] public class implementing Resource; constructors DataTypeResource(), DataTypeResource(DataTypeService); registers GET /datatypes, POST /datatypes/struct (201), POST /datatypes/enum (201), POST /datatypes/union (201)
- [DevResource.java:DevResource] public class implementing Resource; constructor DevResource(int port); constants PROPERTY="ghidra.dev.allowShutdown", ENV="GHYDRA_DEV_SHUTDOWN"; static shutdownEnabled(); registers POST /dev/shutdown (query params save, force)
- FunctionResource (implements Resource): constructors FunctionResource(), FunctionResource(FunctionService, DecompilerService); register() binds GET/POST /functions, GET/PATCH/DELETE /functions/{address}, GET /functions/{address}/decompile, POST /functions/decompile-batch, GET /functions/{address}/disassembly, GET /functions/{address}/variables, PATCH /functions/{address}/variables/{varName}, GET /functions/{address}/cfg, GET /functions/{address}/pcode, POST /functions/{address}/patch, POST /functions/{address}/decompile/snapshot, GET /functions/{address}/decompile/diff, POST /functions/{address}/decompile/jobs, GET /functions/{address}/struct-suggestions, GET /decompile/jobs/{jobId}, POST /decompile/jobs/{jobId}/cancel, plus GET/PATCH/DELETE /functions/by-name/{name} and GET /functions/by-name/{name}/{decompile,disassembly,variables,cfg,pcode} [FunctionResource.java:FunctionResource,register]
- GET /functions supports containing_addr, after, before short-circuit lookups or filter params (name, name_contains, name_matches_regex, is_external, is_thunk, addr_min, addr_max) with pagination [FunctionResource.java:list]
- Decompile routes accept query params timeout (default 60), style, syntax_tree, with_addresses; decompile-batch accepts BatchDecompileRequest {targets, functions, timeout}; patch accepts PatchRequest {assembly, dryRun}; snapshot diff accepts context (default 3) and timeout [FunctionResource.java:decompile,decompileOptions,decompileBatch,patch,snapshotDiff]
- InspectResource (implements Resource): constructors InspectResource(), InspectResource(InspectService); register() binds GET /inspect/address/{address} [InspectResource.java:InspectResource,register,address]
- InstanceResource (implements Resource): register() binds GET /instances, GET /instances/{port}, POST /registerInstance, POST /unregisterInstance (PortRequest {port}) [InstanceResource.java:InstanceResource,register,PortRequest]
- MemoryResource (implements Resource): constructor MemoryResource(); register() binds GET /memory, GET /memory/search (?pattern=&max=100), GET/POST /memory/{address}/comments/{type} (CommentRequest {comment}), GET /memory/{address}/disassembly, GET /memory/{address} (?length=256&format=hex) [MemoryResource.java:MemoryResource,register,CommentRequest]
- NamespaceResource (implements Resource): constructors NamespaceResource(), NamespaceResource(NamespaceService); register() binds GET /namespaces (paginated) [NamespaceResource.java:NamespaceResource,register,list]
- ProgramResource (implements Resource): registers GET /program, GET /programs, GET /programs/current, GET /programs/*, DELETE /programs/*, PATCH /programs/current/memory/{address} (MemoryWriteRequest{bytes, format}), POST /program/save, POST /programs/save, GET /program/undo-state, POST /program/undo, POST /program/redo [ProgramResource.java:ProgramResource] [ProgramResource.java:register] [ProgramResource.java:MemoryWriteRequest]
- ProjectResource (implements Resource): constructors ProjectResource() and ProjectResource(ProjectService); registers GET /project, GET /project/files (folder, recursive, pagination), POST /project/open (OpenRequest{path}), GET /projects, GET /projects/{name} [ProjectResource.java:ProjectResource] [ProjectResource.java:register] [ProjectResource.java:OpenRequest]
- RawImageResource (implements Resource): constructors RawImageResource() and RawImageResource(RawImageService); registers POST /raw-image/define (DefineRequest{address, width, height, format="RGB565", endian="little"}) and POST /raw-image/cleanup (CleanupRequest{address, all}) [RawImageResource.java:RawImageResource] [RawImageResource.java:register] [RawImageResource.java:DefineRequest] [RawImageResource.java:CleanupRequest]
- RepositoryResource (public final class implements Resource): constructor RepositoryResource(RepositoryService); registers GET /repositories, GET /repositories/files, GET /repositories/inspect-match, GET /repositories/export-match, POST /repositories/open, POST /repositories/checkout, POST /repositories/checkin [RepositoryResource.java:RepositoryResource] [RepositoryResource.java:register]
- RootResource (implements Resource): constructor RootResource(boolean isBaseInstance); registers GET /, GET /info, GET /plugin-version, GET /capabilities [RootResource.java:RootResource] [RootResource.java:register]
- ScalarResource (implements Resource): constructor ScalarResource(ScalarService); registers GET /scalars (value, in_function, to_function, pagination) [ScalarResource.java:ScalarResource] [ScalarResource.java:register]
- ScriptResource (implements Resource): constants PROPERTY="ghidra.dev.allowScripts", ENV="GHYDRA_ALLOW_SCRIPTS"; static scriptsEnabled(); registers GET /scripts, POST /scripts/run (RunRequest{name, source, args, language, filename}) [ScriptResource.java:ScriptResource] [ScriptResource.java:PROPERTY] [ScriptResource.java:ENV] [ScriptResource.java:scriptsEnabled] [ScriptResource.java:register] [ScriptResource.java:RunRequest]
- SearchResource (implements Resource): constructors SearchResource() and SearchResource(SearchService); registers GET /search (q, kinds, limit) [SearchResource.java:SearchResource] [SearchResource.java:register]
- [SegmentResource.java:SegmentResource] public class SegmentResource implements Resource with SegmentResource() and register(Javalin, Function<Context, GhidraContext>)
- [SegmentResource.java:register] GET /segments (query: name, pagination) and GET /segments/{name}
- [StructResource.java:StructResource] public class StructResource implements Resource with StructResource(), StructResource(StructService), and register(Javalin, Function<Context, GhidraContext>)
- [StructResource.java:register] GET /structs (query: name, category, pagination), POST /structs, GET /structs/{name}, DELETE /structs/{name}, POST /structs/{name}/fields, PATCH /structs/{name}/fields/{fieldId}
- [StructResource.java:register] Legacy POST routes: /structs/create, /structs/delete, /structs/addfield, /structs/updatefield
- [StructResource.java:CreateRequest] Request body DTO fields: name, category, size, description
- [StructResource.java:DeleteRequest] Request body DTO field: name
- [StructResource.java:AddFieldRequest] Request body DTO fields: struct, name, fieldName, type, fieldType, offset, comment
- [StructResource.java:UpdateFieldRequest] Request body DTO fields: struct, fieldOffset, fieldName, name, newName, type, newType, comment, newComment
- [SymbolResource.java:SymbolResource] public class SymbolResource implements Resource with SymbolResource(), SymbolResource(SymbolService), and register(Javalin, Function<Context, GhidraContext>)
- [SymbolResource.java:register] GET /symbols (query: name, name_contains, name_matches_regex, type, is_external, is_global, pagination), GET /symbols/imports, GET /symbols/exports, GET /symbols/{address}, PATCH /symbols/{address}, DELETE /symbols/{address}, POST /symbols
- [SymbolResource.java:UpdateRequest] Request body DTO field: name
- [SymbolResource.java:CreateRequest] Request body DTO fields: address, name
- [UiResource.java:UiResource] public class UiResource implements Resource with register(Javalin, Function<Context, GhidraContext>)
- [UiResource.java:register] GET /address and GET /function
- [VariableResource.java:VariableResource] public class VariableResource implements Resource with VariableResource(), VariableResource(VariableService), and register(Javalin, Function<Context, GhidraContext>)
- [VariableResource.java:register] GET /variables (query: search, global_only default 'false', source default 'database', pagination)
- [XrefResource.java:XrefResource] public class XrefResource implements Resource with XrefResource() and register(Javalin, Function<Context, GhidraContext>)
- [XrefResource.java:register] GET /xrefs (query: to_addr, from_addr, type, pagination), GET /xrefs/to/{address}, GET /xrefs/to-name/{name}, GET /xrefs/from/{address}, GET /xrefs/calls/to/{address}, GET /xrefs/calls/from/{address}

</details>

## Invariants
<details>
<summary>Expand invariants (61 items)</summary>

- [AnalysisResource.java:run] Validates program mutability under EDT via GhidraSwing.runRead(() -> ManagedProgramGuard.validateMutation(program)) and returns HTTP 409 ANALYSIS_RUNNING if AutoAnalysisManager.isAnalyzing() is true
- [AnalysisResource.java:dataflow] Requires non-empty address query param, restricts direction to "forward" or "backward" (default "forward"), and requires GhidraUtil.resolveAddress to resolve non-null
- [AnalysisResource.java:callGraph] Requires either address or name query param; depth defaults to max_depth then 2
- [AnalysisResource.java:callPath] Requires both from and to query params; max_depth defaults to depth then 8
- [BatchResource.java:run] BatchRequest.stopOnError defaults to true when omitted/null
- [BSimResource.java:scoped] Every /bsim/* route executes inside ConnectionProfiles.withProfile(profile, "bsim", permission, ...)
- [BSimResource.java:flag] Strict boolean query parser accepts only "true" or "false" (trimmed, case-insensitive) and rejects other strings with IllegalArgumentException; apply-names dry_run defaults to true
- [BSimResource.java:parseDouble] Rejects NaN and infinite floating-point query parameter values with IllegalArgumentException
- [BSimResource.java:ingest] Requires max_functions >= 0 (0 means all functions; defaults to -1 sentinel for service default)
- [BSimResource.java:query] Rejects duplicate query params for executable, architecture, compiler, and categories
- [BSimResource.java:multiQuery] Rejects any query parameter with multiple values; pins program via addConsumer/release; verifies on EDT (GhidraSwing.runRead) that program is open and modificationNumber equals source_modification, else throws ConnectionException("BSIM_MATCH_STALE", 409, ...)
- [BSimResource.java:explicitBody] prepare-apply and apply allow at most one "profile" query param and require JSON body keyset to equal exactly {"reference"} or {"apply_token"} (non-blank string) respectively
- [BSimResource.java:failure] Maps literal BSIM_* error codes to HTTP 400, 409, 500, or 503, defaulting unknown codes to HTTP 500 BSIM_INGEST_FAILED
- [ClassResource.java:list] Per-item HATEOAS self links point to /classes?name={} instead of an unregistered /classes/{name} route
- [ConnectionResource.java:register] Exposes read-only catalog without credentials or endpoints; links "bsim" profiles to /bsim/status?profile=... and other profiles to /repositories?profile=...
- [DataResource.java:setDataType] PUT /data/{address}, POST /data/{address} (createAt), and PATCH /data/{address}/type (setType) require non-null, non-empty type field
- [DataResource.java:setType] PATCH /data/{address}/type passes null as newName to dataService.update so it never renames; PATCH /data/{address} prefers req.newName over req.name
- [DataTypeResource.java:createEnum] Defaults enum size to 4 when CreateEnumRequest.size is null
- [DevResource.java:shutdownEnabled] Checks system property ghidra.dev.allowShutdown first ("true"/"1"), falling back to env GHYDRA_DEV_SHUTDOWN ("true"/"1") only when property is unset
- [DevResource.java:shutdown] Returns HTTP 403 SHUTDOWN_DISABLED when disabled; if save=true fails returns HTTP 500 SAVE_FAILED without exiting; if unsaved changes exist and force!=true returns HTTP 409 UNSAVED_CHANGES
- MAX_BATCH_TARGETS = 200: POST /functions/decompile-batch requires non-empty targets (or functions alias) and rejects >200 targets with IllegalArgumentException [FunctionResource.java:MAX_BATCH_TARGETS,decompileBatch]
- POST /functions requires non-empty address and defaults name to "FUN_" + request.address; PATCH /functions/{address}/variables/{varName} requires name, dataType, or data_type and throws NotFoundException("VARIABLE_NOT_FOUND") if unmapped [FunctionResource.java:create,updateVariable]
- Snapshot/diff return HTTP 422 (DECOMPILE_FAILED) when decompilation fails; snapshotDiff clamps context >= 0 and throws NotFoundException("SNAPSHOT_NOT_FOUND") when missing; snapshot keys use project + ":" + program.getName() + "@" + pathname [FunctionResource.java:snapshot,snapshotDiff,programKey]
- structSuggestions throws NotFoundException("NO_DECOMPILATION") when HighFunction is null; jobStatus and cancelJob throw NotFoundException("JOB_NOT_FOUND") for unknown jobId; job status is "cancelling", "running", "failed", or "done" [FunctionResource.java:structSuggestions,jobStatus,cancelJob,jobPayload]
- GET /functions preserves active filter query params via Paginator.withFilters and builds single-result DTOs in GhidraSwing.runRead; respondVariables keeps GhidraUtil.getFunctionVariables outside runRead [FunctionResource.java:list,respondVariables]
- InstanceResource validates req.port != null && req.port > 0 on register/unregister; throws NotFoundException("RESOURCE_NOT_FOUND") on unregister missing port and NotFoundException("INSTANCE_NOT_FOUND") on GET /instances/{port} missing port [InstanceResource.java:registerInstance,unregisterInstance,getByPort]
- InstanceResource.snapshotFor reads live snapshot from GhydraPlugin, copies Map entries for headless entries (augmenting via GhidraSwing.runRead when port == ctx.port() && ctx.hasRepositorySelection()), or returns fallback {port, url, headless: false} [InstanceResource.java:snapshotFor]
- MemoryResource registers /memory/search before /memory/{address} so "search" is not parsed as {address}; HARD_CAP = 100_000 caps instruction counting in disassembly and sets meta.truncated = total > HARD_CAP [MemoryResource.java:register,HARD_CAP,disassembly]
- GET /memory/{address} requires length > 0 and clamps length to 4096, returning hex when format=="hex" or unsigned int[] bytes otherwise; POST comment requires comment != null; /memory/search strips whitespace and requires non-empty even-length valid hex pattern [MemoryResource.java:readMemory,setComment,searchMemory,hexStringToBytes]
- InspectResource.address and NamespaceResource.list require an active program via ctx.requireProgram() [InspectResource.java:address,NamespaceResource.java:list]
- ProgramResource registration order requires /programs/current before the /programs/* wildcard; programIdFromPath URL-decodes ids containing '%' and throws IllegalArgumentException if path length <= "/programs/" [ProgramResource.java:register] [ProgramResource.java:programIdFromPath]
- ProgramResource.programSnapshot and undoState execute compound DB reads inside GhidraSwing.runRead; programId format is "<projectName>:<pathname>" [ProgramResource.java:programSnapshot] [ProgramResource.java:undoState] [ProgramResource.java:programIdOf]
- ProgramResource.closeProgramById checks (!force && toClose.isChanged()) on EDT via GhidraSwing.runOnEdt before ProgramManager.closeProgram (preventing modal prompts) and throws ConflictException("PROGRAM_HAS_UNSAVED_CHANGES") on failure, NotFoundException("PROGRAM_NOT_OPEN") if missing, or IllegalStateException if ProgramManager is absent [ProgramResource.java:closeProgramById]
- ProgramResource.applyUndoRedo runs on EDT (GhidraSwing.runOnEdt), clamps steps >= 1, invokes ManagedProgramGuard.validateMutation(program) before each undo/redo outside the try block, and stops when canUndo()/canRedo() is false [ProgramResource.java:undo] [ProgramResource.java:redo] [ProgramResource.java:applyUndoRedo]
- ProgramResource.saveProgram short-circuits with {saved: false, analyzer_owned: true} when workspace_only=true, ctx.isHeadless(), and !ctx.hasRepositorySelection(); listPrograms applies project (exact trimmed) and name_contains (case-insensitive substring) filters before pagination [ProgramResource.java:saveProgram] [ProgramResource.java:listPrograms]
- ProjectResource.openFile requires non-null, non-empty req.path (IllegalArgumentException); files URL-encodes the folder query param in pagination basePath [ProjectResource.java:openFile] [ProjectResource.java:files]
- RawImageResource.define requires an active program, non-null/non-empty req.address (IllegalArgumentException), and non-null Data result (IllegalStateException); cleanup selects "all" mode if req.all or empty address and caps echoed addresses at MAX_REPORTED_ADDRESSES=100 [RawImageResource.java:MAX_REPORTED_ADDRESSES] [RawImageResource.java:define] [RawImageResource.java:cleanup]
- RepositoryResource.rejectQuery rejects unknown or duplicate query params (values.size() != 1) and POST handlers reject all query params and unknown/null JSON body fields; text requires non-blank String, bool requires Boolean, integer requires finite integer Number [RepositoryResource.java:rejectQuery] [RepositoryResource.java:body] [RepositoryResource.java:text] [RepositoryResource.java:bool] [RepositoryResource.java:integer]
- RootResource.root and info include program-dependent fields/links only when ctx.program() != null (and project fields when ctx.project() != null) [RootResource.java:root] [RootResource.java:info]
- ScalarResource.search requires active program and non-empty value param; parseScalar parses 0x... as unsigned 64-bit hex, -0x... as negated signed hex, and decimal via Long.parseLong (IllegalArgumentException on invalid input) [ScalarResource.java:search] [ScalarResource.java:parseScalar]
- ScriptResource.scriptsEnabled returns false unconditionally if ConnectionProfiles.enabled() is true, otherwise checks System.getProperty("ghidra.dev.allowScripts") then System.getenv("GHYDRA_ALLOW_SCRIPTS") for "true" or "1"; forbidden returns HTTP 403 (CONNECTION_WORKER_RESTRICTED or SCRIPTS_DISABLED); run requires non-empty name or source [ScriptResource.java:scriptsEnabled] [ScriptResource.java:forbidden] [ScriptResource.java:run]
- SearchResource.search requires active program and non-empty q, accepts comma-separated or repeated kinds validated against SearchService.supportedKinds() (IllegalArgumentException on unknown kind), clamps limit >= 1, and URL-encodes q in self link [SearchResource.java:search]
- [SegmentResource.java:list] Requires active program via ctx.requireProgram(); non-empty 'name' query param filters segments by case-insensitive substring match
- [SegmentResource.java:getByName] Requires active program via ctx.requireProgram()
- [StructResource.java:list] Requires active program via ctx.requireProgram(); non-empty 'name' query param short-circuits pagination to return a single StructDto
- [StructResource.java:deleteLegacy] Rejects null or empty DeleteRequest.name with IllegalArgumentException
- [StructResource.java:addField] Prefers AddFieldRequest.name/type over legacy fieldName/fieldType; addFieldLegacy prefers fieldName/fieldType over name/type
- [StructResource.java:updateField] Parses fieldId via Integer.decode(fieldId) as offset if numeric, otherwise treats fieldId as fieldName; prefers newName/newType/newComment over name/type/comment
- [StructResource.java:updateFieldLegacy] Throws IllegalArgumentException if non-empty fieldOffset is not integer-decodable; prefers newName/newType/newComment over name/type/comment
- [StructResource.java:create] POST /structs and /structs/create return HTTP 201; DELETE /structs/{name} returns HTTP 204; RuntimeExceptions rethrown directly while checked exceptions are wrapped in RuntimeException
- [SymbolResource.java:list] Uses pagination.counted() to control total counting and PaginatedResult output; forwards filter params to SymbolFilter.fromQueryParams
- [SymbolResource.java:getByAddress] Throws GhydraServer.NotFoundException ('SYMBOL_NOT_FOUND') when no symbol exists at address
- [SymbolResource.java:update] Requires non-null, non-empty UpdateRequest.name or throws IllegalArgumentException
- [SymbolResource.java:create] Requires non-null, non-empty CreateRequest.address and CreateRequest.name or throws IllegalArgumentException; returns HTTP 201; DELETE /symbols/{address} returns HTTP 204
- [UiResource.java:requireCodeBrowser] Rejects headless contexts (ctx.isHeadless()) with GhydraServer.HeadlessException on both /address and /function
- [UiResource.java:currentAddress] Falls back to program.getImageBase() if CodeViewerService or its current ProgramLocation is null
- [UiResource.java:currentFunction] Throws GhydraServer.NotFoundException ('NO_CURRENT_LOCATION') if CodeViewerService or current location is null, and 'FUNCTION_NOT_FOUND' if no function contains that address; executes FunctionManager lookup and FunctionDto.from inside GhidraSwing.runRead(...)
- [VariableResource.java:list] Emits meta fields offset, limit, total_estimate; emits 'next' link only if page.hasMore() and 'prev' link only if pagination.offset() > 0
- [XrefResource.java:HARD_CAP] Caps reference collection budget at min(offset + limit + 1, 100_000) and sets meta.truncated = (total > 100_000) on GET /xrefs
- [XrefResource.java:list] Requires at least one non-empty to_addr or from_addr query param or throws IllegalArgumentException
- [XrefResource.java:getRefsToName] Throws NotFoundException ('SYMBOL_NOT_FOUND') if found.symbols().isEmpty()

</details>

## Side Effects
<details>
<summary>Expand side effects (30 items)</summary>

- [AnalysisResource.java:run] Triggers Ghidra auto-analysis via AutoAnalysisManager.reAnalyzeAll(null) and startAnalysis(TaskMonitor.DUMMY, background)
- [BatchResource.java:run] Executes batch program mutations via BatchService.run
- [BSimResource.java:ingest] Generates signatures and writes them to the configured BSim database via BSimIngestService.ingest
- [BSimResource.java:query] Registers query results in in-memory BSimMatchService (also in multiQuery via matches.registerMulti, which temporarily adds and releases a program consumer)
- [BSimResource.java:applyNames] Renames matching program functions via BSimApplyService.apply when dry_run=false
- [BSimResource.java:applyMatch] Stages or applies BSim match renames/state via BSimMatchApplyService.prepare and apply
- [DataResource.java:setDataType] Mutates program data types, labels, or clears defined data via DataService (setDataType, update, clearAt)
- [DataTypeResource.java:createStruct] Creates structs, enums, or unions in the program via DataTypeService (createStruct, createEnum, createUnion)
- [DevResource.java:shutdown] Optionally saves all changed programs via SaveService.saveAllChanged, logs via Msg, and spawns non-daemon thread "ghydra-dev-shutdown" that sleeps 300ms and calls System.exit(0)
- FunctionResource mutates program functions and variables via FunctionService on POST /functions (201), PATCH /functions/{address}, PATCH /functions/by-name/{name}, DELETE /functions/{address} (204), DELETE /functions/by-name/{name} (204), and PATCH /functions/{address}/variables/{varName} [FunctionResource.java:create,update,updateByName,delete,deleteByName,updateVariable]
- FunctionResource.patch assembles and (when dryRun resolves false) patches program instructions/bytes via PatchService [FunctionResource.java:patch]
- FunctionResource.snapshot stores decompilation baselines in SnapshotService; startJob launches background decompile tasks (202) and cancelJob requests cancellation via DecompilerService [FunctionResource.java:snapshot,startJob,cancelJob]
- InstanceResource.unregisterInstance removes req.port from ctx.activeInstances() map (registerInstance only acknowledges without modifying activeInstances) [InstanceResource.java:registerInstance,unregisterInstance]
- MemoryResource.setComment mutates program comments at the target address via MemoryService.setComment [MemoryResource.java:setComment]
- ProgramResource.saveProgram persists open program(s) via SaveService.save or SaveService.saveAllChanged [ProgramResource.java:saveProgram]
- ProgramResource.writeMemory mutates program memory via MemoryService.writeBytes [ProgramResource.java:writeMemory]
- ProgramResource.closeProgramById closes an open Program via ProgramManager.closeProgram on EDT [ProgramResource.java:closeProgramById]
- ProgramResource.applyUndoRedo mutates the program database via program.undo() / program.redo() on EDT [ProgramResource.java:applyUndoRedo]
- ProjectResource.openFile opens a project file in CodeBrowser via ProjectService.openFile [ProjectResource.java:openFile]
- RawImageResource.define and cleanup create or remove RawImage Data items via RawImageService.define and RawImageService.cleanup [RawImageResource.java:define] [RawImageResource.java:cleanup]
- RepositoryResource POST routes open, checkout, and checkin repository files via RepositoryService.open, checkout, and checkin [RepositoryResource.java:register]
- ScriptResource.run executes named or ad-hoc Java/Python Ghidra scripts via ScriptService.runByName or ScriptService.runSource when scripts are enabled [ScriptResource.java:run]
- [StructResource.java:create] Mutates program data types by creating a struct via StructService.create
- [StructResource.java:delete] Mutates program data types by deleting a struct via StructService.delete (also invoked by deleteLegacy)
- [StructResource.java:addField] Mutates a program struct by adding a field via StructService.addField (also invoked by addFieldLegacy)
- [StructResource.java:updateField] Mutates a program struct field via StructService.updateField (also invoked by updateFieldLegacy)
- [SymbolResource.java:update] Mutates program symbols by renaming a symbol via SymbolService.rename
- [SymbolResource.java:delete] Mutates program symbols by deleting a symbol via SymbolService.delete
- [SymbolResource.java:create] Mutates program symbols by creating a label via SymbolService.createLabel
- [UiResource.java:currentFunction] Acquires Swing EDT read lock via GhidraSwing.runRead(...) to read FunctionManager and build FunctionDto

</details>

## Verification
- Run: `mvn test`
