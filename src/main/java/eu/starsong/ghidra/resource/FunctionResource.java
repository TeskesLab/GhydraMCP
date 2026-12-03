package eu.starsong.ghidra.resource;

import eu.starsong.ghidra.dto.DecompileResultDto;
import eu.starsong.ghidra.dto.DisassemblyInstructionDto;
import eu.starsong.ghidra.dto.FunctionDto;
import eu.starsong.ghidra.dto.FunctionSummaryDto;
import eu.starsong.ghidra.hateoas.Links;
import eu.starsong.ghidra.hateoas.PaginatedResult;
import eu.starsong.ghidra.hateoas.Paginator;
import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.GhydraServer.NotFoundException;
import eu.starsong.ghidra.server.Resource;
import eu.starsong.ghidra.service.DecompilerService;
import eu.starsong.ghidra.service.FunctionService;
import eu.starsong.ghidra.service.FunctionService.FunctionFilter;
import eu.starsong.ghidra.service.PatchService;
import eu.starsong.ghidra.service.SnapshotService;
import eu.starsong.ghidra.service.StructSuggestionService;
import eu.starsong.ghidra.util.GhidraSwing;
import eu.starsong.ghidra.util.GhidraUtil;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;

import io.javalin.Javalin;
import io.javalin.http.Context;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class FunctionResource implements Resource {

    /**
     * How many functions one batch may ask for.
     *
     * <p>Each decompilation is a real decompilation: a batch of a thousand
     * would hold the request thread for minutes, and the caller can always
     * ask for the rest.
     */
    private static final int MAX_BATCH_TARGETS = 200;

    private final FunctionService functionService;
    private final DecompilerService decompilerService;
    private final PatchService patchService = new PatchService();
    private final StructSuggestionService structSuggestionService = new StructSuggestionService();
    /** The stored decompilations the snapshot/diff endpoints compare against. */
    private final SnapshotService snapshotService = new SnapshotService();

    public FunctionResource() {
        this.functionService = new FunctionService();
        this.decompilerService = new DecompilerService(functionService);
    }

    public FunctionResource(FunctionService functionService, DecompilerService decompilerService) {
        this.functionService = functionService;
        this.decompilerService = decompilerService;
    }

    @Override
    public void register(Javalin app, java.util.function.Function<Context, GhidraContext> contextFactory) {
        // By-address routes
        app.get("/functions", ctx -> list(contextFactory.apply(ctx)));
        app.post("/functions", ctx -> create(contextFactory.apply(ctx)));
        app.get("/functions/{address}", ctx -> getByAddress(contextFactory.apply(ctx)));
        app.patch("/functions/{address}", ctx -> update(contextFactory.apply(ctx)));
        app.delete("/functions/{address}", ctx -> delete(contextFactory.apply(ctx)));
        app.get("/functions/{address}/decompile", ctx -> decompile(contextFactory.apply(ctx)));
        app.post("/functions/decompile-batch", ctx -> decompileBatch(contextFactory.apply(ctx)));
        app.get("/functions/{address}/disassembly", ctx -> disassembly(contextFactory.apply(ctx)));
        app.get("/functions/{address}/variables", ctx -> variables(contextFactory.apply(ctx)));
        app.patch("/functions/{address}/variables/{varName}", ctx -> updateVariable(contextFactory.apply(ctx)));
        app.get("/functions/{address}/cfg", ctx -> cfg(contextFactory.apply(ctx)));
        app.get("/functions/{address}/pcode", ctx -> pcode(contextFactory.apply(ctx)));

        // Recompile / review tooling: assemble, snapshot, diff, background jobs and the
        // struct layout a function suggests.
        app.post("/functions/{address}/patch", ctx -> patch(contextFactory.apply(ctx)));
        app.post("/functions/{address}/decompile/snapshot", ctx -> snapshot(contextFactory.apply(ctx)));
        app.get("/functions/{address}/decompile/diff", ctx -> snapshotDiff(contextFactory.apply(ctx)));
        app.post("/functions/{address}/decompile/jobs", ctx -> startJob(contextFactory.apply(ctx)));
        app.get("/functions/{address}/struct-suggestions", ctx -> structSuggestions(contextFactory.apply(ctx)));
        app.get("/decompile/jobs/{jobId}", ctx -> jobStatus(contextFactory.apply(ctx)));
        app.post("/decompile/jobs/{jobId}/cancel", ctx -> cancelJob(contextFactory.apply(ctx)));

        // By-name routes
        app.get("/functions/by-name/{name}", ctx -> getByName(contextFactory.apply(ctx)));
        app.patch("/functions/by-name/{name}", ctx -> updateByName(contextFactory.apply(ctx)));
        app.delete("/functions/by-name/{name}", ctx -> deleteByName(contextFactory.apply(ctx)));
        app.get("/functions/by-name/{name}/decompile", ctx -> decompileByName(contextFactory.apply(ctx)));
        app.get("/functions/by-name/{name}/disassembly", ctx -> disassemblyByName(contextFactory.apply(ctx)));
        app.get("/functions/by-name/{name}/variables", ctx -> variablesByName(contextFactory.apply(ctx)));
        app.get("/functions/by-name/{name}/cfg", ctx -> cfgByName(contextFactory.apply(ctx)));
        app.get("/functions/by-name/{name}/pcode", ctx -> pcodeByName(contextFactory.apply(ctx)));
    }

    private void list(GhidraContext ctx) {
        var program = ctx.requireProgram();
        var pagination = ctx.pagination();

        String containingAddr = ctx.queryParam("containing_addr");
        String afterAddr = ctx.queryParam("after");
        String beforeAddr = ctx.queryParam("before");

        // Short-circuit single-result lookups (containing/after/before).
        if (containingAddr != null || afterAddr != null || beforeAddr != null) {
            Function fn;
            if (containingAddr != null) {
                fn = functionService.findContaining(program, containingAddr);
            } else if (afterAddr != null) {
                fn = functionService.findNext(program, afterAddr);
            } else {
                fn = functionService.findPrev(program, beforeAddr);
            }
            // Building the DTO reads the stored signature/return type; keep it on the EDT.
            final Function found = fn;
            List<FunctionSummaryDto> single = found != null
                ? List.of(GhidraSwing.runRead(() -> {
                    return FunctionSummaryDto.from(found);
                })) : List.of();
            var single_result = Paginator.paginate(single, pagination, "/functions")
                .withItemLinks(s -> Links.builder()
                    .self("/functions/{}", s.address()).build());
            ctx.json(single_result.toResponse(ctx.ctx(), ctx.port()).link("program", "/program").build());
            return;
        }

        FunctionFilter filter = FunctionFilter.fromQueryParams(
            ctx.queryParam("name"),
            ctx.queryParam("name_contains"),
            ctx.queryParam("name_matches_regex"),
            ctx.queryParam("is_external"),
            ctx.queryParam("is_thunk"),
            ctx.queryParam("addr_min"),
            ctx.queryParam("addr_max")
        );

        var page = functionService.list(program, filter, pagination.offset(),
            pagination.limit(), pagination.counted());
        // Keep the active filters in the pagination links, or next/prev silently returns
        // the unfiltered collection.
        String basePath = Paginator.withFilters("/functions",
            "name", ctx.queryParam("name"),
            "name_contains", ctx.queryParam("name_contains"),
            "name_matches_regex", ctx.queryParam("name_matches_regex"),
            "is_external", ctx.queryParam("is_external"),
            "is_thunk", ctx.queryParam("is_thunk"),
            "addr_min", ctx.queryParam("addr_min"),
            "addr_max", ctx.queryParam("addr_max"));
        var result = new PaginatedResult<>(page.items(), page.total(), pagination.offset(),
            pagination.limit(), basePath, pagination.counted())
            .withItemLinks(fn -> Links.builder()
                .self("/functions/{}", fn.address())
                .link("decompile", "/functions/{}/decompile", fn.address())
                .build());

        ctx.json(result.toResponse(ctx.ctx(), ctx.port())
            .link("program", "/program")
            .linkWithMethod("create", "/functions", "POST")
            .build());
    }

    private void getByAddress(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        FunctionDto fn = functionService.requireByAddress(program, address);
        ctx.json(functionResponse(ctx, fn, address).build());
    }

    private void getByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        FunctionDto fn = functionService.requireByName(program, name);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), fn)
            .self("/functions/by-name/{}", name)
            .link("by_address", "/functions/{}", fn.address())
            .link("decompile", "/functions/{}/decompile", fn.address())
            .link("disassembly", "/functions/{}/disassembly", fn.address())
            .link("variables", "/functions/{}/variables", fn.address())
            .build());
    }

    private void decompile(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        int timeout = ctx.queryParamAsInt("timeout", 60);
        DecompileResultDto result = decompilerService.decompile(program, address, timeout, decompileOptions(ctx));
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/functions/{}/decompile", address)
            .link("function", "/functions/{}", address)
            .link("pcode", "/functions/{}/pcode", address)
            .build());
    }

    /**
     * The per-request decompiler options: {@code ?style=}, {@code ?syntax_tree=} and
     * {@code ?with_addresses=}.
     */
    private DecompilerService.Options decompileOptions(GhidraContext ctx) {
        String style = ctx.queryParam("style");
        boolean syntaxTree = "true".equalsIgnoreCase(ctx.queryParam("syntax_tree"))
            || "1".equals(ctx.queryParam("syntax_tree"));
        boolean withAddresses = "true".equalsIgnoreCase(ctx.queryParam("with_addresses"))
            || "1".equals(ctx.queryParam("with_addresses"));
        return new DecompilerService.Options(
            style != null && !style.isEmpty() ? style : null, syntaxTree, withAddresses);
    }

    /**
     * POST /functions/decompile-batch - Decompile a list of functions in one call
     *
     * <p>Each target is an address or a function name. A target that resolves
     * to nothing comes back as a failed entry, so one wrong name does not
     * cost the whole batch.
     */
    private void decompileBatch(GhidraContext ctx) {
        var program = ctx.requireProgram();
        BatchDecompileRequest req;
        try {
            req = ctx.bodyAsClass(BatchDecompileRequest.class);
        } catch (Exception e) {
            req = null;
        }
        if (req == null) {
            throw new IllegalArgumentException(
                "targets is required — a list of function names or addresses");
        }

        List<String> targets = req.targets != null ? req.targets : req.functions;
        if (targets == null || targets.isEmpty()) {
            throw new IllegalArgumentException(
                "targets is required — a list of function names or addresses");
        }
        if (targets.size() > MAX_BATCH_TARGETS) {
            throw new IllegalArgumentException("Too many targets: " + targets.size()
                + " (the limit is " + MAX_BATCH_TARGETS + " — split the batch)");
        }

        int timeout = req.timeout != null ? req.timeout : 60;
        List<DecompileResultDto> results = decompilerService.decompileBatch(program, targets, timeout);

        ctx.json(Response.ok(ctx.ctx(), ctx.port(), results)
            .meta("requested", targets.size())
            .meta("count", results.size())
            .self("/functions/decompile-batch")
            .link("program", "/program")
            .build());
    }

    private void decompileByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        int timeout = ctx.queryParamAsInt("timeout", 60);
        DecompileResultDto result = decompilerService.decompileByName(program, name, timeout,
            decompileOptions(ctx));
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/functions/by-name/{}/decompile", name)
            .link("function", "/functions/by-name/{}", name)
            .link("pcode", "/functions/by-name/{}/pcode", name)
            .build());
    }

    // -------------------------------------------------------------------------
    // Patch, snapshot, diff, background jobs, struct suggestions
    // -------------------------------------------------------------------------

    /**
     * POST /functions/{address}/patch - Assemble replacement instructions at an address.
     *
     * <p>Body: {@code {"assembly": "mov eax, 1", "dryRun": true}}. A dry run assembles
     * without touching the program and returns the before/after bytes; applying writes them
     * in one transaction and re-creates the instructions.
     */
    private void patch(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        PatchRequest req = ctx.bodyAsClass(PatchRequest.class);
        boolean dryRun = PatchService.resolveDryRun(req.dryRun);
        try {
            PatchService.PatchResult result = patchService.patch(program, address, req.assembly, dryRun);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
                .self("/functions/{}/patch", address)
                .link("function", "/functions/{}", address)
                .link("decompile", "/functions/{}/decompile", address)
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to patch: " + e.getMessage(), e);
        }
    }

    /**
     * POST /functions/{address}/decompile/snapshot - Store the current decompilation.
     *
     * <p>The snapshot keeps the text and its SHA-256, so a later diff can say "unchanged"
     * without comparing the text.
     */
    private void snapshot(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        int timeout = ctx.queryParamAsInt("timeout", 60);
        DecompileResultDto decompiled = decompilerService.decompile(program, address, timeout,
            decompileOptions(ctx));
        if (!decompiled.success()) {
            // The request was fine; the function could not be decompiled, so there is
            // nothing to snapshot. That is 422, not 500.
            ctx.status(422); // Unprocessable Content: the function could not be decompiled
            ctx.json(Response.error(ctx.ctx(), ctx.port(), "DECOMPILE_FAILED",
                    decompiled.errorMessage() != null ? decompiled.errorMessage()
                        : "Decompilation did not complete").build());
            return;
        }
        SnapshotService.Snapshot stored = snapshotService.take(programKey(program),
            decompiled.functionName(), decompiled.functionAddress(), decompiled.decompilation());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("functionName", stored.functionName());
        body.put("functionAddress", stored.functionAddress());
        body.put("hash", stored.hash());
        body.put("timestamp", stored.timestamp());
        body.put("lines", stored.code() == null ? 0 : stored.code().split("\n", -1).length);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), body)
            .self("/functions/{}/decompile/snapshot", address)
            .link("diff", "/functions/{}/decompile/diff", address)
            .link("function", "/functions/{}", address)
            .build());
    }

    /**
     * GET /functions/{address}/decompile/diff - Diff the current decompilation against
     * the stored snapshot.
     */
    private void snapshotDiff(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        Function fn = functionService.requireFunctionByAddress(program, address);
        int context = Math.max(0, ctx.queryParamAsInt("context", 3));
        int timeout = ctx.queryParamAsInt("timeout", 60);

        SnapshotService.Snapshot previous = snapshotService
            .get(programKey(program), fn.getEntryPoint().toString())
            .orElseThrow(() -> new NotFoundException(
                "No snapshot stored for this function; take one with "
                    + "POST /functions/{address}/decompile/snapshot", "SNAPSHOT_NOT_FOUND"));

        DecompileResultDto decompiled = decompilerService.decompile(program, address, timeout,
            decompileOptions(ctx));
        if (!decompiled.success()) {
            // The request was fine; the function could not be decompiled, so there is
            // nothing to diff. That is 422, not 500.
            ctx.status(422); // Unprocessable Content: the function could not be decompiled
            ctx.json(Response.error(ctx.ctx(), ctx.port(), "DECOMPILE_FAILED",
                    decompiled.errorMessage() != null ? decompiled.errorMessage()
                        : "Decompilation did not complete").build());
            return;
        }
        Map<String, Object> diff = snapshotService.diff(previous, decompiled.decompilation(), context);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), diff)
            .self("/functions/{}/decompile/diff", address)
            .link("snapshot", "/functions/{}/decompile/snapshot", address)
            .link("function", "/functions/{}", address)
            .build());
    }

    /**
     * POST /functions/{address}/decompile/jobs - Start a decompilation in the background.
     */
    private void startJob(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        Function fn = functionService.requireFunctionByAddress(program, address);
        int timeout = ctx.queryParamAsInt("timeout", 60);

        DecompilerService.Job job = decompilerService.startJob(program, fn, timeout,
            decompileOptions(ctx));

        ctx.status(202);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), jobPayload(job))
            .self("/decompile/jobs/{}", job.id())
            .linkWithMethod("cancel", "/decompile/jobs/{}/cancel", "POST", job.id())
            .link("function", "/functions/{}", address)
            .build());
    }

    /** GET /decompile/jobs/{jobId} - The state of a background decompilation. */
    private void jobStatus(GhidraContext ctx) {
        String jobId = ctx.pathParam("jobId");
        DecompilerService.Job job = decompilerService.getJob(jobId);
        if (job == null) {
            throw new NotFoundException("Unknown decompile job: " + jobId, "JOB_NOT_FOUND");
        }
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), jobPayload(job))
            .self("/decompile/jobs/{}", jobId)
            .linkWithMethod("cancel", "/decompile/jobs/{}/cancel", "POST", jobId)
            .build());
    }

    /** POST /decompile/jobs/{jobId}/cancel - Ask a background decompilation to stop. */
    private void cancelJob(GhidraContext ctx) {
        String jobId = ctx.pathParam("jobId");
        if (!decompilerService.cancelJob(jobId)) {
            throw new NotFoundException("Unknown decompile job: " + jobId, "JOB_NOT_FOUND");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("jobId", jobId);
        body.put("cancelRequested", true);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), body)
            .self("/decompile/jobs/{}/cancel", jobId)
            .link("job", "/decompile/jobs/{}", jobId)
            .build());
    }

    private Map<String, Object> jobPayload(DecompilerService.Job job) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("jobId", job.id());
        String status;
        if (!job.isDone()) {
            status = job.isCancelled() ? "cancelling" : "running";
        } else if (job.error() != null) {
            status = "failed";
        } else {
            status = "done";
        }
        payload.put("status", status);
        if (job.isDone()) {
            if (job.error() != null) {
                payload.put("error", job.error());
            }
            if (job.result() != null) {
                payload.put("result", job.result());
            }
        }
        return payload;
    }

    /**
     * GET /functions/{address}/struct-suggestions - The struct layout the function's
     * memory accesses suggest.
     */
    private void structSuggestions(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        Function fn = functionService.requireFunctionByAddress(program, address);
        int timeout = ctx.queryParamAsInt("timeout", 60);

        HighFunction highFunction = decompilerService.getHighFunction(program, fn, timeout);
        if (highFunction == null) {
            throw new NotFoundException(
                "No decompilation available for this function (the decompiler did not "
                    + "complete), so there are no accesses to group", "NO_DECOMPILATION");
        }
        List<StructSuggestionService.Suggestion> suggestions =
            structSuggestionService.suggest(highFunction);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("function", Map.of(
            "name", fn.getName(),
            "address", fn.getEntryPoint().toString()));
        body.put("suggestions", suggestions);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), body)
            .self("/functions/{}/struct-suggestions", address)
            .link("function", "/functions/{}", address)
            .link("decompile", "/functions/{}/decompile", address)
            .build());
    }

    /**
     * The key the snapshots of a program are stored under.
     *
     * <p>The project name is part of it: two projects can hold the same file name and path,
     * and the server can switch between them without restarting, so a name+path key would let
     * a diff consume another program's baseline and a new snapshot would overwrite it.
     */
    private String programKey(ghidra.program.model.listing.Program program) {
        var file = program.getDomainFile();
        String project = file.getProjectLocator() != null ? file.getProjectLocator().getName() : "";
        return project + ":" + program.getName() + "@" + file.getPathname();
    }

    private void disassembly(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        Function fn = functionService.requireFunctionByAddress(program, address);
        respondDisassembly(ctx, program, fn, "/functions/" + address + "/disassembly");
    }

    private void disassemblyByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        Function fn = functionService.requireFunctionByName(program, name);
        respondDisassembly(ctx, program, fn, "/functions/by-name/" + name + "/disassembly");
    }

    private void respondDisassembly(GhidraContext ctx, ghidra.program.model.listing.Program program,
                                    Function fn, String basePath) {
        var pagination = ctx.pagination();
        // The page is built server-side: only the instructions on this page
        // become DTOs. The total still counts the whole function body.
        var page = functionService.disassemblePage(program, fn, pagination.offset(), pagination.limit());
        Map<String, Object> fnMeta = GhidraSwing.runRead(() -> {
            return Map.<String, Object>of(
                "name", fn.getName(),
                "address", fn.getEntryPoint().toString(),
                "signature", fn.getSignature().toString());
        });
        String entryPoint = (String) fnMeta.get("address");
        var result = new PaginatedResult<>(page.items(), page.total(),
                pagination.offset(), pagination.limit(), basePath);
        ctx.json(result.toResponse(ctx.ctx(), ctx.port())
            .meta("function", fnMeta)
            .link("function", "/functions/{}", entryPoint)
            .link("decompile", "/functions/{}/decompile", entryPoint)
            .build());
    }

    private void variables(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        Function fn = functionService.requireFunctionByAddress(program, address);
        respondVariables(ctx, fn, "/functions/" + address + "/variables");
    }

    private void variablesByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        Function fn = functionService.requireFunctionByName(program, name);
        respondVariables(ctx, fn, "/functions/by-name/" + name + "/variables");
    }

    private void respondVariables(GhidraContext ctx, Function fn, String selfPath) {
        // getFunctionVariables splits internally: DB reads on the EDT, decompiler off it.
        // Do NOT wrap this call in runRead (it would drag the decompiler onto the EDT).
        List<Map<String, Object>> vars = GhidraUtil.getFunctionVariables(fn);
        FunctionRef ref = GhidraSwing.runRead(() -> {
            return new FunctionRef(fn.getName(), fn.getEntryPoint().toString());
        });
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), Map.of(
                "function", Map.of(
                    "name", ref.name(),
                    "address", ref.address()),
                "variables", vars))
            .self(selfPath)
            .link("function", "/functions/{}", ref.address())
            .link("decompile", "/functions/{}/decompile", ref.address())
            .build());
    }

    private record FunctionRef(String name, String address) {
    }

    private void updateVariable(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        String varName = ctx.pathParam("varName");
        Function fn = functionService.requireFunctionByAddress(program, address);
        UpdateVariableRequest req = ctx.bodyAsClass(UpdateVariableRequest.class);
        if (req.name == null && req.dataType == null && req.data_type == null) {
            throw new IllegalArgumentException("Missing update parameters — name or data_type required");
        }
        String newType = req.dataType != null ? req.dataType : req.data_type;
        try {
            boolean ok = functionService.updateLocalVariable(program, fn, varName, req.name, newType);
            if (!ok) {
                throw new NotFoundException("Variable not found: " + varName
                        + " — a name the decompiler invented for a value it did not map is not a variable",
                        "VARIABLE_NOT_FOUND");
            }
            FunctionRef ref = GhidraSwing.runRead(() -> {
                return new FunctionRef(fn.getName(), fn.getEntryPoint().toString());
            });
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), Map.of(
                    "function", ref.name(),
                    "address", ref.address(),
                    "name", req.name != null ? req.name : varName))
                .self("/functions/{}/variables/{}", address, varName)
                .link("variables", "/functions/{}/variables", address)
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to update variable: " + e.getMessage(), e);
        }
    }

    private void update(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        UpdateRequest req = ctx.bodyAsClass(UpdateRequest.class);
        try {
            FunctionDto fn = applyUpdate(program, address, req);
            ctx.json(functionResponse(ctx, fn, address).build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to update function: " + e.getMessage(), e);
        }
    }

    private void updateByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        Function fn = functionService.requireFunctionByName(program, name);
        UpdateRequest req = ctx.bodyAsClass(UpdateRequest.class);
        String address = fn.getEntryPoint().toString();
        try {
            FunctionDto updated = applyUpdate(program, address, req);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), updated)
                .self("/functions/by-name/{}", updated.name())
                .link("by_address", "/functions/{}", updated.address())
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to update function: " + e.getMessage(), e);
        }
    }

    private FunctionDto applyUpdate(ghidra.program.model.listing.Program program, String address, UpdateRequest req) throws Exception {
        FunctionDto fn = functionService.requireByAddress(program, address);
        if (req.signature != null && !req.signature.isEmpty()) {
            fn = functionService.setSignature(program, address, req.signature);
        }
        if (req.name != null && !req.name.isEmpty()) {
            fn = functionService.rename(program, address, req.name);
        }
        if (req.comment != null) {
            fn = functionService.setComment(program, address, req.comment);
        }
        return fn;
    }

    private void delete(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        try {
            functionService.delete(program, address);
            ctx.status(204);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to delete function: " + e.getMessage(), e);
        }
    }

    private void deleteByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        Function fn = functionService.requireFunctionByName(program, name);
        try {
            functionService.delete(program, fn.getEntryPoint().toString());
            ctx.status(204);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to delete function: " + e.getMessage(), e);
        }
    }

    private void create(GhidraContext ctx) {
        var program = ctx.requireProgram();
        CreateRequest request = ctx.bodyAsClass(CreateRequest.class);
        if (request.address == null || request.address.isEmpty()) {
            throw new IllegalArgumentException("Address is required");
        }
        try {
            FunctionDto fn = functionService.create(
                program, request.address,
                request.name != null ? request.name : "FUN_" + request.address);
            ctx.status(201);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), fn)
                .self("/functions/{}", fn.address())
                .link("program", "/program")
                .link("decompile", "/functions/{}/decompile", fn.address())
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to create function: " + e.getMessage(), e);
        }
    }

    private void cfg(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        Function fn = functionService.requireFunctionByAddress(program, address);
        var cfg = functionService.getCfg(program, fn);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), cfg)
            .self("/functions/{}/cfg", address)
            .link("function", "/functions/{}", address)
            .build());
    }

    private void cfgByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        Function fn = functionService.requireFunctionByName(program, name);
        var cfg = functionService.getCfg(program, fn);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), cfg)
            .self("/functions/by-name/{}/cfg", name)
            .link("function", "/functions/by-name/{}", name)
            .build());
    }

    private void pcode(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        int timeout = ctx.queryParamAsInt("timeout", 60);
        Function fn = functionService.requireFunctionByAddress(program, address);
        var pcode = functionService.getPcode(program, fn, timeout);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), pcode)
            .self("/functions/{}/pcode", address)
            .link("function", "/functions/{}", address)
            .build());
    }

    private void pcodeByName(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String name = ctx.pathParam("name");
        int timeout = ctx.queryParamAsInt("timeout", 60);
        Function fn = functionService.requireFunctionByName(program, name);
        var pcode = functionService.getPcode(program, fn, timeout);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), pcode)
            .self("/functions/by-name/{}/pcode", name)
            .link("function", "/functions/by-name/{}", name)
            .build());
    }

    private Response functionResponse(GhidraContext ctx, FunctionDto fn, String address) {
        return Response.ok(ctx.ctx(), ctx.port(), fn)
            .self("/functions/{}", address)
            .link("program", "/program")
            .link("decompile", "/functions/{}/decompile", address)
            .link("disassembly", "/functions/{}/disassembly", address)
            .link("variables", "/functions/{}/variables", address)
            .link("cfg", "/functions/{}/cfg", address)
            .link("pcode", "/functions/{}/pcode", address)
            .link("xrefs_to", "/xrefs?to_addr={}", address)
            .link("xrefs_from", "/xrefs?from_addr={}", address)
            .link("by_name", "/functions/by-name/{}", fn.name());
    }

    private static class UpdateRequest {
        public String name;
        public String comment;
        public String signature;
    }

    private static class CreateRequest {
        public String address;
        public String name;
    }

    private static class UpdateVariableRequest {
        public String name;
        public String dataType;
        public String data_type;  // bridge sends snake_case
    }

    private static class BatchDecompileRequest {
        public List<String> targets;
        public List<String> functions;  // alias: some callers spell it this way
        public Integer timeout;
    }

    private static class PatchRequest {
        /** The assembly text, one instruction per line. */
        public String assembly;
        /** Default true: assemble and preview, write nothing. */
        public Boolean dryRun;
    }
}
