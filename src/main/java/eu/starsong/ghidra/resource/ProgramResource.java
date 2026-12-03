package eu.starsong.ghidra.resource;

import eu.starsong.ghidra.hateoas.Links;
import eu.starsong.ghidra.hateoas.Paginator;
import eu.starsong.ghidra.hateoas.Response;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.GhydraServer.ConflictException;
import eu.starsong.ghidra.server.GhydraServer.NotFoundException;
import eu.starsong.ghidra.server.ManagedProgramGuard;
import eu.starsong.ghidra.server.Resource;
import eu.starsong.ghidra.service.MemoryService;
import eu.starsong.ghidra.service.SaveService;
import eu.starsong.ghidra.util.GhidraSwing;
import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import io.javalin.Javalin;
import io.javalin.http.Context;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

/**
 * REST resource for /program and /programs endpoints.
 */
public class ProgramResource implements Resource {

    private static final String PROGRAMS_PREFIX = "/programs/";

    private final MemoryService memoryService = new MemoryService();
    private final SaveService saveService = new SaveService();

    @Override
    public void register(Javalin app, Function<Context, GhidraContext> contextFactory) {
        app.get("/program", ctx -> getCurrentProgram(contextFactory.apply(ctx)));
        app.get("/programs", ctx -> listPrograms(contextFactory.apply(ctx)));
        // Registration order matters: Javalin matches in order, so /programs/current has to
        // win over the /programs/* wildcard that carries ids containing "/".
        app.get("/programs/current", ctx -> getCurrentProgram(contextFactory.apply(ctx)));
        app.get("/programs/*", ctx -> getProgramById(contextFactory.apply(ctx)));
        app.delete("/programs/*", ctx -> closeProgramById(contextFactory.apply(ctx)));
        app.patch("/programs/current/memory/{address}", ctx -> writeMemory(contextFactory.apply(ctx)));
        // Persist analysis. ?all=true saves every open program with unsaved changes.
        app.post("/program/save", ctx -> saveProgram(contextFactory.apply(ctx)));
        app.post("/programs/save", ctx -> saveProgram(contextFactory.apply(ctx)));
        // Undo/redo of the analysis database, so an agent can revert a whole session.
        app.get("/program/undo-state", ctx -> undoState(contextFactory.apply(ctx)));
        app.post("/program/undo", ctx -> undo(contextFactory.apply(ctx)));
        app.post("/program/redo", ctx -> redo(contextFactory.apply(ctx)));
    }

    private void saveProgram(GhidraContext ctx) {
        boolean all = "true".equalsIgnoreCase(ctx.queryParam("all"));
        if ("true".equalsIgnoreCase(ctx.queryParam("workspace_only")) && ctx.isHeadless()
                && !ctx.hasRepositorySelection()) {
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), Map.of(
                "saved", false, "analyzer_owned", true)).self("/program/save").build());
            return;
        }
        try {
            Object result = all
                ? saveService.saveAllChanged(ctx.tool(), ctx.program())
                : saveService.save(ctx.requireProgram());
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
                .self("/program/save")
                .link("program", "/program")
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to save program: " + e.getMessage(), e);
        }
    }

    private void writeMemory(GhidraContext ctx) {
        var program = ctx.requireProgram();
        String address = ctx.pathParam("address");
        MemoryWriteRequest req = ctx.bodyAsClass(MemoryWriteRequest.class);
        try {
            int written = memoryService.writeBytes(program, address, req.bytes);
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), Map.of(
                    "address", address,
                    "bytesWritten", written))
                .self("/programs/current/memory/{}", address)
                .link("memory", "/memory/{}", address)
                .build());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Failed to write memory: " + e.getMessage(), e);
        }
    }

    private static class MemoryWriteRequest {
        public String bytes;
        public String format; // unused in simple hex-only handler
    }

    /**
     * GET /program or /programs/current - Get current program info
     */
    private void getCurrentProgram(GhidraContext ctx) {
        Program program = ctx.requireProgram();

        Map<String, Object> data = programSnapshot(program);

        // A headless instance has no window: the endpoints that read the
        // cursor answer 503, and a client has to be able to tell that from a
        // fault. The flag is what says it.
        data.put("headless", ctx.isHeadless());

        ctx.json(Response.ok(ctx.ctx(), ctx.port(), data)
            .self("/program")
            .link("functions", "/functions")
            .link("symbols", "/symbols")
            .link("data", "/data")
            .link("strings", "/strings")
            .link("segments", "/segments")
            .link("memory", "/memory")
            .link("xrefs", "/xrefs")
            .link("analysis", "/analysis/status")
            .link("programs", "/programs")
            .link("undo-state", "/program/undo-state")
            .build());
    }

    /**
     * Full snapshot of an open program.
     *
     * <p>Assembling it touches many DB facets (language, compiler, address factory,
     * function manager, symbol table, memory blocks), so the whole build runs on the EDT
     * and the compound read cannot interleave with UI activity.
     */
    private Map<String, Object> programSnapshot(Program program) {
        // TODO: extract this into ProgramInfoDto once the dual field names
        // (language/languageId, compiler/compilerSpecId) are decided — pick one
        // set and drop the other, then the flat map goes away.
        return GhidraSwing.runRead(() -> {
            // programId uses main's "project:/path" shape so the bridge can split it.
            String projectName = program.getDomainFile().getProjectLocator() != null
                ? program.getDomainFile().getProjectLocator().getName() : "";
            String programId = projectName + ":" + program.getDomainFile().getPathname();

            Map<String, Object> d = new LinkedHashMap<>();
            d.put("name", program.getName());
            d.put("programId", programId);
            d.put("path", program.getExecutablePath());
            d.put("language", program.getLanguageID().getIdAsString());
            d.put("languageId", program.getLanguageID().getIdAsString());
            d.put("compiler", program.getCompilerSpec().getCompilerSpecID().getIdAsString());
            d.put("compilerSpecId", program.getCompilerSpec().getCompilerSpecID().getIdAsString());
            d.put("processor", program.getLanguage().getProcessor().toString());
            d.put("addressSize", program.getAddressFactory().getDefaultAddressSpace().getSize());
            d.put("minAddress", program.getMinAddress().toString());
            d.put("maxAddress", program.getMaxAddress().toString());
            d.put("imageBase", program.getImageBase().toString());
            d.put("creationDate", program.getCreationDate().toString());
            // The md5 of the file the program was imported from. It is the one
            // fact that says "this is the same binary" across instances, rebuild
            // directories and a twin's provenance; it costs nothing to expose
            // and cannot be recomputed from the analysis.
            String md5 = program.getExecutableMD5();
            if (md5 != null && !md5.isBlank()) {
                d.put("executableMd5", md5);
                d.put("md5", md5);
            }

            Map<String, Object> stats = new LinkedHashMap<>();
            stats.put("functionCount", program.getFunctionManager().getFunctionCount());
            stats.put("symbolCount", program.getSymbolTable().getNumSymbols());
            stats.put("memoryBlockCount", program.getMemory().getBlocks().length);
            d.put("statistics", stats);
            return d;
        });
    }

    /**
     * GET /programs - List the programs in the project, with filters and pagination.
     *
     * <p>Each entry carries the {@code programId} that {@code GET /programs/{id}} and
     * {@code DELETE /programs/{id}} accept, plus whether the program is currently open.
     */
    private void listPrograms(GhidraContext ctx) {
        var pagination = ctx.pagination();
        String projectFilter = ctx.queryParam("project");
        String nameFilter = ctx.queryParam("name_contains");

        List<Map<String, Object>> programs = new ArrayList<>();
        Project project = ctx.project();
        if (project != null) {
            collectPrograms(project.getProjectData().getRootFolder(), programs, "", ctx);
        }

        // The filters are applied before the page is cut, so a filtered listing answers
        // with the matches themselves instead of an empty page. `project` is an exact
        // project name (the parameter is not called project_contains); `name_contains`
        // stays a case-insensitive substring.
        String wantedProject = projectFilter != null ? projectFilter.trim() : null;
        String nameNeedle = nameFilter != null ? nameFilter.toLowerCase(Locale.ROOT) : null;
        List<Map<String, Object>> filtered = new ArrayList<>();
        for (Map<String, Object> info : programs) {
            if (wantedProject != null && !wantedProject.isEmpty()
                    && !wantedProject.equals(String.valueOf(info.get("project")))) {
                continue;
            }
            if (nameNeedle != null && !nameNeedle.isEmpty()
                    && !String.valueOf(info.get("name")).toLowerCase(Locale.ROOT)
                        .contains(nameNeedle)) {
                continue;
            }
            filtered.add(info);
        }

        var result = Paginator.paginate(filtered, pagination,
                Paginator.withFilters("/programs", "project", projectFilter, "name_contains", nameFilter))
            .withItemLinks(info -> Links.builder()
                .self("/programs/{}", info.get("programId"))
                .build());

        ctx.json(result.toResponse(ctx.ctx(), ctx.port())
            .link("current", "/programs/current")
            .link("root", "/")
            .build());
    }

    private void collectPrograms(DomainFolder folder, List<Map<String, Object>> programs,
                                 String path, GhidraContext ctx) {
        for (DomainFile file : folder.getFiles()) {
            if (file.getContentType().equals("Program")) {
                Map<String, Object> info = new LinkedHashMap<>();
                info.put("name", file.getName());
                info.put("path", path + "/" + file.getName());
                info.put("contentType", file.getContentType());
                info.put("version", file.getVersion());
                info.put("readOnly", file.isReadOnly());
                info.put("project", file.getProjectLocator() != null
                    ? file.getProjectLocator().getName() : "");
                info.put("programId", programIdOf(file));
                info.put("isOpen", isOpen(ctx, file));
                programs.add(info);
            }
        }

        for (DomainFolder subfolder : folder.getFolders()) {
            collectPrograms(subfolder, programs, path + "/" + subfolder.getName(), ctx);
        }
    }

    /**
     * GET /programs/{id} - Program by id, where id is "current", a programId
     * ("project:/path/file"), a project path, or a unique file name.
     *
     * <p>An open program answers with the full snapshot; a program that is only in the
     * project answers with its file entry (there is no Program object to inspect).
     */
    private void getProgramById(GhidraContext ctx) {
        String id = programIdFromPath(ctx);
        if ("current".equals(id)) {
            getCurrentProgram(ctx);
            return;
        }

        Program open = findOpenProgram(ctx, id);
        if (open != null) {
            ctx.json(Response.ok(ctx.ctx(), ctx.port(), programSnapshot(open))
                .self("/programs/{}", id)
                .link("programs", "/programs")
                .linkWithMethod("close", "/programs/{}", "DELETE", id)
                .build());
            return;
        }

        Map<String, Object> info = findProgramInfo(ctx, id);
        if (info == null) {
            throw new NotFoundException("Program not found: " + id, "PROGRAM_NOT_FOUND");
        }
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), info)
            .self("/programs/{}", id)
            .link("programs", "/programs")
            .build());
    }

    /**
     * DELETE /programs/{id} - Close an open program.
     *
     * <p>Answers 409 when the program has unsaved changes unless {@code ?force=true}:
     * closing a program with unsaved work would discard it silently.
     */
    private void closeProgramById(GhidraContext ctx) {
        String id = programIdFromPath(ctx);
        boolean force = "true".equalsIgnoreCase(ctx.queryParam("force"));

        ProgramManager pm = programManager(ctx);
        if (pm == null) {
            throw new IllegalStateException("ProgramManager service not available");
        }

        Program target = "current".equals(id) ? ctx.program() : findOpenProgram(ctx, id);
        if (target == null) {
            throw new NotFoundException("No open program matches id: " + id, "PROGRAM_NOT_OPEN");
        }

        // Capture what the response needs before closing: the Program object is unusable
        // afterwards.
        final Program toClose = target;
        final String closedId = programIdOf(toClose);
        final String closedName = toClose.getName();

        boolean closed = GhidraSwing.runOnEdt(() -> {
            // closeProgram(program, false) opens the modal "Save Program?" dialog when the
            // program has unsaved changes, so the request would wait for a human instead of
            // answering the promised 409. Refuse before the GUI operation is invoked.
            if (!force && toClose.isChanged()) {
                return false;
            }
            return pm.closeProgram(toClose, force);
        });
        if (!closed) {
            throw new ConflictException(
                "Program has unsaved changes; save it first or retry with ?force=true",
                "PROGRAM_HAS_UNSAVED_CHANGES");
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("closed", true);
        result.put("programId", closedId);
        result.put("name", closedName);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/programs/{}", id)
            .link("programs", "/programs")
            .build());
    }

    /**
     * GET /program/undo-state - What can be undone/redone, with the transaction names.
     *
     * <p>Ghidra exposes no named-checkpoint API in 11.x/12.x; the undo stack entries are
     * the transaction names our own services write ("Rename Function", "Create Struct X"),
     * which makes them a usable checkpoint list.
     */
    private void undoState(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        Map<String, Object> state = GhidraSwing.runRead(() -> {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("canUndo", program.canUndo());
            d.put("canRedo", program.canRedo());
            d.put("undoName", program.getUndoName());
            d.put("redoName", program.getRedoName());
            d.put("undoStack", program.getAllUndoNames());
            d.put("redoStack", program.getAllRedoNames());
            return d;
        });
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), state)
            .self("/program/undo-state")
            .link("program", "/program")
            .linkWithMethod("undo", "/program/undo", "POST")
            .linkWithMethod("redo", "/program/redo", "POST")
            .build());
    }

    /** POST /program/undo - Undo up to ?steps= transactions (default 1). */
    private void undo(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        int steps = Math.max(1, ctx.queryParamAsInt("steps", 1));
        Map<String, Object> result = applyUndoRedo(program, steps, true);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/program/undo")
            .link("undo-state", "/program/undo-state")
            .build());
    }

    /** POST /program/redo - Redo up to ?steps= transactions (default 1). */
    private void redo(GhidraContext ctx) {
        Program program = ctx.requireProgram();
        int steps = Math.max(1, ctx.queryParamAsInt("steps", 1));
        Map<String, Object> result = applyUndoRedo(program, steps, false);
        ctx.json(Response.ok(ctx.ctx(), ctx.port(), result)
            .self("/program/redo")
            .link("undo-state", "/program/undo-state")
            .build());
    }

    private Map<String, Object> applyUndoRedo(Program program, int steps, boolean undoDirection) {
        return GhidraSwing.runOnEdt(() -> {
            List<String> applied = new ArrayList<>();
            for (int i = 0; i < steps; i++) {
                if (undoDirection ? !program.canUndo() : !program.canRedo()) {
                    break;
                }
                // Undo and redo mutate the database without a transaction of their own, so the
                // guard every write goes through (TransactionHelper) never runs for them: a
                // repository program's read-only view, ownership and modal-dialog rules are
                // enforced here, at the mutation's dispatch point, and outside the try below so
                // the guard's own 403/409 reaches its mapper.
                ManagedProgramGuard.validateMutation(program);
                try {
                    applied.add(undoDirection ? program.getUndoName() : program.getRedoName());
                    if (undoDirection) {
                        program.undo();
                    } else {
                        program.redo();
                    }
                } catch (Exception e) {
                    throw new RuntimeException(
                        (undoDirection ? "Undo" : "Redo") + " failed after " + applied.size() + " step(s)", e);
                }
            }
            Map<String, Object> d = new LinkedHashMap<>();
            d.put(undoDirection ? "undone" : "redone", applied);
            d.put("canUndo", program.canUndo());
            d.put("canRedo", program.canRedo());
            return d;
        });
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Extract the program id from a /programs/* path. The raw path may still be
     * percent-encoded (a client that quotes the id), so it is decoded when needed; the
     * wildcard keeps ids containing "/" addressable.
     */
    private String programIdFromPath(GhidraContext ctx) {
        String path = ctx.path();
        if (path == null || path.length() <= PROGRAMS_PREFIX.length()) {
            throw new IllegalArgumentException("A program id is required: /programs/{id}");
        }
        String raw = path.substring(PROGRAMS_PREFIX.length());
        if (raw.indexOf('%') >= 0) {
            raw = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        }
        return raw;
    }

    private ProgramManager programManager(GhidraContext ctx) {
        return ctx.tool() != null ? ctx.tool().getService(ProgramManager.class) : null;
    }

    /** The "project:/path" id shape the API publishes for a program. */
    private String programIdOf(Program program) {
        return programIdOf(program.getDomainFile());
    }

    private String programIdOf(DomainFile file) {
        String projectName = file.getProjectLocator() != null ? file.getProjectLocator().getName() : "";
        return projectName + ":" + file.getPathname();
    }

    private Program findOpenProgram(GhidraContext ctx, String id) {
        ProgramManager pm = programManager(ctx);
        if (pm == null) {
            // A headless instance has no ProgramManager service by design; the active program
            // is the one that is open, so it stays addressable by its id.
            Program active = ctx.program();
            return (active != null && id.equals(programIdOf(active))) ? active : null;
        }
        for (Program p : pm.getAllOpenPrograms()) {
            if (id.equals(programIdOf(p))) {
                return p;
            }
        }
        return null;
    }

    private Map<String, Object> findProgramInfo(GhidraContext ctx, String id) {
        Project project = ctx.project();
        if (project == null) {
            return null;
        }
        List<Map<String, Object>> all = new ArrayList<>();
        collectPrograms(project.getProjectData().getRootFolder(), all, "", ctx);
        for (Map<String, Object> info : all) {
            if (id.equals(info.get("programId")) || id.equals(info.get("path")) || id.equals(info.get("name"))) {
                return info;
            }
        }
        return null;
    }

    private boolean isOpen(GhidraContext ctx, DomainFile file) {
        ProgramManager pm = programManager(ctx);
        if (pm == null) {
            // Headless: no ProgramManager service, and the active program is the open one.
            Program active = ctx.program();
            return active != null && file.equals(active.getDomainFile());
        }
        for (Program p : pm.getAllOpenPrograms()) {
            if (file.equals(p.getDomainFile())) {
                return true;
            }
        }
        return false;
    }
}
