package eu.starsong.ghidra.service;

import eu.starsong.ghidra.dto.DisassemblyInstructionDto;
import eu.starsong.ghidra.dto.FunctionDto;
import eu.starsong.ghidra.dto.FunctionSummaryDto;
import eu.starsong.ghidra.server.GhydraServer.NotFoundException;
import eu.starsong.ghidra.util.GhidraSwing;
import eu.starsong.ghidra.util.GhidraUtil;
import eu.starsong.ghidra.util.DecompilerCache;
import eu.starsong.ghidra.util.PagedCollector;
import eu.starsong.ghidra.util.ProgramCache;
import eu.starsong.ghidra.util.TransactionHelper;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.block.SimpleBlockModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Queue;
import java.util.Set;
import java.util.LinkedHashSet;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.StreamSupport;

/**
 * Service for function-related operations.
 * Contains business logic extracted from FunctionEndpoints.
 */
public class FunctionService {

    /**
     * List all functions in the program.
     */
/**
     * List one page of functions matching a filter.
     *
     * <p>Every function is still walked to count the matches, but only the
     * functions on the page are turned into DTOs.
     */
    public PagedCollector.Page<FunctionSummaryDto> list(Program program, FunctionFilter filter,
                                                          int offset, int limit) {
        return list(program, filter, offset, limit, true);
    }

    /**
     * List one page, optionally without counting the matches.
     *
     * @param count false skips the walk that computes {@code meta.total}:
     *              the page is still exact, and the answer says the total was
     *              not computed instead of paying for a full scan the caller
     *              did not ask for ({@code ?count=false}).
     */
    public PagedCollector.Page<FunctionSummaryDto> list(Program program, FunctionFilter filter,
                                                          int offset, int limit, boolean count) {
        if (filter == null) {
            // The total has to be walked: Ghidra's own function counter does
            // not agree with what the iterator yields, and using it would
            // change the meta.total the client sees. The walk is cached per
            // program state, so only the first request pays for it.
            int total = count
                ? ProgramCache.shared().count(program, "functions",
                    () -> GhidraSwing.runRead(() -> countFunctions(program)))
                : 0;
            return GhidraSwing.runRead(() -> PagedCollector.collectPage(
                program.getFunctionManager().getFunctions(true), offset, limit,
                FunctionSummaryDto::from, total));
        }

        Predicate<Function> predicate = filter.toPredicate();
        // getFunctions(boolean) takes a direction flag and never yields external functions,
        // so is_external=true has to read the external iterator instead of filtering an
        // empty set.
        boolean wantExternal = Boolean.TRUE.equals(filter.isExternal);

        return GhidraSwing.runRead(() -> PagedCollector.collect(
            wantExternal
                ? program.getFunctionManager().getExternalFunctions()
                : program.getFunctionManager().getFunctions(true),
            predicate, offset, limit,
            FunctionSummaryDto::from));
    }

    /** Counts the functions the listing walks over. */
    private static int countFunctions(Program program) {
        int count = 0;
        for (var it = program.getFunctionManager().getFunctions(true); it.hasNext(); ) {
            it.next();
            count++;
        }
        return count;
    }

    /**
     * Get a function by its entry point address.
     */
    public Optional<FunctionDto> getByAddress(Program program, String addressStr) {
        return GhidraSwing.runRead(() -> {
            Function fn = findByAddress(program, addressStr);
            return Optional.ofNullable(fn).map(FunctionDto::from);
        });
    }

    /**
     * Get the raw Ghidra Function by address.
     */
    public Function findByAddress(Program program, String addressStr) {
        Address address = GhidraUtil.resolveAddress(program, addressStr);
        if (address == null) {
            return null;
        }
        return program.getFunctionManager().getFunctionAt(address);
    }

    /**
     * Get a function by its entry point address, throwing if not found.
     */
    public FunctionDto requireByAddress(Program program, String addressStr) {
        return getByAddress(program, addressStr)
            .orElseThrow(() -> new NotFoundException("Function not found at address: " + addressStr, "FUNCTION_NOT_FOUND"));
    }

    /**
     * Get the raw Ghidra Function by address, throwing if not found.
     */
    public Function requireFunctionByAddress(Program program, String addressStr) {
        Function fn = findByAddress(program, addressStr);
        if (fn == null) {
            throw new NotFoundException("Function not found at address: " + addressStr, "FUNCTION_NOT_FOUND");
        }
        return fn;
    }

    /**
     * Get a function by its name.
     */
    public Optional<FunctionDto> getByName(Program program, String name) {
        return GhidraSwing.runRead(() -> {
            Function fn = findByName(program, name);
            return Optional.ofNullable(fn).map(FunctionDto::from);
        });
    }

    /**
     * Get the raw Ghidra Function by name.
     */
    public Function findByName(Program program, String name) {
        return GhidraSwing.runRead(() -> GhidraUtil.findFunctionByName(program, name));
    }

    /**
     * Get a function by name, throwing if not found.
     */
    public FunctionDto requireByName(Program program, String name) {
        return getByName(program, name)
            .orElseThrow(() -> new NotFoundException("Function not found by name: " + name
                + " (a bare name matches the global namespace only; use the fully-qualified name, e.g. NS::"
                + name + ", or filter with name_contains)", "FUNCTION_NOT_FOUND"));
    }

    /**
     * Get the raw Ghidra Function by name, throwing if not found.
     */
    public Function requireFunctionByName(Program program, String name) {
        Function fn = findByName(program, name);
        if (fn == null) {
            throw new NotFoundException("Function not found by name: " + name
                + " (a bare name matches the global namespace only; use the fully-qualified name, e.g. NS::"
                + name + ", or filter with name_contains)", "FUNCTION_NOT_FOUND");
        }
        return fn;
    }

    /**
     * Rename a function.
     */
    public FunctionDto rename(Program program, String addressStr, String newName) throws Exception {
        Function fn = requireFunctionByAddress(program, addressStr);

        TransactionHelper.executeInTransaction(program, "Rename Function", () -> {
            GhidraUtil.applyQualifiedName(program, fn.getSymbol(), newName, SourceType.USER_DEFINED);
            return null;
        });

        return GhidraSwing.runRead(() -> {
            return FunctionDto.from(fn);
        });
    }

    /**
     * Set a function's comment.
     */
    public FunctionDto setComment(Program program, String addressStr, String comment) throws Exception {
        Function fn = requireFunctionByAddress(program, addressStr);

        TransactionHelper.executeInTransaction(program, "Set Function Comment", () -> {
            fn.setComment(comment);
            return null;
        });

        return GhidraSwing.runRead(() -> {
            return FunctionDto.from(fn);
        });
    }

    /**
     * Delete a function.
     */
    public void delete(Program program, String addressStr) throws Exception {
        Function fn = requireFunctionByAddress(program, addressStr);

        TransactionHelper.executeInTransaction(program, "Delete Function", () -> {
            program.getFunctionManager().removeFunction(fn.getEntryPoint());
            return null;
        });
    }

    /**
     * Create a function at an address.
     */
    public FunctionDto create(Program program, String addressStr, String name) throws Exception {
        Address address = GhidraUtil.resolveAddress(program, addressStr);
        if (address == null) {
            throw new IllegalArgumentException("Invalid address: " + addressStr);
        }

        Function existingFn = program.getFunctionManager().getFunctionAt(address);
        if (existingFn != null) {
            throw new IllegalArgumentException("Function already exists at address: " + addressStr);
        }

        Function fn = TransactionHelper.executeInTransaction(program, "Create Function", () -> {
            return program.getFunctionManager().createFunction(
                name,
                address,
                null,
                SourceType.USER_DEFINED
            );
        });

        return GhidraSwing.runRead(() -> {
            return FunctionDto.from(fn);
        });
    }

    /**
     * Find the function containing a given address.
     */
    public Function findContaining(Program program, String addressStr) {
        Address addr = GhidraUtil.resolveAddress(program, addressStr);
        if (addr == null) return null;
        return program.getFunctionManager().getFunctionContaining(addr);
    }

    public FunctionDto requireContaining(Program program, String addressStr) {
        Function fn = findContaining(program, addressStr);
        if (fn == null) {
            throw new NotFoundException("No function contains address: " + addressStr, "FUNCTION_NOT_FOUND");
        }
        return GhidraSwing.runRead(() -> {
            return FunctionDto.from(fn);
        });
    }

    /**
     * Find the next function after the given address (by memory order).
     */
    public Function findNext(Program program, String addressStr) {
        Address addr = GhidraUtil.resolveAddress(program, addressStr);
        if (addr == null) return null;
        return GhidraSwing.runRead(() -> {
            Function current = program.getFunctionManager().getFunctionContaining(addr);
            Address searchFrom = current != null ? current.getBody().getMaxAddress().next() : addr.next();
            if (searchFrom == null) return null;
            FunctionIterator it = program.getFunctionManager().getFunctions(searchFrom, true);
            return it.hasNext() ? it.next() : null;
        });
    }

    /**
     * Find the previous function before the given address (by memory order).
     */
    public Function findPrev(Program program, String addressStr) {
        Address addr = GhidraUtil.resolveAddress(program, addressStr);
        if (addr == null) return null;
        return GhidraSwing.runRead(() -> {
            Function current = program.getFunctionManager().getFunctionContaining(addr);
            Address searchFrom = current != null ? current.getEntryPoint().previous() : addr.previous();
            if (searchFrom == null) return null;
            FunctionIterator it = program.getFunctionManager().getFunctions(searchFrom, false);
            return it.hasNext() ? it.next() : null;
        });
    }

    /**
     * Set the function's signature using Ghidra's signature parser.
     */
    public FunctionDto setSignature(Program program, String addressStr, String signature) throws Exception {
        Function fn = requireFunctionByAddress(program, addressStr);
        boolean ok = TransactionHelper.executeInTransaction(program, "Set Function Signature", () ->
            GhidraUtil.setFunctionSignature(fn, signature));
        if (!ok) {
            throw new IllegalArgumentException("Failed to set signature: " + signature);
        }
        return GhidraSwing.runRead(() -> {
            return FunctionDto.from(fn);
        });
    }

    /**
     * Disassemble a function body.
     */
    public List<DisassemblyInstructionDto> disassemble(Program program, Function function) {
        return GhidraSwing.runRead(() -> {
            List<DisassemblyInstructionDto> results = new ArrayList<>();
            Listing listing = program.getListing();
            // Walk the function body, not "everything from the entry point up to the body's
            // last address": a body can be several disjoint chunks, and the instructions in
            // the gaps belong to other functions.
            for (Instruction i : listing.getInstructions(function.getBody(), true)) {
                results.add(DisassemblyInstructionDto.from(i, program));
            }
            return results;
        });
    }

    /**
     * Disassemble one page of a function body.
     *
     * <p>Only the instructions that land on the page are turned into DTOs. The
     * rest of the function is walked to count it, which is what the pagination
     * metadata reports, but building a DTO for every instruction of a large
     * function and discarding all but the page was the expensive part.
     */
    public PagedCollector.Page<DisassemblyInstructionDto> disassemblePage(
            Program program, Function function, int offset, int limit) {
        return GhidraSwing.runRead(() -> {
            List<DisassemblyInstructionDto> results = new ArrayList<>();
            Listing listing = program.getListing();

            int startIndex = Math.max(0, offset);
            long limitEnd = (long) startIndex + Math.max(0, limit);
            int index = 0;
            // The body, not the address range: a body can be several disjoint chunks, and
            // the instructions in the gaps belong to other functions.
            for (Instruction i : listing.getInstructions(function.getBody(), true)) {
                if (index >= startIndex && index < limitEnd) {
                    results.add(DisassemblyInstructionDto.from(i, program));
                }
                index++;
            }
            return new PagedCollector.Page<>(results, index);
        });
    }

    /**
     * Update a local variable (rename and/or retype) in a function.
     */
    public boolean updateLocalVariable(Program program, Function function, String variableName,
                                       String newName, String newDataTypeName) throws Exception {
        if (newName != null && newName.contains("::")) {
            throw new IllegalArgumentException(
                "Local variable names cannot contain '::' (local variables are not namespaced)");
        }
        DecompileResults decompResults =
            DecompilerCache.shared().getDecompileResults(program, function, 60);
        if (decompResults == null || !decompResults.decompileCompleted()) {
            throw new IllegalStateException("Decompilation failed for " + function.getName());
        }
        HighFunction highFunc = decompResults.getHighFunction();
        if (highFunc == null) {
            throw new IllegalStateException("No high function available");
        }

        ghidra.program.model.data.DataType resolvedType = null;
        if (newDataTypeName != null && !newDataTypeName.isEmpty()) {
            resolvedType = GhidraUtil.resolveDataType(program, newDataTypeName);
            if (resolvedType == null) {
                throw new IllegalArgumentException("Unknown data type: " + newDataTypeName);
            }
        }
        final ghidra.program.model.data.DataType finalType = resolvedType;

        return TransactionHelper.executeInTransaction(program,
            "Update variable " + variableName + " in " + function.getName(), () -> {
                // The listing merges what the database holds with what the
                // decompiler knows, and the lookup has to answer for both:
                // a local that is already in the database is renamed there,
                // and only what the decompiler knows is renamed through it.
                Variable stored = findStoredLocal(function, variableName);
                if (stored != null) {
                    stored.setName(newName, SourceType.USER_DEFINED);
                    if (finalType != null) {
                        stored.setDataType(finalType, SourceType.USER_DEFINED);
                    }
                    return true;
                }
                // A local that has already been renamed is a unique symbol,
                // and a unique symbol lives in the global map - not in the
                // local one. So a rename that already happened has to be
                // found there too, or the same variable cannot be renamed
                // twice.
                //
                // What the decompiler invents for a register it did not map
                // ("puVar13") is not a variable: there is nothing behind it
                // to rename, and the name it carries is re-numbered on the
                // next decompile. It is refused here, and the listing says
                // which names came from the decompiler.
                HighSymbol found = findUniqueSymbol(highFunc, function, variableName);
                if (found == null) {
                    return false;
                }
                HighFunctionDBUtil.updateDBVariable(found, newName, finalType, SourceType.USER_DEFINED);
                return true;
            });
    }

    /** The symbol of the given name, among the ones of a map. */
    private static HighSymbol findSymbol(Iterator<HighSymbol> symbols, String name) {
        for (Iterator<HighSymbol> it = symbols; it.hasNext(); ) {
            HighSymbol sym = it.next();
            if (name.equals(sym.getName())) {
                return sym;
            }
        }
        return null;
    }

    /** The local of the given name that the database holds. */
    private static Variable findStoredLocal(Function function, String name) {
        for (Variable candidate : function.getAllVariables()) {
            if (candidate instanceof Parameter) {
                continue;
            }
            if (name.equals(candidate.getName())) {
                return candidate;
            }
        }
        return null;
    }

    /**
     * A local that was renamed is a unique symbol of the function's own
     * namespace. It sits in the global map of the high function, because
     * that is where a unique symbol goes - so it is only accepted when it
     * belongs to this function and not to the program.
     */
    private static HighSymbol findUniqueSymbol(HighFunction highFunc, Function function, String name) {
        HighSymbol found = findSymbol(highFunc.getGlobalSymbolMap().getSymbols(), name);
        if (found == null) {
            return null;
        }
        Symbol symbol = found.getSymbol();
        if (symbol == null || symbol.getSymbolType() != SymbolType.LOCAL_VAR) {
            return null;
        }
        Namespace parent = symbol.getParentNamespace();
        return parent != null && parent.equals(function) ? found : null;
    }

    // -------------------------------------------------------------------------
    // CFG and Pcode
    // -------------------------------------------------------------------------

    /**
     * Get the control flow graph (basic blocks and edges) for a function.
     */
    public Map<String, Object> getCfg(Program program, Function function) {
        Address entry = function.getEntryPoint();
        // The graph only changes when the program does, so it is cached: walking
        // the blocks of a function and their edges is the whole cost here
        // (24 ms for a function with 1079 blocks).
        ProgramCache.Cfg cfg = ProgramCache.shared().getCfg(program, entry);
        if (cfg == null) {
            cfg = GhidraSwing.runRead(() -> buildCfg(program, function));
            ProgramCache.shared().putCfg(program, entry, cfg);
        }

        final ProgramCache.Cfg cached = cfg;
        return GhidraSwing.runRead(() -> {
            Map<String, Object> result = new java.util.HashMap<>();
            result.put("function", function.getName(true));
            result.put("address", entry.toString());
            result.put("blocks", cached.blocks());
            result.put("edges", cached.edges());
            result.put("blockCount", cached.blocks().size());
            result.put("edgeCount", cached.edges().size());
            return result;
        });
    }

    /** Walks the basic blocks of a function and the flow between them. */
    private ProgramCache.Cfg buildCfg(Program program, Function function) throws Exception {
        List<Map<String, Object>> blocks = new ArrayList<>();
        List<Map<String, Object>> edges = new ArrayList<>();

        SimpleBlockModel blockModel = new SimpleBlockModel(program, true);
        CodeBlock funcBlock = blockModel.getFirstCodeBlockContaining(
            function.getEntryPoint(), new ConsoleTaskMonitor());

        if (funcBlock != null) {
            // Collect all blocks belonging to this function
            java.util.Set<CodeBlock> visited = new java.util.LinkedHashSet<>();
            java.util.Queue<CodeBlock> queue = new java.util.LinkedList<>();
            queue.add(funcBlock);

            while (!queue.isEmpty()) {
                CodeBlock block = queue.poll();
                if (!visited.add(block)) continue;

                Map<String, Object> blockInfo = new java.util.HashMap<>();
                blockInfo.put("start", block.getFirstStartAddress().toString());
                blockInfo.put("end", block.getMaxAddress().toString());
                blockInfo.put("size", block.getMaxAddress().subtract(block.getFirstStartAddress()) + 1);
                blocks.add(blockInfo);

                // Follow destinations
                CodeBlockReferenceIterator destIter = block.getDestinations(new ConsoleTaskMonitor());
                while (destIter.hasNext()) {
                    CodeBlockReference ref = destIter.next();
                    CodeBlock destBlock = ref.getDestinationBlock();
                    if (destBlock != null) {
                        Map<String, Object> edge = new java.util.HashMap<>();
                        edge.put("from", block.getFirstStartAddress().toString());
                        edge.put("to", destBlock.getFirstStartAddress().toString());
                        edge.put("type", ref.getFlowType().toString());
                        edges.add(edge);
                        queue.add(destBlock);
                    }
                }
            }
        }

        return new ProgramCache.Cfg(blocks, edges);
    }

    /**
     * Get pcode operations for a function via decompiler.
     */
    public Map<String, Object> getPcode(Program program, Function function, int timeout) {
        // Reuse the shared decompiler: opening the program in a fresh
        // DecompInterface costs more than the decompile itself, and the cache
        // also serves a repeat request for the same function without work.
        DecompileResults results = DecompilerCache.shared().getDecompileResults(program, function, timeout);

        if (results == null || !results.decompileCompleted()) {
            throw new IllegalStateException("Decompilation failed for pcode extraction");
        }

        HighFunction highFunc = results.getHighFunction();
        if (highFunc == null) {
            throw new IllegalStateException("No high function available for pcode extraction");
        }

        Map<String, Object> result = new java.util.HashMap<>();
        result.put("function", function.getName(true));
        result.put("address", function.getEntryPoint().toString());

        List<Map<String, Object>> operations = new ArrayList<>();
        var opIter = highFunc.getPcodeOps();
        while (opIter.hasNext()) {
            PcodeOp op = opIter.next();
            Map<String, Object> opInfo = new java.util.HashMap<>();
            opInfo.put("address", op.getSeqnum().getTarget().toString());
            opInfo.put("opcode", op.getOpcode());

            String output = "";
            if (op.getOutput() != null) {
                output = op.getOutput().toString();
            }
            opInfo.put("output", output);

            List<String> inputs = new ArrayList<>();
            for (int i = 0; i < op.getNumInputs(); i++) {
                inputs.add(op.getInput(i).toString());
            }
            opInfo.put("inputs", inputs);

            operations.add(opInfo);
        }

        result.put("operations", operations);
        result.put("opCount", operations.size());
        return result;
    }

    // -------------------------------------------------------------------------
    // Filter class
    // -------------------------------------------------------------------------

    /**
     * Filter for function listing.
     */
    public static class FunctionFilter {
        private String nameEquals;
        private String nameContains;
        private String nameMatchesRegex;
        private Boolean isExternal;
        private Boolean isThunk;
        private Long addrMin;
        private Long addrMax;

        public FunctionFilter nameEquals(String name) {
            this.nameEquals = name;
            return this;
        }

        public FunctionFilter nameContains(String substring) {
            this.nameContains = substring;
            return this;
        }

        public FunctionFilter nameMatchesRegex(String regex) {
            this.nameMatchesRegex = regex;
            return this;
        }

        public FunctionFilter isExternal(Boolean external) {
            this.isExternal = external;
            return this;
        }

        public FunctionFilter isThunk(Boolean thunk) {
            this.isThunk = thunk;
            return this;
        }

        /**
         * Create a filter from query parameters.
         */
        public static FunctionFilter fromQueryParams(
                String name,
                String nameContains,
                String nameMatchesRegex,
                String isExternal,
                String isThunk,
                String addrMin,
                String addrMax) {

            FunctionFilter filter = new FunctionFilter();

            if (name != null && !name.isEmpty()) {
                filter.nameEquals(name);
            }
            if (nameContains != null && !nameContains.isEmpty()) {
                filter.nameContains(nameContains);
            }
            if (nameMatchesRegex != null && !nameMatchesRegex.isEmpty()) {
                filter.nameMatchesRegex(nameMatchesRegex);
            }
            if (isExternal != null && !isExternal.isEmpty()) {
                filter.isExternal(Boolean.parseBoolean(isExternal));
            }
            if (isThunk != null && !isThunk.isEmpty()) {
                filter.isThunk(Boolean.parseBoolean(isThunk));
            }
            if (addrMin != null && !addrMin.isEmpty()) {
                filter.addrMin = parseHexAddress(addrMin, "addr_min");
            }
            if (addrMax != null && !addrMax.isEmpty()) {
                filter.addrMax = parseHexAddress(addrMax, "addr_max");
            }

            return filter;
        }

        private static long parseHexAddress(String value, String paramName) {
            String hex = value.startsWith("0x") || value.startsWith("0X") ? value.substring(2) : value;
            try {
                return Long.parseUnsignedLong(hex, 16);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid " + paramName + ": " + value);
            }
        }

        Predicate<Function> toPredicate() {
            List<Predicate<Function>> predicates = new ArrayList<>();

            if (nameEquals != null) {
                predicates.add(fn -> fn.getName(true).equals(nameEquals));
            }
            if (nameContains != null) {
                String lower = nameContains.toLowerCase();
                predicates.add(fn -> fn.getName(true).toLowerCase().contains(lower));
            }
            if (nameMatchesRegex != null) {
                Pattern pattern = Pattern.compile(nameMatchesRegex);
                predicates.add(fn -> pattern.matcher(fn.getName(true)).matches());
            }
            if (isExternal != null) {
                predicates.add(fn -> fn.isExternal() == isExternal);
            }
            if (isThunk != null) {
                predicates.add(fn -> fn.isThunk() == isThunk);
            }
            if (addrMin != null) {
                predicates.add(fn -> Long.compareUnsigned(fn.getEntryPoint().getOffset(), addrMin) >= 0);
            }
            if (addrMax != null) {
                predicates.add(fn -> Long.compareUnsigned(fn.getEntryPoint().getOffset(), addrMax) <= 0);
            }

            return predicates.stream().reduce(fn -> true, Predicate::and);
        }
    }
}
