package eu.starsong.ghidra.service;

import eu.starsong.ghidra.util.GhidraSwing;
import eu.starsong.ghidra.util.GhidraUtil;
import eu.starsong.ghidra.util.TransactionHelper;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.assembler.AssemblySemanticException;
import ghidra.app.plugin.assembler.AssemblySyntaxException;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

import java.util.ArrayList;
import java.util.List;

/**
 * Assemble instructions at an address and optionally write them into the program.
 *
 * <p>This is the "recomp" half of the decompile/patch loop: a client decompiles a function
 * (optionally with {@code with_addresses=true} to learn which instruction backs a
 * statement), assembles a replacement, previews the bytes, then applies it.
 */
public class PatchService {

    /**
     * Outcome of a patch request.
     *
     * @param address   the patched address
     * @param assembly  the assembly text that was assembled
     * @param beforeHex bytes currently in the program at that address
     * @param afterHex  bytes the assembly produces
     * @param length    number of bytes
     * @param applied   false for a dry run (nothing was written)
     */
    public record PatchResult(String address, String assembly, String beforeHex, String afterHex,
                              int length, boolean applied) {
    }

    /**
     * Resolve the {@code dryRun} flag of a patch request.
     *
     * <p>Absent means dry run: a body that omits the field must not write bytes into the
     * program, so applying is opt-in ({@code "dryRun": false}). An endpoint that can modify
     * a binary must not do it because a client left a field out.
     *
     * @param requested the flag as sent, or null when the body omitted it
     * @return true when nothing must be written
     */
    public static boolean resolveDryRun(Boolean requested) {
        return requested == null || requested;
    }

    /**
     * Assemble one or more instruction lines at an address.
     *
     * <p>A dry run only assembles (assembleLine never touches the program), so the caller
     * sees the exact bytes and the before/after diff. Applying writes the bytes through the
     * assembler's own patchProgram inside a single transaction, which also re-creates the
     * instructions so the listing matches the new code. The decompiler cache is invalidated
     * by the resulting domain change, so the next decompile reflects the patch.
     *
     * @throws IllegalArgumentException for a bad address, a syntax/semantic assembly error or
     *                                  memory that cannot be written (all client errors -> 400)
     */
    public PatchResult patch(Program program, String addressStr, String assembly, boolean dryRun) throws Exception {
        Address address = GhidraUtil.resolveAddress(program, addressStr);
        if (address == null) {
            throw new IllegalArgumentException("Invalid address: " + addressStr);
        }
        if (assembly == null || assembly.isBlank()) {
            throw new IllegalArgumentException("assembly is required");
        }

        Assembler assembler = Assemblers.getAssembler(program);
        String[] lines = assembly.split("\\r?\\n");
        // The program-backed assembler reads the database while it assembles (the equates
        // behind the numeric symbols, the symbol table for symbolic operands), so the whole
        // stage runs on the EDT like every other compound read.
        byte[] after = GhidraSwing.runRead(() -> assembleLines(assembler, address, lines));

        byte[] before = GhidraSwing.runRead(() -> {
            // Memory.getBytes fills a caller-provided buffer; there is no (Address, int)
            // overload returning a new array.
            byte[] buffer = new byte[after.length];
            try {
                program.getMemory().getBytes(address, buffer);
            } catch (MemoryAccessException e) {
                throw new IllegalArgumentException(
                    "Cannot read memory at " + address + ": " + e.getMessage(), e);
            }
            return buffer;
        });

        if (dryRun) {
            return new PatchResult(address.toString(), assembly, toHex(before), toHex(after), after.length, false);
        }

        TransactionHelper.executeInTransaction(program, "Patch at " + address, () -> {
            try {
                assembler.patchProgram(after, address);
            } catch (MemoryAccessException e) {
                throw new IllegalArgumentException("Cannot patch at " + address + ": " + e.getMessage(), e);
            }
            return null;
        });

        return new PatchResult(address.toString(), assembly, toHex(before), toHex(after), after.length, true);
    }

    private byte[] assembleLines(Assembler assembler, Address start, String[] lines) {
        List<byte[]> chunks = new ArrayList<>();
        Address cursor = start;
        int total = 0;
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty()) {
                continue;
            }
            byte[] chunk;
            try {
                // The two-argument overload assembles in the language's DEFAULT context: a
                // Thumb function in an ARM-default program would get ARM bytes, and applying
                // them would overwrite more than the intended instruction. The program's own
                // context registers at this address are what the listing would use.
                chunk = assembler.assembleLine(cursor, line, assembler.getContextAt(cursor));
            } catch (AssemblySyntaxException | AssemblySemanticException e) {
                throw new IllegalArgumentException("Cannot assemble '" + line + "': " + e.getMessage(), e);
            }
            chunks.add(chunk);
            total += chunk.length;
            cursor = cursor.add(chunk.length);
        }
        if (total == 0) {
            throw new IllegalArgumentException("assembly produced no bytes");
        }
        byte[] all = new byte[total];
        int offset = 0;
        for (byte[] chunk : chunks) {
            System.arraycopy(chunk, 0, all, offset, chunk.length);
            offset += chunk.length;
        }
        return all;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
