package eu.starsong.ghidra.service;

import eu.starsong.ghidra.util.TransactionHelper;
import ghidra.program.model.listing.Program;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Apply many analysis edits, atomically by default.
 *
 * <p>Today each rename/comment/type change costs its own request and its own transaction;
 * on a large binary a batch of hundreds of edits is both slow and impossible to roll back
 * as a unit. With {@code stopOnError} (the default) the whole batch runs inside one
 * transaction, so the first failure rolls everything back; with {@code stopOnError=false}
 * every operation runs in its own transaction and a failure stays local to that operation.
 */
public class BatchService {

    /** Outcome of a single operation. */
    public record OpResult(int index, String op, boolean ok, String error, Object result) {
    }

    /**
     * Outcome of the batch.
     *
     * @param rolledBack true when a failure aborted the batch and nothing was applied
     */
    public record BatchResult(int applied, int failed, boolean rolledBack, List<OpResult> results) {
    }

    /** Upper bound on the operations of one batch; published through /capabilities. */
    public static final int MAX_OPERATIONS = 500;

    private final FunctionService functionService = new FunctionService();
    private final DataService dataService = new DataService();
    private final StructService structService = new StructService();
    private final MemoryService memoryService = new MemoryService();
    private final SymbolService symbolService = new SymbolService();

    /** Thrown to abort the outer transaction when an operation fails. */
    static final class BatchAborted extends RuntimeException {
        final transient List<OpResult> results;
        final int applied;

        BatchAborted(List<OpResult> results, int applied) {
            super("batch aborted");
            this.results = results;
            this.applied = applied;
        }
    }

    /**
     * Map the failure that ended the outer transaction to the documented rollback payload,
     * or null when the failure is not a batch abort and must propagate.
     *
     * <p>The abort reaches the caller in two shapes: as the exception itself, or wrapped in
     * a {@link TransactionHelper.TransactionException} (which is what this tree's
     * TransactionHelper produces for a runtime failure). Both mean the same thing: the
     * outer transaction rolled back, so nothing was applied.
     */
    static BatchResult rollbackPayload(Throwable failure) {
        if (failure instanceof BatchAborted aborted) {
            return new BatchResult(0, failedCount(aborted.results), true, aborted.results);
        }
        if (failure instanceof TransactionHelper.TransactionException wrapped
                && wrapped.getCause() instanceof BatchAborted aborted) {
            return new BatchResult(0, failedCount(aborted.results), true, aborted.results);
        }
        return null;
    }

    /**
     * The number of operations that failed.
     *
     * <p>Not {@code results.size()}: the abort carries every operation that already ran, and
     * the ones before the failure succeeded before the rollback undid them. Reporting them
     * as failed would overstate the error count of the payload.
     */
    private static int failedCount(List<OpResult> results) {
        return (int) results.stream().filter(result -> !result.ok()).count();
    }

    /**
     * Run a batch of operations.
     *
     * <p>With {@code stopOnError} (the default) the whole batch runs inside ONE transaction:
     * the first failure aborts it, so the batch is all-or-nothing and {@code rolledBack} is
     * true.
     *
     * <p>With {@code stopOnError=false} every operation runs in its own transaction and the
     * batch keeps going, reporting per-operation errors; an operation that fails rolls back
     * only itself.
     *
     * @param stopOnError when true (default), the first failure rolls the whole batch back
     */
    public BatchResult run(Program program, List<Map<String, Object>> operations, boolean stopOnError)
            throws Exception {
        if (operations == null || operations.isEmpty()) {
            throw new IllegalArgumentException("operations is required and must not be empty");
        }
        if (operations.size() > MAX_OPERATIONS) {
            throw new IllegalArgumentException("Too many operations (max " + MAX_OPERATIONS + ")");
        }

        if (!stopOnError) {
            return runEachInItsOwnTransaction(program, operations);
        }

        try {
            return TransactionHelper.executeInTransaction(program,
                "Batch (" + operations.size() + " operations)", () -> {
                    List<OpResult> results = new ArrayList<>();
                    int applied = 0;
                    for (int i = 0; i < operations.size(); i++) {
                        Map<String, Object> operation = operations.get(i);
                        String name = operation.get("op") == null ? null : String.valueOf(operation.get("op"));
                        try {
                            Object result = dispatch(program, name, operation);
                            results.add(new OpResult(i, name, true, null, result));
                            applied++;
                        } catch (Exception e) {
                            String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                            results.add(new OpResult(i, name, false, message, null));
                            throw new BatchAborted(results, applied);
                        }
                    }
                    int failed = (int) results.stream().filter(r -> !r.ok()).count();
                    return new BatchResult(applied, failed, false, results);
                });
        } catch (RuntimeException e) {
            // TransactionException is unchecked in this tree, so a runtime failure arrives
            // either as the abort itself or wrapped in it.
            BatchResult payload = rollbackPayload(e);
            if (payload != null) {
                return payload;
            }
            throw e;
        }
    }

    /**
     * Continue on error: every operation runs in its own transaction.
     *
     * <p>Deliberately not one outer transaction. Each operation's service opens a nested
     * transaction, and in Ghidra a nested transaction that ends without committing marks the
     * enclosing transaction aborted; catching the exception does not clear that state, so an
     * outer batch transaction would roll back the edits that already succeeded while this
     * method still reported them as applied. One transaction per operation keeps a failure
     * local to it, which is what "continue on error" has to mean.
     */
    private BatchResult runEachInItsOwnTransaction(Program program, List<Map<String, Object>> operations)
            throws Exception {
        List<OpResult> results = new ArrayList<>();
        int applied = 0;
        for (int i = 0; i < operations.size(); i++) {
            Map<String, Object> operation = operations.get(i);
            String name = operation.get("op") == null ? null : String.valueOf(operation.get("op"));
            try {
                Object result = dispatch(program, name, operation);
                results.add(new OpResult(i, name, true, null, result));
                applied++;
            } catch (Exception e) {
                String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                results.add(new OpResult(i, name, false, message, null));
            }
        }
        int failed = (int) results.stream().filter(r -> !r.ok()).count();
        return new BatchResult(applied, failed, false, results);
    }

    private Object dispatch(Program program, String op, Map<String, Object> args) throws Exception {
        if (op == null || op.isEmpty()) {
            throw new IllegalArgumentException("op is required");
        }
        switch (op) {
            case "rename_function":
                return functionService.rename(program, str(args, "address"), str(args, "new_name"));
            case "set_function_comment":
                return functionService.setComment(program, str(args, "address"), str(args, "comment"));
            case "set_function_signature":
                return functionService.setSignature(program, str(args, "address"), str(args, "signature"));
            case "create_function":
                return functionService.create(program, str(args, "address"), str(args, "name"));
            case "delete_function":
                functionService.delete(program, str(args, "address"));
                return Map.of("deleted", true);
            case "rename_data":
                return dataService.renameLabel(program, str(args, "address"), str(args, "name"));
            case "set_data_type":
                return dataService.setDataType(program, str(args, "address"), str(args, "data_type"));
            case "rename_symbol":
                return symbolService.rename(program, str(args, "address"), str(args, "new_name"));
            case "delete_symbol":
                symbolService.delete(program, str(args, "address"));
                return Map.of("deleted", true);
            case "create_struct":
                return structService.create(program, str(args, "name"), str(args, "category"),
                    intOrNull(args, "size"), str(args, "description"));
            case "add_struct_field":
                return structService.addField(program, str(args, "struct_name"), str(args, "field_name"),
                    str(args, "field_type"), intOrNull(args, "offset"), str(args, "comment"));
            case "delete_struct":
                structService.delete(program, str(args, "name"));
                return Map.of("deleted", true);
            case "set_comment":
                memoryService.setComment(program, str(args, "address"), str(args, "comment_type"),
                    str(args, "comment"));
                return Map.of("set", true);
            case "write_memory":
                return Map.of("bytesWritten",
                    memoryService.writeBytes(program, str(args, "address"), str(args, "bytes")));
            default:
                throw new IllegalArgumentException("Unknown operation: " + op);
        }
    }

    private static String str(Map<String, Object> args, String key) {
        Object value = args.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private static Integer intOrNull(Map<String, Object> args, String key) {
        Object value = args.get(key);
        if (value == null) {
            return null;
        }
        if (value instanceof Number number) {
            return number.intValue();
        }
        try {
            return Integer.valueOf(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be an integer");
        }
    }
}
