package eu.starsong.ghidra.util;

import eu.starsong.ghidra.connection.ConnectionException;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.GhydraServer;
import eu.starsong.ghidra.server.ManagedProgramGuard;
import eu.starsong.ghidra.service.ProjectService;
import eu.starsong.ghidra.service.RepositoryService.RepositoryException;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public class TransactionHelper {

    private static final long EDT_TIMEOUT_SECONDS = Long.getLong("ghidra.mcp.write.timeout", 900);

    @FunctionalInterface
    public interface GhidraSupplier<T> {
        T get() throws Exception;
    }

    public static <T> T executeInTransaction(Program program, String transactionName, GhidraSupplier<T> operation)
        throws TransactionException {

        if (program == null) {
            throw new IllegalArgumentException("Program cannot be null for transaction");
        }

        AtomicReference<T> result = new AtomicReference<>();
        // Throwable, not Exception: a jar compiled against the wrong Ghidra
        // series throws NoSuchMethodError (an Error) from inside the transaction.
        // Catching only Exception let it escape, taking the 500 body with it.
        AtomicReference<Throwable> exception = new AtomicReference<>();
        // Ghidra calls this callback with the tx id if the transaction was explicitly aborted
        // (rollback). A null value after endTransaction means the transaction committed; a
        // false return from endTransaction WITHOUT this being set means we nested inside
        // another transaction — that's normal and not a failure.
        AtomicReference<Long> abortedTxId = new AtomicReference<>();

        try {
            // Native Swing.runNow otherwise bypasses the EDT in headless mode.
            GhidraSwing.runNow(() -> {
                int txId = -1;
                boolean success = false;
                try {
                    ManagedProgramGuard.validateMutation(program);
                    if (!program.isChangeable()) {
                        throw new TransactionException(
                            "Program is not changeable (read-only/locked); cannot perform: " + transactionName);
                    }
                    txId = program.startTransaction(transactionName, abortedTxId::set);
                    if (txId < 0) {
                        throw new TransactionException("Failed to start transaction: " + transactionName);
                    }
                    result.set(operation.get());
                    success = true;
                } catch (Throwable e) {
                    exception.set(e);
                    Msg.error(TransactionHelper.class, "Transaction failed: " + transactionName, e);
                } finally {
                    if (txId >= 0) {
                        boolean ended = program.endTransaction(txId, success);
                        // Only treat `!ended` as a real failure when our transaction was
                        // explicitly aborted. Otherwise Ghidra returned false because we
                        // nested inside another open transaction (auto-analysis in particular).
                        if (!ended && abortedTxId.get() != null) {
                            Msg.error(TransactionHelper.class,
                                "Transaction aborted: " + transactionName + " (txId=" + abortedTxId.get() + ")");
                            if (exception.get() == null) {
                                exception.set(new TransactionException(
                                    "Transaction aborted: " + transactionName));
                            }
                        }
                    }
                }
            }, EDT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (ConnectionException | RepositoryException e) {
            throw e;
        } catch (Exception e) {
            throw new TransactionException("Swing thread execution failed", e);
        }

        if (exception.get() != null) {
            if (isClientFacing(exception.get())) {
                throw (RuntimeException) exception.get();
            }
            // Javalin's app.exception(...) is bounded by Exception, so an Error
            // reaching it would produce an empty 500. Convert linkage failures
            // into an unchecked exception with a structured, actionable answer.
            if (exception.get() instanceof LinkageError linkage) {
                throw new IncompatibleGhidraBuildException(
                    "Incompatible Ghidra build during '" + transactionName + "': "
                    + linkage.getClass().getSimpleName() + ": " + linkage.getMessage()
                    + ". The extension jar must be compiled against the Ghidra series "
                    + "that is running it.", linkage);
            }
            if (exception.get() instanceof Error error) {
                throw new IncompatibleGhidraBuildException(
                    "Unexpected JVM error during '" + transactionName + "': "
                    + error.getClass().getSimpleName() + ": " + error.getMessage(), error);
            }
            throw new TransactionException("Operation failed", exception.get());
        }
        return result.get();
    }

    /**
     * True when a failure raised inside a transaction must keep its own type so the
     * dedicated Javalin mappers still classify it.
     *
     * <p>Every type listed here carries an HTTP status of its own: a ConnectionException and
     * a RepositoryException answer with their own code and status, NotFoundException is 404,
     * BadRequestException and IllegalArgumentException are 400, ConflictException is 409, and
     * HeadlessException / NoProgramException / NoProjectException are 503. Wrapping one of
     * them would answer 409 TRANSACTION_FAILED for something the client is entitled to see
     * as 404 — adding a field to a struct that does not exist is the common case, because
     * StructService resolves the struct inside the transaction.
     *
     * <p>Every other failure is wrapped in a TransactionException, which the server answers
     * with 409: an unknown runtime failure inside a write is reported as a failed
     * transaction, not as a server fault.
     */
    static boolean isClientFacing(Throwable failure) {
        return failure instanceof ConnectionException
            || failure instanceof RepositoryException
            || failure instanceof IllegalArgumentException
            || failure instanceof GhydraServer.NotFoundException
            || failure instanceof GhydraServer.BadRequestException
            || failure instanceof GhydraServer.ConflictException
            || failure instanceof GhydraServer.HeadlessException
            || failure instanceof GhidraContext.NoProgramException
            || failure instanceof ProjectService.NoProjectException
            || failure instanceof IncompatibleGhidraBuildException;
    }


    /**
     * Thrown when a write could not be committed — most often because the program is read-only
     * or locked, or the transaction was aborted.
     *
     * <p>Unchecked on purpose. Resources guard service calls with
     * {@code catch (RuntimeException e) { throw e; }} followed by a broader
     * {@code catch (Exception e) { throw new RuntimeException(...) }}. As a checked exception it
     * would be swallowed by that second clause and surface as a 500; as a RuntimeException it
     * passes straight through and reaches GhydraServer's handler, which maps it to 409.
     */
    public static class TransactionException extends RuntimeException {
        public TransactionException(String message) { super(message); }
        public TransactionException(String message, Throwable cause) { super(message, cause); }
    }
}
