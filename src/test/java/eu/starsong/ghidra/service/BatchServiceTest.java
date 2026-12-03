package eu.starsong.ghidra.service;

import eu.starsong.ghidra.util.TransactionHelper;
import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Tests the batch rollback contract.
 *
 * <p>A batch whose operation fails must answer with the documented payload
 * ({@code rolledBack: true}, {@code applied: 0} and the per-operation error) instead of
 * letting the abort escape as a 500. The abort can reach the caller in two shapes: as the
 * exception itself, or wrapped in a TransactionException (which is what this tree's
 * TransactionHelper produces for a runtime failure). Both must map to the same payload.
 */
public class BatchServiceTest {

    private static BatchService.BatchAborted abort() {
        BatchService.OpResult failed = new BatchService.OpResult(
            0, "rename_function", false, "Invalid address: 0xZZ", null);
        return new BatchService.BatchAborted(List.of(failed), 0);
    }

    @Test
    public void bareAbortMapsToTheRollbackPayload() {
        BatchService.BatchResult result = BatchService.rollbackPayload(abort());

        assertNotNull(result);
        assertTrue(result.rolledBack());
        assertEquals(0, result.applied());
        assertEquals(1, result.results().size());
        assertFalse(result.results().get(0).ok());
        assertEquals("Invalid address: 0xZZ", result.results().get(0).error());
    }

    @Test
    public void wrappedAbortMapsToTheRollbackPayload() {
        TransactionHelper.TransactionException wrapped =
            new TransactionHelper.TransactionException("Operation failed", abort());

        BatchService.BatchResult result = BatchService.rollbackPayload(wrapped);

        assertNotNull(result);
        assertTrue(result.rolledBack());
        assertEquals(1, result.results().size());
    }

    @Test
    public void unrelatedFailurePropagates() {
        assertNull(BatchService.rollbackPayload(new IllegalStateException("program not changeable")));
        assertNull(BatchService.rollbackPayload(
            new TransactionHelper.TransactionException("Operation failed",
                new IllegalArgumentException("bad"))));
    }

    /**
     * The abort carries every operation that already ran, so the payload must count only
     * the ones that failed: three successes followed by one failure is {@code failed: 1},
     * not 4.
     */
    @Test
    public void rollbackPayloadCountsOnlyTheFailedOperations() {
        List<BatchService.OpResult> results = List.of(
            new BatchService.OpResult(0, "rename_function", true, null, null),
            new BatchService.OpResult(1, "set_comment", true, null, null),
            new BatchService.OpResult(2, "create_struct", true, null, null),
            new BatchService.OpResult(3, "rename_symbol", false, "Symbol not found", null));

        BatchService.BatchResult result = BatchService.rollbackPayload(
            new BatchService.BatchAborted(results, 3));

        assertNotNull(result);
        assertTrue(result.rolledBack());
        assertEquals(0, result.applied());
        assertEquals(1, result.failed());
        assertEquals(4, result.results().size());
    }

    @Test
    public void emptyBatchIsRejectedBeforeTouchingTheProgram() {
        BatchService service = new BatchService();
        try {
            service.run(null, List.of(), true);
            fail("an empty batch must be rejected");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("operations"));
        } catch (Exception unexpected) {
            fail("expected IllegalArgumentException, got " + unexpected);
        }
    }

    @Test
    public void tooManyOperationsAreRejected() {
        BatchService service = new BatchService();
        List<java.util.Map<String, Object>> operations = new java.util.ArrayList<>();
        for (int i = 0; i < 501; i++) {
            operations.add(java.util.Map.of("op", "rename_function"));
        }
        try {
            service.run(null, operations, true);
            fail("more than 500 operations must be rejected");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("Too many operations"));
        } catch (Exception unexpected) {
            fail("expected IllegalArgumentException, got " + unexpected);
        }
    }
}
