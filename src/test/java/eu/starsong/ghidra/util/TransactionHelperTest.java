package eu.starsong.ghidra.util;

import eu.starsong.ghidra.connection.ConnectionException;
import eu.starsong.ghidra.server.GhidraContext;
import eu.starsong.ghidra.server.GhydraServer;
import eu.starsong.ghidra.service.ProjectService;
import eu.starsong.ghidra.service.RepositoryService.RepositoryException;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Pure-logic tests for how a failure raised inside a transaction reaches the HTTP layer.
 * No live Program is needed: only the classification helper is exercised.
 *
 * <p>The contract these tests pin: a failure that carries an HTTP status of its own keeps
 * its type, so the dedicated Javalin mapper answers with that status (a struct or field
 * that does not exist, resolved inside the transaction, is 404 and not 409), and every
 * other failure is wrapped in a TransactionException, which the server answers with 409.
 */
public class TransactionHelperTest {

    @Test
    public void httpCarryingFailuresKeepTheirOwnType() {
        assertTrue(TransactionHelper.isClientFacing(
            new ConnectionException("REPOSITORY_CONFLICT", 409, "busy")));
        assertTrue(TransactionHelper.isClientFacing(
            new RepositoryException("REPOSITORY_NOT_FOUND", 404, "gone")));
        assertTrue(TransactionHelper.isClientFacing(new IllegalArgumentException("bad address")));
        assertTrue(TransactionHelper.isClientFacing(
            new GhydraServer.NotFoundException("Struct not found: S", "STRUCT_NOT_FOUND")));
        assertTrue(TransactionHelper.isClientFacing(
            new GhydraServer.BadRequestException("fieldType is required", "BAD_REQUEST")));
        assertTrue(TransactionHelper.isClientFacing(
            new GhydraServer.ConflictException("Program has unsaved changes", "CONFLICT")));
        assertTrue(TransactionHelper.isClientFacing(
            new GhydraServer.HeadlessException("No CodeBrowser on this instance")));
        assertTrue(TransactionHelper.isClientFacing(
            new GhidraContext.NoProgramException("No program loaded")));
        assertTrue(TransactionHelper.isClientFacing(
            new ProjectService.NoProjectException("No project open")));
        assertTrue(TransactionHelper.isClientFacing(
            new IncompatibleGhidraBuildException("Extension built against another Ghidra series")));
    }

    @Test
    public void otherFailuresAreWrapped() {
        assertFalse(TransactionHelper.isClientFacing(new IllegalStateException("transaction aborted")));
        assertFalse(TransactionHelper.isClientFacing(new IOException("disk")));
        assertFalse(TransactionHelper.isClientFacing(new Exception("plain checked failure")));
        assertFalse(TransactionHelper.isClientFacing(
            new TransactionHelper.TransactionException("already wrapped")));
    }

    /**
     * Negative control for the rule above: a type that carries no status of its own must
     * NOT be preserved, otherwise an unknown runtime failure would escape the transaction
     * boundary and be answered as a 500 instead of the documented 409.
     */
    @Test
    public void anUnmappedRuntimeFailureStaysWrapped() {
        assertFalse(TransactionHelper.isClientFacing(new NullPointerException("field is null")));
        assertFalse(TransactionHelper.isClientFacing(new UnsupportedOperationException("not in this build")));
    }
}
