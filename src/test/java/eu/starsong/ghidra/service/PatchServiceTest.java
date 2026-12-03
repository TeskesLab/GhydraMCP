package eu.starsong.ghidra.service;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Pure-logic tests for the patch request flags. No Program and no assembler are needed:
 * only the default resolution of the dryRun flag is exercised.
 *
 * <p>The contract: an omitted dryRun previews the bytes and writes nothing, so applying a
 * patch to a binary requires an explicit {@code "dryRun": false}. The explicit false is
 * the negative control — it is the only input that writes.
 */
public class PatchServiceTest {

    @Test
    public void anOmittedFlagPreviewsAndWritesNothing() {
        assertTrue(PatchService.resolveDryRun(null));
    }

    @Test
    public void anExplicitTruePreviews() {
        assertTrue(PatchService.resolveDryRun(Boolean.TRUE));
    }

    @Test
    public void onlyAnExplicitFalseApplies() {
        assertFalse(PatchService.resolveDryRun(Boolean.FALSE));
    }
}
