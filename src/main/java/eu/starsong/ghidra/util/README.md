# Ghidra Threading, Caching & Transaction Utilities (`eu.starsong.ghidra.util`)

## Overview
Core infrastructure for Swing EDT read isolation (`GhidraSwing`), shared `DecompilerCache`, `ProgramCache`, `PagedCollector`, `TransactionHelper`, and program/datatype utilities.

## Interface
<details>
<summary>Expand interface (14 items)</summary>

- public final class DataFlowUtil; public static Map<String, Object> analyzeReferenceFlow(Program, Address, String, int) [DataFlowUtil.java:DataFlowUtil, analyzeReferenceFlow]
- public class DecompilerCache implements DomainObjectListener; public DecompilerCache(); public static DecompilerCache shared(); public DecompileResults getDecompileResults(Program, Function, int); public DecompileResults getDecompileResults(Program, Function, int, String, TaskMonitor); public String getDefaultStyle(); public void invalidate(Address); public void dispose(); public void domainObjectChanged(DomainObjectChangedEvent) [DecompilerCache.java:DecompilerCache, shared, getDecompileResults, getDefaultStyle, invalidate, dispose, domainObjectChanged]
- @FunctionalInterface public interface GhidraSupplier<T> { T get() throws Exception; } [GhidraSupplier.java:GhidraSupplier]
- public final class GhidraSwing; public interface ReadOperation<T>; public static class ReadException extends RuntimeException; public static void runNow(Runnable, long, TimeUnit) throws UnableToSwingException; public static <T> T runUninterruptibly(Supplier<T>); public static <T> T runRead(ReadOperation<T>); public static void runRead(Runnable); public static <T> T runOnEdt(ReadOperation<T>) [GhidraSwing.java:GhidraSwing, ReadOperation, ReadException, runNow, runUninterruptibly, runRead, runOnEdt]
- public class GhidraUtil; public static Function findFunctionByName(Program, String); public static void applyQualifiedName(Program, Symbol, String, SourceType) throws Exception; public static Symbol createLabelWithName(Program, Address, String, SourceType) throws Exception; public static Address resolveAddress(Program, String, boolean); public static Address resolveAddress(Program, String); public static DataType resolveDataType(Program, String); public static List<Map<String, Object>> getFunctionVariables(Function); public static boolean setFunctionSignature(Function, String); public static void setFieldName(DataTypeComponent, String); public static void removeDataType(DataTypeManager, DataType) [GhidraUtil.java:GhidraUtil, findFunctionByName, applyQualifiedName, createLabelWithName, resolveAddress, resolveDataType, getFunctionVariables, setFunctionSignature, setFieldName, removeDataType]
- public class IncompatibleGhidraBuildException extends RuntimeException with constructors (String) and (String, Throwable) [IncompatibleGhidraBuildException.java:IncompatibleGhidraBuildException]
- public final class PagedCollector; public record Page<T>(List<T> items, int total); public static <S, T> Page<T> collect(Iterator<S>, Predicate<S>, int, int, Function<S, T>); public static <S, T> Page<T> collectPage(Iterator<S>, int, int, Function<S, T>, int) [PagedCollector.java:PagedCollector, Page, collect, collectPage]
- public class ProgramCache implements DomainObjectListener; public static ProgramCache shared(); public record Cfg(List<Map<String, Object>> blocks, List<Map<String, Object>> edges); public int count(Program, String, IntSupplier); public void domainObjectChanged(DomainObjectChangedEvent); public Cfg getCfg(Program, Address); public void putCfg(Program, Address, Cfg) [ProgramCache.java:ProgramCache, shared, Cfg, count, domainObjectChanged, getCfg, putCfg]
- public final class ReflectiveRead; public static Object value(Object, String); public static int integer(Object, String, int); public static long integer(Object, String, long); public static boolean flag(Object, String, boolean); public static String text(Object, String) [ReflectiveRead.java:ReflectiveRead, value, integer, flag, text]
- public class TransactionHelper [TransactionHelper.java:TransactionHelper]
- public interface GhidraSupplier<T> with T get() throws Exception [TransactionHelper.java:GhidraSupplier]
- public static <T> T executeInTransaction(Program program, String transactionName, GhidraSupplier<T> operation) throws TransactionException [TransactionHelper.java:executeInTransaction]
- static boolean isClientFacing(Throwable failure) [TransactionHelper.java:isClientFacing]
- public static class TransactionException extends RuntimeException with constructors TransactionException(String) and TransactionException(String, Throwable) [TransactionHelper.java:TransactionException]

</details>

## Invariants
<details>
<summary>Expand invariants (18 items)</summary>

- DataFlowUtil.analyzeReferenceFlow executes its entire reference-iterator BFS inside GhidraSwing.runRead, traverses outgoing references only when direction equals "forward" (incoming otherwise), visits each address string at most once, enqueues only non-null memory addresses, and stops when the queue empties or stepIndex reaches maxSteps [DataFlowUtil.java:analyzeReferenceFlow, doAnalyzeReferenceFlow]
- DecompilerCache stores at most MAX_ENTRIES = 50 LRU entries keyed by CacheKey(Address entry, String style), serializes program checks/cache lookups/decompiles under ReentrantLock decompLock (never inside GhidraSwing.runRead), keeps syntax tree enabled (toggleSyntaxTree(true)), caches only completed non-timed-out non-cancelled results, and clears on any domainObjectChanged event or program switch [DecompilerCache.java:MAX_ENTRIES, CacheKey, decompLock, getDecompileResults, applyOptions, domainObjectChanged, ensureProgram]
- DecompilerCache.applyOptions throws IllegalArgumentException for unknown simplification styles (propagated out of getDecompileResults), and restores defaultStyle when style is null or empty [DecompilerCache.java:applyOptions, getDecompileResults]
- GhidraSwing reads READ_TIMEOUT_SECONDS from system property "ghidra.mcp.read.timeout" (default 900); runNow executes inline on the EDT or schedules via SwingUtilities.invokeLater and always joins an already-started callback; runRead catches both RuntimeException and Throwable (wrapping non-RuntimeException Throwables and UnableToSwingException in ReadException) [GhidraSwing.java:READ_TIMEOUT_SECONDS, runNow, runRead]
- GhidraUtil.applyQualifiedName and createLabelWithName treat leading "::" or case-insensitive "Global::" as global root and throw IllegalArgumentException if the remaining name is empty [GhidraUtil.java:applyQualifiedName, createLabelWithName]
- GhidraUtil.resolveAddress accepts direct parse, implicit "0x" prefix, and "space::offset", and when preferOverlay is true prefers overlay memory blocks (preferring spaces whose name contains "runtime") [GhidraUtil.java:resolveAddress, findOverlayAddressByOffset]
- GhidraUtil.resolveDataType rejects non-positive array counts or base types with length <= 0; resolveBaseDataType resolves via "/name", dtm.findDataTypes (preferring exact non-builtin matches), FunctionSignatureParser, and primitive aliases [GhidraUtil.java:resolveDataType, resolveBaseDataType, choosePreferredDataType, resolvePrimitiveAlias]
- GhidraUtil.getFunctionVariables splits DB reads onto the EDT via GhidraSwing.runRead and runs decompilation off-EDT via DecompilerCache.shared(), deduplicating variables by name [GhidraUtil.java:getFunctionVariables]
- GhidraUtil.setFieldName and removeDataType reflect against public interfaces (DataTypeComponent.class / DataTypeManager.class) for Ghidra 11.x/12.x compatibility; setFieldName maps NoSuchMethodException or reflection access failures to IncompatibleGhidraBuildException and InvocationTargetException to IllegalArgumentException [GhidraUtil.java:setFieldName, removeDataType]
- PagedCollector applies mapper only to elements in [max(0, offset), max(0, offset) + limit); collect walks the full iterator to count total (limit < 0 is unbounded up to Integer.MAX_VALUE), while collectPage stops early once the page is filled (limit < 0 clamps to 0) and uses the caller-supplied total [PagedCollector.java:collect, collectPage]
- ProgramCache caches counts and up to MAX_CFG_ENTRIES = 64 CFGs for a single currentProgram, clearing all CFGs before insertion when size >= 64 and clearing both maps on domainObjectChanged or program change [ProgramCache.java:MAX_CFG_ENTRIES, count, domainObjectChanged, putCfg, ensureProgram]
- ReflectiveRead.value tries a public zero-arg Method before a public Field (returning null on null bean, empty/null name, or failure), and typed accessors fall back when absent or mismatched in type [ReflectiveRead.java:value, integer, flag, text]
- Rejects null Program with IllegalArgumentException before dispatching to Swing EDT [TransactionHelper.java:executeInTransaction]
- Executes transaction setup, operation, and endTransaction synchronously on the EDT via GhidraSwing.runNow bounded by EDT_TIMEOUT_SECONDS (ghidra.mcp.write.timeout, default 900s) [TransactionHelper.java:EDT_TIMEOUT_SECONDS, executeInTransaction]
- Validates mutation via ManagedProgramGuard.validateMutation(program) and checks program.isChangeable() before starting a transaction; requires txId >= 0 from program.startTransaction [TransactionHelper.java:executeInTransaction]
- Always calls program.endTransaction(txId, success) in finally when txId >= 0, committing only if operation.get() completed without Throwable; treats !ended as a failure only when the abort callback (abortedTxId) was invoked rather than nested transaction completion [TransactionHelper.java:executeInTransaction]
- Rethrows ConnectionException, RepositoryException, IllegalArgumentException, GhydraServer.{NotFoundException,BadRequestException,ConflictException,HeadlessException}, GhidraContext.NoProgramException, ProjectService.NoProjectException, and IncompatibleGhidraBuildException unwrapped so Javalin exception mappers preserve their status codes [TransactionHelper.java:isClientFacing, executeInTransaction]
- Wraps LinkageError and other JVM Error instances into IncompatibleGhidraBuildException, and wraps other failures in TransactionException (unchecked RuntimeException) [TransactionHelper.java:executeInTransaction, TransactionException]

</details>

## Side Effects
<details>
<summary>Expand side effects (10 items)</summary>

- DataFlowUtil.analyzeReferenceFlow dispatches DB traversal onto the Swing EDT via GhidraSwing.runRead [DataFlowUtil.java:analyzeReferenceFlow]
- DecompilerCache registers/removes itself as a DomainObjectListener on Program, creates/opens/configures/disposes DecompInterface, mutates its in-memory LRU cache, and logs errors/warnings via Msg.error/Msg.warn [DecompilerCache.java:ensureProgram, ensureDecompiler, disposeDecompiler, getDecompileResults]
- GhidraSwing dispatches runnables onto the Swing EDT via SwingUtilities.invokeLater and Swing.runNow, and sets the current thread's interrupt flag when catching InterruptedException in runNow [GhidraSwing.java:runNow, runUninterruptibly]
- GhidraUtil.applyQualifiedName, createLabelWithName, setFunctionSignature, setFieldName, and removeDataType mutate Ghidra Program symbols/namespaces, function signatures/parameters, or DataTypeManager/DataTypeComponent state; getFunctionVariables invokes GhidraSwing.runRead and DecompilerCache.shared(); resolveBaseDataType and setFunctionSignature log via Msg.debug/Msg.error [GhidraUtil.java:applyQualifiedName, createLabelWithName, resolveBaseDataType, getFunctionVariables, setFunctionSignature, setFieldName, removeDataType]
- PagedCollector.collect and collectPage advance/consume the caller-supplied Iterator [PagedCollector.java:collect, collectPage]
- ProgramCache registers/removes itself as a DomainObjectListener on Program and mutates its in-memory counts and cfgs maps [ProgramCache.java:count, putCfg, ensureProgram, domainObjectChanged]
- ReflectiveRead.value invokes a public zero-argument method on the target bean when present [ReflectiveRead.java:value]
- Reads JVM system property ghidra.mcp.write.timeout at class initialization [TransactionHelper.java:EDT_TIMEOUT_SECONDS]
- Starts and ends (commits or rolls back) a Ghidra Program DB transaction on the EDT and executes ManagedProgramGuard.validateMutation(program) and caller-supplied operation [TransactionHelper.java:executeInTransaction]
- Logs errors via ghidra.util.Msg.error when transaction execution fails or is explicitly aborted [TransactionHelper.java:executeInTransaction]

</details>

## Verification
- Run: `mvn test`
