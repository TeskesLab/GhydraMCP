# Headless Ghidra Scripts (`src/main/resources/ghidra_scripts`)

## Overview
Bundled GhidraScript/HeadlessScript entry points that expose the HTTP REST server headlessly and validate raw firmware imports.

## Interface
<details>
<summary>Expand interface (6 items)</summary>

- public class GhidraHeadlessServer extends GhidraScript with @Override public void run() throws Exception [GhidraHeadlessServer.java:GhidraHeadlessServer.run]
- Script arg port=<int> (1..65535, default 8192) parsed by portFromArgs() [GhidraHeadlessServer.java:portFromArgs]
- Env var GHYDRA_STATE_DIR (fallback ${user.home}/.ghidra) for stop file headless-<port>.stop [GhidraHeadlessServer.java:stopFile]
- Snapshot map keys from snapshotFor(): port, url, isBaseInstance, headless, toolName, project, file, executable, architecture, imageBase [GhidraHeadlessServer.java:snapshotFor]
- public class GhydraRawImport extends HeadlessScript with @Override public void run() throws Exception [GhydraRawImport.java:GhydraRawImport.run]
- Requires single script arg args[0] matching 0x[0-9a-f]+ representing the raw load address [GhydraRawImport.java:run]

</details>

## Invariants
<details>
<summary>Expand invariants (6 items)</summary>

- Calls end(true) at start of run() to close GhidraScript's automatic FlatProgramAPI transaction without ending arbitrary program transactions [GhidraHeadlessServer.java:run]
- portFromArgs() accepts only 0 < port < 65536 and defaults to 8192 otherwise [GhidraHeadlessServer.java:portFromArgs]
- Stop loop deletes stop file before handle.stop(); on ConnectionException or RepositoryService.RepositoryException it refuses stop and keeps polling until handle.stop() succeeds [GhidraHeadlessServer.java:run]
- Sets HeadlessContinuationOption.ABORT_AND_DELETE initially and switches to CONTINUE only after all raw-import checks pass; catches exceptions and returns normally so HeadlessAnalyzer does not downgrade ABORT_AND_DELETE to ABORT [GhydraRawImport.java:run]
- Requires isImporting(), currentProgram != null, args.length == 1, args[0] matching 0x[0-9a-f]+, requested word offset <= defaultAddressSpace.getMaxAddress().getAddressableWordOffset(), and absolute currentProgram.getExecutablePath() [GhydraRawImport.java:run]
- Requires a MemoryBlock starting at expected with a SourceInfo having fileBytes present, fileBytesOffset == 0, fileBytes.get().getSize() == inputSize, source.getLength() == inputSize, and block.getSize() == inputSize [GhydraRawImport.java:run]

</details>

## Side Effects
<details>
<summary>Expand side effects (6 items)</summary>

- Ends the script's initial FlatProgramAPI transaction via end(true) [GhidraHeadlessServer.java:run]
- Starts headless HTTP server via GhydraServerFactory.startHeadless(program, project, port, instances, true) and stops it via handle.stop() [GhidraHeadlessServer.java:run]
- Creates state directory (dir.mkdirs()), polls headless-<port>.stop every 500 ms, and deletes the stop file when found [GhidraHeadlessServer.java:stopFile, GhidraHeadlessServer.java:run]
- Writes and flushes stdout lifecycle messages ([GhidraMCP] HEADLESS READY, HEADLESS STOP REFUSED, HTTP server stopped, HEADLESS STOPPED) [GhidraHeadlessServer.java:run]
- Mutates headless continuation state via setHeadlessContinuationOption(...) [GhydraRawImport.java:run]
- Stats input binary file size via Files.size(input) and writes failure message via printerr(...) on verification failure [GhydraRawImport.java:run]

</details>

## Verification
- Run: `mvn test`
