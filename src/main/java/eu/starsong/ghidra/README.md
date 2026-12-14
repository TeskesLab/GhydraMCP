# Ghydra Plugin Entry Point (`eu.starsong.ghidra`)

## Overview
Top-level Ghidra CodeBrowser plugin registering all REST resources and managing the embedded HTTP server lifecycle.

## Interface
### Child Contracts
- [`./api/README.md`](./api/README.md) — Plugin version, API version, and port constants
- [`./connection/README.md`](./connection/README.md) — Worker connection profiles, TLS, and identity authentication
- [`./datatype/README.md`](./datatype/README.md) — Custom raw-image Ghidra DataType and settings
- [`./dto/README.md`](./dto/README.md) — Immutable DTO projections from Ghidra DB objects
- [`./hateoas/README.md`](./hateoas/README.md) — Response envelopes, HATEOAS links, and paginators
- [`./middleware/README.md`](./middleware/README.md) — Auth, CORS, audit trail, error mapping, and read-only guard
- [`./resource/README.md`](./resource/README.md) — Javalin REST resource endpoints
- [`./server/README.md`](./server/README.md) — Javalin server factory, context, and program guards
- [`./service/README.md`](./service/README.md) — Ghidra domain services and transactions
- [`./util/README.md`](./util/README.md) — EDT helpers, caches, paged collectors, and transaction utilities

### Local Module Interface
<details>
<summary>Expand local module interface (7 items)</summary>

- public class GhydraPlugin extends Plugin implements ApplicationLevelPlugin with @PluginInfo(status=RELEASED, packageName=DeveloperPluginPackage.NAME, category=ANALYSIS, servicesRequired={ProgramManager.class}) [GhydraPlugin.java:GhydraPlugin]
- public static final Map<Integer, GhydraPlugin> activeInstances (ConcurrentHashMap) [GhydraPlugin.java:activeInstances]
- public GhydraPlugin(PluginTool tool) [GhydraPlugin.java:GhydraPlugin(PluginTool)]
- public void dispose() [GhydraPlugin.java:dispose]
- public int getPort() [GhydraPlugin.java:getPort]
- public boolean isBaseInstance() [GhydraPlugin.java:isBaseInstance]
- public Map<String, Object> getInstanceSnapshot() returning LinkedHashMap with port, url, isBaseInstance, headless (false), toolName, project, file, and (when current program exists) executable, architecture, imageBase [GhydraPlugin.java:getInstanceSnapshot]

</details>

## Invariants
- Port probing (GhydraServer.findAvailablePort) and insertion into activeInstances execute atomically under synchronized (activeInstances) [GhydraPlugin.java:GhydraPlugin(PluginTool)]
- isBaseInstance becomes true under synchronized (baseInstanceLock) only when port == ApiConstants.DEFAULT_PORT or activeInstances.get(ApiConstants.DEFAULT_PORT) == null [GhydraPlugin.java:GhydraPlugin(PluginTool)]
- If startServer() throws, port is removed from activeInstances and any non-null handle is stopped and nulled [GhydraPlugin.java:startServer]
- dispose() removes port from activeInstances before stopping and nulling handle and calling super.dispose() [GhydraPlugin.java:dispose]

## Side Effects
- Static initializer writes the plugin code-source location to System.err [GhydraPlugin.java:GhydraPlugin]
- Constructor inserts this instance into activeInstances, logs startup and ScriptResource/DevResource property/env state to Msg.info and System.out, and starts the HTTP server via GhydraServerFactory.startForTool [GhydraPlugin.java:GhydraPlugin(PluginTool)]
- startServer() writes startup/error messages to System.out/System.err and Msg.error/Msg.warn, and stops any partially started handle on failure [GhydraPlugin.java:startServer]
- dispose() removes port from activeInstances, stops handle (HTTP server, native decompiler process, program listener), and writes stop message to System.out [GhydraPlugin.java:dispose]

## Verification
- Run: `mvn test`
