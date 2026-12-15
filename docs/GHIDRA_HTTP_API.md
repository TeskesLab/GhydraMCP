# GhydraMCP Ghidra Plugin HTTP API (API_VERSION 3000)

## Overview

<!-- toc -->

- [Overview](#overview)
- [General Concepts](#general-concepts)
  - [Request Format](#request-format)
  - [Authentication (optional)](#authentication-optional)
  - [CORS (opt-in)](#cors-opt-in)
  - [Response Format](#response-format)
  - [Error Responses](#error-responses)
  - [Addressing and Searching](#addressing-and-searching)
  - [Pagination](#pagination)
- [Meta Endpoints](#meta-endpoints)
  - [`GET /plugin-version`](#get-plugin-version)
  - [`GET /info`](#get-info)
  - [`GET /instances`](#get-instances)
  - [`GET /capabilities`](#get-capabilities)
- [Resource Types](#resource-types)
  - [1. Project](#1-project)
  - [2. Program](#2-program)
  - [3. Current Location](#3-current-location)
  - [3.1 Address Inspection](#31-address-inspection)
  - [4. Functions](#4-functions)
  - [5. Symbols & Labels](#5-symbols-labels)
  - [6. Data](#6-data)
  - [6.1 Strings](#61-strings)
  - [6.2 Structs](#62-structs)
  - [6.3 Scalars](#63-scalars)
  - [7. Memory Segments](#7-memory-segments)
  - [8. Memory Access](#8-memory-access)
  - [9. Cross-References (XRefs)](#9-cross-references-xrefs)
  - [10. Analysis](#10-analysis)
  - [11. Scripts (gated)](#11-scripts-gated)
  - [12. Raw Image](#12-raw-image)
  - [13. BSim (signatures)](#13-bsim-signatures)
  - [Unified Search](#unified-search)
  - [Batch Edits](#batch-edits)
  - [Programs by Id](#programs-by-id)
  - [Undo and Redo](#undo-and-redo)
- [Route coverage](#route-coverage)
- [Design Considerations for AI Usage](#design-considerations-for-ai-usage)
- [14. Worker Connections and Native Repositories](#14-worker-connections-and-native-repositories)

<!-- /toc -->

This API provides a Hypermedia-driven interface (HATEOAS) to interact with Ghidra's CodeBrowser, enabling AI-driven and automated reverse engineering workflows. It allows interaction with Ghidra projects, programs (binaries), functions, symbols, data, memory segments, cross-references, and analysis features. Each program open in Ghidra will have its own plugin instance, so all resources are specific to that program.

## General Concepts

### Request Format

- Use standard HTTP verbs:
  - `GET`: Retrieve resources or lists.
  - `POST`: Create new resources.
  - `PATCH`: Modify existing resources partially.
  - `PUT`: Replace existing resources entirely (Use with caution, `PATCH` is often preferred).
  - `DELETE`: Remove resources.
- Request bodies for `POST`, `PUT`, `PATCH` should be JSON (`Content-Type: application/json`).
- Include an optional `X-Request-ID` header with a unique identifier for correlation.

### Authentication (optional)

Authentication is **off by default**. When the plugin was started with a token — `-Dghidra.mcp.auth.token=<secret>` or the environment variable `GHYDRA_AUTH_TOKEN` — every request has to carry it:

```http
Authorization: Bearer <token>
```

A missing or wrong token is answered with `401 Unauthorized` and the error code `AUTH_TOKEN_REQUIRED`. The comparison is constant-time, so a token cannot be probed byte by byte. An `OPTIONS` preflight is **exempt**: a browser cannot attach the header to a preflight, and the real request that follows still has to carry the token.

`GET /capabilities` reports whether a token is required, in `features.auth`.

### CORS (opt-in)

No `Access-Control-*` header is sent unless an origin is named: `-Dghidra.mcp.cors.origin=https://host` or `GHYDRA_CORS_ORIGIN`. The API is unauthenticated and binds all interfaces by default, so a wildcard origin would let any web page the user visits read the whole analysis — and, once preflight works, issue destructive writes.

With an origin configured, the answers carry `Access-Control-Allow-Origin` (that one origin), `Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS`, `Access-Control-Allow-Headers: Content-Type, X-Request-ID, Authorization` and `Access-Control-Max-Age: 3600`. An `OPTIONS` preflight is answered with `204 No Content` either way.

### Response Format

All non-error responses are JSON (`Content-Type: application/json`) containing at least the following keys:

```json
{
  "id": "[correlation identifier]",
  "instance": "[instance url]",
  "success": true,
  "result": Object | Array<Object>,
  "_links": { // Optional: HATEOAS links
    "self": { "href": "/path/to/current/resource" },
    "related_resource": { "href": "/path/to/related" }
    // ... other relevant links
  }
}
```

- `id`: The identifier from the `X-Request-ID` header if provided, or a random opaque identifier otherwise.
- `instance`: The URL of the Ghidra plugin instance that handled the request.
- `success`: Boolean `true` for successful operations.
- `result`: The main data payload, either a single JSON object or an array of objects for lists.
- `_links`: (Optional) Contains HATEOAS-style links to related resources or actions, facilitating discovery.

#### List Responses

List results (arrays in `result`) will typically include pagination information and a total count:

```json
{
  "id": "req-123",
  "instance": "http://localhost:8192",
  "success": true,
  "result": [ ... objects ... ],
  "size": 150, // Total number of items matching the query across all pages
  "offset": 0,
  "limit": 50,
  "_links": {
    "self": { "href": "/functions?offset=0&limit=50" },
    "next": { "href": "/functions?offset=50&limit=50" }, // Present if more items exist
    "prev": { "href": "/functions?offset=0&limit=50" }  // Present if not the first page
  }
}
```

### Error Responses

Errors use appropriate HTTP status codes (4xx, 5xx) and have a JSON payload with an `error` key:

```json
{
  "id": "[correlation identifier]",
  "instance": "[instance url]",
  "success": false,
  "error": {
    "code": "RESOURCE_NOT_FOUND", // Optional: Machine-readable code
    "message": "Descriptive error message"
    // Potentially other details like invalid parameters
  }
}
```

Common HTTP Status Codes:
- `200 OK`: Successful `GET`, `PATCH`, `PUT`, `DELETE`.
- `201 Created`: Successful `POST` resulting in resource creation.
- `204 No Content`: Successful `DELETE` or `PATCH`/`PUT` where no body is returned.
- `400 Bad Request`: Invalid syntax, missing required parameters, invalid data format.
- `401 Unauthorized`: The optional bearer token is missing or wrong (only when one is configured).
- `403 Forbidden`: Authenticated user lacks permission (if implemented).
- `404 Not Found`: Resource or endpoint does not exist, or query yielded no results.
- `405 Method Not Allowed`: HTTP verb not supported for this endpoint.
- `409 Conflict`: A write could not be committed — most often the program is read-only or locked.
  Returned with error code `TRANSACTION_FAILED`.
  A failure that carries its own status keeps it even when it happens inside a transaction: a
  `404` (a struct that does not exist), a `400`, a `409` and a `503` are answered with that
  status, not with `409 TRANSACTION_FAILED`. Only a failure without a status of its own is
  reported as a failed transaction.
- `422 Unprocessable Content`: The request was fine, but the function could not be decompiled
  (error code `DECOMPILE_FAILED`).
- `500 Internal Server Error`: Unexpected error within the Ghidra plugin.

### Addressing and Searching

Resources like functions, data, and symbols often exist at specific memory addresses and may have names.

Names are **fully-qualified** (FQN): the namespace path joined with `::` (e.g. `MyClass::myMethod`, `FOM::SharedMemory::ReadUInt`); members of the global namespace are unprefixed (e.g. `main`). **Breaking:** all name filters below match against the fully-qualified name, and a bare name (no `::`) resolves in the global namespace only (it no longer matches a symbol that lives in some namespace).

- **By Address:** Use the resource's path with the address (hexadecimal, e.g., `0x401000` or `08000004`).
  - Example: `GET /functions/0x401000`
- **Querying Lists:** List endpoints (e.g., `/functions`, `/symbols`, `/data`) support filtering via query parameters:
  - `?addr=[address in hex]`: Find item at a specific address.
  - `?name=[fqn]`: Find item(s) whose fully-qualified name matches exactly (case-sensitive). (`/data` uses `?label=` / `?label_contains=`.)
  - `?name_contains=[substring]`: Find item(s) whose fully-qualified name contains the substring (case-insensitive).
  - `?name_matches_regex=[regex]`: Find item(s) whose fully-qualified name matches the Java-compatible regular expression.

### Pagination

List endpoints support pagination using query parameters:
- `?offset=[int]`: Number of items to skip (default: 0).
- `?limit=[int]`: Maximum number of items to return (default: implementation-defined, e.g., 100).

## Meta Endpoints

### `GET /plugin-version`
Returns the version of the running Ghidra plugin and its API. Essential for compatibility checks by clients like the MCP bridge, which require an exact match against `REQUIRED_API_VERSION` (currently `3000`) at instance-registration time.
```json
{
  "id": "req-meta-ver",
  "instance": "http://localhost:8192",
  "success": true,
  "result": {
    "plugin_version": "v3.0.0", // Example plugin build version
    "api_version": 3000          // Ordinal API version
  },
  "_links": {
    "self": { "href": "/plugin-version" },
    "root": { "href": "/" }
  }
}
```

### `GET /info`
Returns information about the current plugin instance, including details about the loaded program and project.
```json
{
  "id": "req-info",
  "instance": "http://localhost:8192",
  "success": true,
  "result": {
    "isBaseInstance": true,
    "file": "example.exe",
    "architecture": "x86:LE:64:default",
    "processor": "x86",
    "addressSize": 64,
    "creationDate": "2023-01-01T12:00:00Z",
    "executable": "/path/to/example.exe",
    "project": "MyProject",
    "projectLocation": "/path/to/MyProject",
    "serverPort": 8192,
    "serverStartTime": 1672531200000,
    "instanceCount": 1
  },
  "_links": {
    "self": { "href": "/info" },
    "root": { "href": "/" },
    "instances": { "href": "/instances" },
    "program": { "href": "/program" }
  }
}
```

### `GET /instances`
Returns information about all active GhydraMCP plugin instances.
```json
{
  "id": "req-instances",
  "instance": "http://localhost:8192",
  "success": true,
  "result": [
    {
      "port": 8192,
      "url": "http://localhost:8192",
      "type": "base",
      "project": "MyProject",
      "file": "example.exe",
      "_links": {
        "self": { "href": "/instances/8192" },
        "info": { "href": "http://localhost:8192/info" },
        "connect": { "href": "http://localhost:8192" }
      }
    },
    {
      "port": 8193,
      "url": "http://localhost:8193",
      "type": "standard",
      "project": "MyProject",
      "file": "library.dll",
      "_links": {
        "self": { "href": "/instances/8193" },
        "info": { "href": "http://localhost:8193/info" },
        "connect": { "href": "http://localhost:8193" }
      }
    }
  ],
  "_links": {
    "self": { "href": "/instances" },
    "register": { "href": "/registerInstance", "method": "POST" },
    "unregister": { "href": "/unregisterInstance", "method": "POST" },
    "programs": { "href": "/programs" }
  }
}
```

### `GET /capabilities`
What this instance can do: the versions, the feature flags actually in effect and the limits a client has to respect. A client negotiates against this instead of assuming a version; it is additive, so an older plugin answers `404` and the client falls back to `/plugin-version`.
```json
// Example Response Fragment
"result": {
  "plugin_version": "v3.4.0",
  "api_version": 3000,
  "ghidra_version": "12.2",
  "java_version": "21",
  "headless": false,
  "port": 8192,
  "features": {
    "auth": false,
    "patch": true,
    "decompile_snapshot": true,
    "decompile_jobs": true,
    "decompiler_styles": true,
    "struct_suggestions": true,
    "search": true,
    "batch": true,
    "undo": true,
    "programs_by_id": true
    // ... the other flags (scripts, raw_image, bsim, connections, read_only, ...)
  },
  "limits": {
    "max_batch_targets": 200,
    "max_batch_operations": 500,
    "max_decompile_jobs": 32,
    "max_port_attempts": 256,
    "read_timeout_seconds": 900
  }
}
```

The feature flags this change added:

| Feature flag | What it says |
| --- | --- |
| `auth` | a bearer token is configured, so every request needs `Authorization: Bearer` |
| `patch` | `POST /functions/{address}/patch` is served |
| `decompile_snapshot` | the snapshot and diff endpoints are served |
| `decompile_jobs` | the background decompile job endpoints are served |
| `decompiler_styles` | the per-request decompiler style is served |
| `struct_suggestions` | `GET /functions/{address}/struct-suggestions` is served |
| `search` | `GET /search` is served |
| `batch` | `POST /batch` is served |
| `undo` | the undo/redo endpoints are served |
| `programs_by_id` | `GET /programs/{id}` and `DELETE /programs/{id}` are served |

The limits this change added: `max_batch_operations` (the operations one `POST /batch` accepts) and `max_decompile_jobs` (the background jobs the server keeps).

## Resource Types

Each Ghidra plugin instance runs in the context of a single program, so all resources are relative to the current program. The program's details are available through the `GET /info` and `GET /program` endpoints.

### 1. Project

Represents the current Ghidra project, which is a container for programs.

- **`GET /project`**: Get details about the current project (e.g., location, list of open programs within it via links).

### 2. Program

Represents the current binary loaded in Ghidra.

- **`GET /program`**: Get metadata for the current program (e.g., name, architecture, memory layout, analysis status).
  ```json
  // Example Response Fragment for GET /program
  "result": {
    "programId": "myproject:/path/to/mybinary.exe",
    "name": "mybinary.exe",
    "isOpen": true,
    "languageId": "x86:LE:64:default",
    "compilerSpecId": "gcc",
    "imageBase": "0x400000",
    "memorySize": 1048576,
    "analysisComplete": true
  },
  "_links": {
    "self": { "href": "/program" },
    "project": { "href": "/project" },
    "functions": { "href": "/functions" },
    "symbols": { "href": "/symbols" },
    "data": { "href": "/data" },
    "segments": { "href": "/segments" },
    "memory": { "href": "/memory" },
    "xrefs": { "href": "/xrefs" },
    "analysis": { "href": "/analysis" }
  }
  ```

- **`POST /program/save`**: Persist the current program to the project (Ghidra's "Save"). Add `?all=true` to save every open program that has unsaved changes. A program with no changes returns `{ "saved": false, "detail": "no unsaved changes" }`.

### 3. Current Location

Provides information about the current cursor position and function in Ghidra's CodeBrowser.

- **`GET /address`**: Get the current cursor position.
  ```json
  // Example Response
  "result": {
    "address": "0x401000",
    "program": "mybinary.exe"
  },
  "_links": {
    "self": { "href": "/address" },
    "program": { "href": "/program" },
    "memory": { "href": "/memory/0x401000?length=16" },
    "function": { "href": "/functions/0x401000" },
    "decompile": { "href": "/functions/0x401000/decompile" }
  }
  ```

- **`GET /function`**: Get information about the function at the current cursor position.
  ```json
  // Example Response
  "result": {
    "name": "main",
    "address": "0x401000",
    "signature": "int main(int argc, char** argv)",
    "size": 256
  },
  "_links": {
    "self": { "href": "/function" },
    "program": { "href": "/program" },
    "function": { "href": "/functions/0x401000" },
    "decompile": { "href": "/functions/0x401000/decompile" },
    "disassembly": { "href": "/functions/0x401000/disassembly" },
    "variables": { "href": "/functions/0x401000/variables" },
    "xrefs": { "href": "/xrefs?to_addr=0x401000" }
  }
  ```

### 3.1 Address Inspection

What is at this address, in one call.

- **`GET /inspect/address/{address}`**: Everything the address holds. The pieces were all served
  elsewhere — the symbol, the containing function, the data, the instruction, the comments and the
  references — and an agent that landed on an address paid a round trip for each.
  - The whole traversal happens in one read, so the answer is consistent.
  - Every field but the address may be null: an address in the middle of nowhere has no symbol, no
    data and no instruction.
  ```json
  // Example Response Fragment
  "result": {
    "address": "0x401000",
    "addressSpace": "ram",
    "symbol": { "name": "main", "address": "0x401000", "type": "Function", "isPrimary": true },
    "function": { "name": "main", "address": "0x401000", "signature": "int main(int argc, char** argv)" },
    "data": null,
    "instruction": { "address": "0x401000", "bytes": "48895c2408", "mnemonic": "MOV", "operands": "qword ptr [RSP + 0x8], RCX" },
    "comment": "the entry point",
    "eolComment": null,
    "xrefsTo": [ { "fromAddress": "0x402000", "toAddress": "0x401000", "refType": "UNCONDITIONAL_CALL", "fromFunction": "check_input" } ],
    "xrefsFrom": []
  }
  ```

### 4. Functions

Represents functions within the current program. Function names are **fully-qualified** (FQN), including the namespace path (e.g. `FOM::SharedMemory::ReadUInt`); functions in the global namespace are unprefixed (e.g. `main`).

- **`GET /functions`**: List functions. Supports searching (by name/address/regex, all against the FQN) and pagination.
  ```json
  // Example Response Fragment
  "result": [
    { "name": "FUN_08000004", "address": "08000004", "_links": { "self": { "href": "/functions/08000004" } } },
    { "name": "FOM::SharedMemory::ReadUInt", "address": "08001cf0", "_links": { "self": { "href": "/functions/08001cf0" } } }
  ]
  ```
- **`POST /functions`**: Create a function at a specific address. Requires `address` in the request body. Returns the created function resource.
- **`GET /functions/by-name/{fqn}`**: Get a function by its fully-qualified name. The FQN must be URL-encoded (e.g. `FOM::ReadUInt` -> `FOM%3A%3AReadUInt`); a bare name resolves in the global namespace only. `PATCH` and `DELETE` (and the `decompile`/`disassembly`/`variables` sub-resources) are also served under this path.
- **`GET /functions/{address}`**: Get details for a specific function (name, signature, size, stack info, etc.).
  ```json
  // Example Response Fragment for GET /functions/0x4010a0
  "result": {
    "name": "process_data",
    "address": "0x4010a0",
    "signature": "int process_data(char * data, int size)",
    "size": 128,
    "stack_depth": 16,
    "has_varargs": false,
    "calling_convention": "__stdcall"
    // ... other details
  },
  "_links": {
    "self": { "href": "/functions/0x4010a0" },
    "decompile": { "href": "/functions/0x4010a0/decompile" },
    "disassembly": { "href": "/functions/0x4010a0/disassembly" },
    "variables": { "href": "/functions/0x4010a0/variables" },
    "xrefs_to": { "href": "/xrefs?to_addr=0x4010a0" },
    "xrefs_from": { "href": "/xrefs?from_addr=0x4010a0" }
  }
  ```
- **`PATCH /functions/{address}`**: Modify a function. Payload can contain:
  - `name`: New fully-qualified name. `A::B::foo` moves the function into namespace `A::B` (created if absent); a leading `::` (or `Global::`) moves it to the global namespace; a bare name keeps the current namespace.
  - `signature`: Full function signature string (e.g., `void my_func(int p1, char * p2)`).
  - `comment`: Set/update the function's primary comment.
  ```json
  // Example PATCH payload (rename and move into the Crypto namespace)
  { "name": "Crypto::calculate_checksum", "signature": "uint32_t calculate_checksum(uint8_t* buffer, size_t length)" }
  ```
- **`DELETE /functions/{address}`**: Delete the function definition at the specified address.
- **`POST /functions/decompile-batch`**: Decompile a list of functions in one call.
  - Request body: `{ "targets": ["main", "0x401000"], "timeout": 60 }`. Each target is a function name or an address; `timeout` is the decompilation timeout per function, in seconds (default 60).
  - The batch is capped at 200 targets.
  ```json
  // Example Response Fragment
  "result": [
    { "functionName": "main", "functionAddress": "00401000", "decompilation": "int main(void) {...}", "success": true, "errorMessage": null },
    { "functionName": "nope", "functionAddress": null, "decompilation": null, "success": false, "errorMessage": "No function at that address or with that name" }
  ],
  "meta": { "requested": 2, "count": 2 }
  ```
  A target that resolves to nothing comes back as a failed entry: the other targets are still decompiled.

#### Function Sub-Resources

- **`GET /functions/{address}/decompile`**: Get decompiled C-like code for the function.
  - Query Parameters:
    - `?style=[style_name]`: Apply a specific decompiler simplification style (`decompile`, `normalize`, `paramid`, `raw`). An unknown style is a `400 BAD_REQUEST`.
    - `?syntax_tree=true`: Serialize the decompiler's internal token tree into the answer. The syntax tree is **always produced** by the decompiler — this flag only decides whether it is serialized.
    - `?with_addresses=true`: Add the map from the decompiler's line number to the address of the instruction behind that line.
    - `?timeout=[seconds]`: Set a timeout for the decompilation process.
  - The answer carries three fields on top of the decompilation: `style` (the simplification style that produced the output — the one asked for, or the program default), `syntaxTree` (the token tree, when it was asked for) and `addressMap` (the line → address map, when it was asked for). Both extras are `null` when they were not requested, so a client that reads only `decompilation`/`success`/`errorMessage` keeps working.
  ```json
  // Example Response Fragment (without the optional extras)
  "result": {
    "functionName": "process_data",
    "functionAddress": "0x4010a0",
    "decompilation": "int process_data(char *param_1, int param_2)\n{\n  // ... function body ...\n  return result;\n}\n",
    "success": true,
    "errorMessage": null,
    "style": "normalize",
    "syntaxTree": null,
    "addressMap": null
  }
  ```
  With `?syntax_tree=true&with_addresses=true` the two extras are filled in: `syntaxTree` is the
  token tree (`type` — `group` or `token` — with `address`, `text`, `pcode`, `variable` and
  `children`; the tree is cut at 12 levels and 5 000 nodes), and `addressMap` is a list of
  `{ "line": 12, "address": "0x4010b4" }` entries.
  The same options are served under the by-name path: `GET /functions/by-name/{name}/decompile`.
- **`GET /functions/{address}/disassembly`**: Get assembly listing for the function. Supports pagination (`?offset=`, `?limit=`).
  ```json
  // Example Response Fragment
  "result": [
    { "address": "0x4010a0", "mnemonic": "PUSH", "operands": "RBP", "bytes": "55" },
    { "address": "0x4010a1", "mnemonic": "MOV", "operands": "RBP, RSP", "bytes": "4889E5" },
    // ... more instructions
  ]
  ```
- **`GET /functions/{address}/variables`**: List local variables defined within the function. Supports searching by name.
- **`PATCH /functions/{address}/variables/{variable_name}`**: Modify a local variable (rename, change type). Requires `name` and/or `type` in the payload.
- **`GET /functions/{address}/cfg`**: Get the control-flow graph of the function — basic blocks and the edges between them. Built with Ghidra's `SimpleBlockModel`; the whole traversal is performed on the Swing EDT, so it is safe to call while the UI is busy.
  ```json
  // Example Response Fragment
  "result": {
    "function": "process_data",
    "address": "0x4010a0",
    "blocks": [
      { "start": "0x4010a0", "end": "0x4010b7", "size": 24 },
      { "start": "0x4010b7", "end": "0x4010c4", "size": 14 }
      // ... more basic blocks
    ],
    "edges": [
      { "from": "0x4010b7", "to": "0x4010c4", "type": "FALL_THROUGH" },
      { "from": "0x4010b7", "to": "0x4010d8", "type": "CONDITIONAL_JUMP" }
    ],
    "blockCount": 5,
    "edgeCount": 6
  },
  "_links": {
    "self": { "href": "/functions/0x4010a0/cfg" },
    "function": { "href": "/functions/0x4010a0" }
  }
  ```
  `edge.type` is Ghidra's `FlowType` name (`FALL_THROUGH`, `CONDITIONAL_JUMP`, `UNCONDITIONAL_JUMP`, `CALL`, etc.). Edges whose destination block is null are omitted from `edges` entirely.
- **`GET /functions/{address}/pcode`**: Get the decompiled p-code operations for the function. Runs a real decompilation, so it inherits the decompiler's cost.
  - Query Parameters:
    - `?timeout=[seconds]`: Decompiler timeout. Defaults to **60**. Lower it for very large functions to avoid a long stall.
  ```json
  // Example Response Fragment
  "result": {
    "function": "process_data",
    "address": "0x4010a0",
    "operations": [
      { "address": "0x4010a0", "opcode": "INT_RETURN", "output": "return:4", "inputs": ["param1:4", "param2:4"] },
      { "address": "0x4010a4", "opcode": "COPY", "output": "local4:4", "inputs": ["param1:4"] }
      // ... more operations
    ],
    "opCount": 42
  },
  "_links": {
    "self": { "href": "/functions/0x4010a0/pcode" },
    "function": { "href": "/functions/0x4010a0" }
  }
  ```
  `output` is the destination varnode rendered as `<name>:<bytes>`, or `""` when the operation writes nothing. Fails with an error if decompilation does not complete or yields no high function.

Both sub-resources are also served under the by-name path: `GET /functions/by-name/{fqn}/cfg` and
`GET /functions/by-name/{fqn}/pcode`. Function detail responses advertise them via the
`cfg` and `pcode` HATEOAS links.

#### Patching (assemble and write)

Assemble replacement instructions at an address and, on request, write them into the program.
This is the "recompile" half of the decompile/patch loop: decompile a function (with
`?with_addresses=true`, to learn which instruction backs a statement), assemble a
replacement, preview the bytes, then apply it.

- **`POST /functions/{address}/patch`**: Assemble instructions at an address.
  - Request body:
    - `assembly` (**required**): the assembly text, one instruction per line.
    - `dryRun` (optional, **default `true`**): a dry run assembles the text and answers with the bytes, writing nothing. Writing requires an explicit `"dryRun": false` — a body that omits the field is a **dry run**, so an endpoint that can modify a binary never does it because a client left a field out.
  - The answer carries the bytes before and after the patch:
  ```json
  // Example Response (a dry run — nothing was written)
  "result": {
    "address": "0x4010a0",
    "assembly": "mov eax, 1\nret",
    "beforeHex": "b801000000c3",
    "afterHex": "b801000000c3",
    "length": 6,
    "applied": false
  }
  ```
  `applied` is `false` for a dry run and `true` when the bytes were written. Writing happens in one transaction and re-creates the instructions, so the listing matches the new code.
  - Errors: `400 BAD_REQUEST` for an address that does not resolve, an assembly syntax or semantic error, an assembly that produces no bytes, or memory that cannot be read or written.

#### Snapshots and diffs

Keep the last decompilation of a function and compare a later one against it. This makes
iterative reverse engineering reviewable: rename a type, decompile again, and see exactly
which lines changed.

- **`POST /functions/{address}/decompile/snapshot`**: Store the current decompilation.
  - Decompiles with the same options as `GET /functions/{address}/decompile` (`?style=`,
    `?syntax_tree=`, `?with_addresses=`, `?timeout=`) and stores the text with its SHA-256,
    so a later diff can say "unchanged" without comparing the text.
  ```json
  // Example Response
  "result": {
    "functionName": "process_data",
    "functionAddress": "0x4010a0",
    "hash": "9f2c1a4b7e0313ce...",
    "timestamp": 1672531200000,
    "lines": 42
  }
  ```
  - `422 DECOMPILE_FAILED` when the function could not be decompiled: the request was fine, there was simply nothing to snapshot.

- **`GET /functions/{address}/decompile/diff`**: Diff the current decompilation against the stored snapshot.
  - Query Parameters:
    - `?context=[int]`: How many unchanged lines to keep around each change (default: 3).
    - `?style=`, `?syntax_tree=`, `?with_addresses=`, `?timeout=`: as on the decompile endpoint.
  ```json
  // Example Response
  "result": {
    "added": 1,
    "removed": 1,
    "changed": true,
    "truncated": false,
    "lines": [
      { "type": "equal", "text": "  int i = 0;", "beforeLine": 12, "afterLine": 12 },
      { "type": "remove", "text": "  local_8 = 0;", "beforeLine": 13 },
      { "type": "add", "text": "  local_8 = 1;", "afterLine": 13 }
    ],
    "previousHash": "9f2c1a4b7e0313ce...",
    "currentHash": "1d0e77b4c25a9f83...",
    "previousTimestamp": 1672531200000
  }
  ```
  Each line carries `type` (`equal`, `add` or `remove`), `text` and the line number it has in the snapshot (`beforeLine`) and in the current text (`afterLine`); a line that only exists on one side carries only that side's number. `changed` compares the SHA-256 of the two full texts, so it is `true` even when the difference lies beyond the 5,000-line cap of the diff; `truncated` is `true` when either side hit that cap, in which case `lines` can be empty while `changed` is `true`.
  - `404 SNAPSHOT_NOT_FOUND` when no snapshot is stored for that function — take one first.
  - `422 DECOMPILE_FAILED` when the function cannot be decompiled now.

#### Background decompile jobs

Run a decompilation without holding the request open for it.

- **`POST /functions/{address}/decompile/jobs`**: Start a decompilation in the background.
  - Takes the same options as the decompile endpoint (`?style=`, `?syntax_tree=`,
    `?with_addresses=`, `?timeout=`).
  - Answers `202 Accepted` with the job handle:
  ```json
  // Example Response
  "result": {
    "jobId": "0f1c8a52-6d3b-4a1e-9f77-2c5b9d0e1a44",
    "status": "running"
  }
  ```
- **`GET /decompile/jobs/{jobId}`**: The state of the job.
  - `status` is `running`, `cancelling`, `done` or `failed`. A finished job also carries `error` (why it failed) and `result` (the decompilation, when it succeeded).
  ```json
  // Example Response
  "result": {
    "jobId": "0f1c8a52-6d3b-4a1e-9f77-2c5b9d0e1a44",
    "status": "done",
    "result": {
      "functionName": "process_data",
      "functionAddress": "0x4010a0",
      "decompilation": "int process_data(...) {...}",
      "success": true
    }
  }
  ```
- **`POST /decompile/jobs/{jobId}/cancel`**: Ask a running job to stop.
  ```json
  // Example Response
  "result": { "jobId": "0f1c8a52-6d3b-4a1e-9f77-2c5b9d0e1a44", "cancelRequested": true }
  ```
- `404 JOB_NOT_FOUND` when the id is unknown — for the status endpoint and for the cancel endpoint alike.
- The server keeps a bounded number of jobs (`limits.max_decompile_jobs` in `GET /capabilities`); the finished ones are dropped first, then the oldest ids.

#### Struct suggestions

The struct layout the memory accesses of a function suggest — the programmatic form of
Ghidra's "auto create structure".

- **`GET /functions/{address}/struct-suggestions`**: The suggested layout.
  - Every `LOAD`/`STORE` whose address is a base pointer plus a constant offset is grouped by that base, and the offsets become candidate fields. It is a heuristic, so the answer is a suggestion list, not a created type.
  ```json
  // Example Response
  "result": {
    "function": { "name": "process_data", "address": "0x4010a0" },
    "suggestions": [
      {
        "base": "local_8",
        "totalSize": 16,
        "accesses": 5,
        "fields": [
          { "offset": 0, "size": 4, "accesses": 3, "typeHint": "int" },
          { "offset": 8, "size": 8, "accesses": 2, "typeHint": "pointer" }
        ]
      }
    ]
  }
  ```
  `base` is the name of the variable when the base has one, otherwise `register:<address>`, `constant:0x…` or `varnode:<address>+<size>`. Each field carries the `offset`, the `size` in bytes, the number of `accesses` and a `typeHint`.
  - `404 NO_DECOMPILATION` when the decompiler produced nothing for the function, so there are no accesses to group.

These four groups are served under the by-address path only; there is no by-name variant.

### 5. Symbols & Labels

Represents named locations (functions, data, labels).

- **`GET /symbols`**: List all symbols in the program. Supports searching (by name/address/regex) and pagination. Can filter by type (`?type=function`, `?type=data`, `?type=label`).
- **`POST /symbols`**: Create or rename a symbol at a specific address. Requires `address` and `name` in the payload. If a symbol exists, it's renamed; otherwise, a new label is created.
- **`GET /symbols/{address}`**: Get details of the symbol at the specified address.
- **`PATCH /symbols/{address}`**: Modify properties of the symbol (e.g., set as primary, change namespace). Payload specifies changes.
- **`DELETE /symbols/{address}`**: Remove the symbol at the specified address.

### 6. Data

Represents defined data items in memory.

- **`GET /data`**: List data items, with pagination and filters:
  - `?label=[string]`: exact label (name) match.
  - `?label_contains=[string]`: label substring match (case-insensitive).
  - `?type=[string]`: filter by data type (`string`, `dword`, etc.).
  - `?addr=[hex]`: look up a single address; returns defined data first, falling back to a label symbol when no defined data exists there.
  - (The `data_list` bridge tool and `ghydra data list` expose `label`/`label_contains` as `name`/`name_contains`.)
- **`POST /data`**: Define a new data item. Requires `address`, `type`, and optionally `size` or `length` in the payload.
- **`GET /data/{address}`**: Get details of the data item at the specified address (type, size, value representation).
- **`PATCH /data/{address}`**: Modify a data item (e.g., change `name`, `type`, `comment`). Payload specifies changes.
- **`DELETE /data/{address}`**: Undefine the data item at the specified address.

### 6.1 Strings

Provides access to string data in the binary.

- **`GET /strings`**: List all defined strings in the binary. Supports pagination and filtering.
  - Query Parameters:
    - `?offset=[int]`: Number of strings to skip (default: 0).
    - `?limit=[int]`: Maximum number of strings to return (default: 2000).
    - `?filter=[string]`: Only include strings containing this substring (case-insensitive).
  ```json
  // Example Response
  "result": [
    {
      "address": "0x00401234",
      "value": "Hello, world!",
      "length": 14,
      "type": "string",
      "name": "aHelloWorld"
    },
    {
      "address": "0x00401250",
      "value": "Error: could not open file",
      "length": 26,
      "type": "string",
      "name": "aErrorCouldNotO"
    }
  ],
  "_links": {
    "self": { "href": "/strings?offset=0&limit=10" },
    "next": { "href": "/strings?offset=10&limit=10" }
  }
  ```

### 6.2 Structs

Provides functionality for creating and managing struct (composite) data types.

- **`GET /structs`**: List all struct data types in the program. Supports pagination and filtering.
  - Query Parameters:
    - `?offset=[int]`: Number of structs to skip (default: 0).
    - `?limit=[int]`: Maximum number of structs to return (default: 100).
    - `?category=[string]`: Filter by category path (e.g. "/winapi").
  ```json
  // Example Response
  "result": [
    {
      "name": "MyStruct",
      "path": "/custom/MyStruct",
      "size": 16,
      "numFields": 4,
      "category": "/custom",
      "description": "Custom data structure"
    },
    {
      "name": "FileHeader",
      "path": "/FileHeader",
      "size": 32,
      "numFields": 8,
      "category": "/",
      "description": ""
    }
  ],
  "_links": {
    "self": { "href": "/structs?offset=0&limit=100" },
    "program": { "href": "/program" }
  }
  ```

- **`GET /structs?name={struct_name}`**: Get detailed information about a specific struct including all fields.
  ```json
  // Example Response for GET /structs?name=MyStruct
  "result": {
    "name": "MyStruct",
    "path": "/custom/MyStruct",
    "size": 16,
    "category": "/custom",
    "description": "Custom data structure",
    "numFields": 4,
    "fields": [
      {
        "name": "id",
        "offset": 0,
        "length": 4,
        "type": "int",
        "typePath": "/int",
        "comment": "Unique identifier"
      },
      {
        "name": "flags",
        "offset": 4,
        "length": 4,
        "type": "dword",
        "typePath": "/dword",
        "comment": ""
      },
      {
        "name": "data_ptr",
        "offset": 8,
        "length": 4,
        "type": "pointer",
        "typePath": "/pointer",
        "comment": "Pointer to data"
      },
      {
        "name": "size",
        "offset": 12,
        "length": 4,
        "type": "uint",
        "typePath": "/uint",
        "comment": ""
      }
    ]
  },
  "_links": {
    "self": { "href": "/structs?name=MyStruct" },
    "structs": { "href": "/structs" },
    "program": { "href": "/program" }
  }
  ```

- **`POST /structs/create`**: Create a new struct data type.
  - Request Payload:
    - `name`: Name for the new struct (required).
    - `category`: Category path (optional, defaults to root).
    - `description`: Description for the struct (optional).
  ```json
  // Example Request Payload
  {
    "name": "NetworkPacket",
    "category": "/network",
    "description": "Network packet structure"
  }

  // Example Response
  "result": {
    "name": "NetworkPacket",
    "path": "/network/NetworkPacket",
    "category": "/network",
    "size": 0,
    "message": "Struct created successfully"
  }
  ```

- **`POST /structs/addfield`**: Add a field to an existing struct.
  - Request Payload:
    - `struct`: Name of the struct to modify (required).
    - `fieldName`: Name for the new field (required).
    - `fieldType`: Data type for the field (required, e.g. "int", "char", "pointer").
    - `offset`: Specific offset to insert field (optional, appends to end if not specified).
    - `comment`: Comment for the field (optional).
  ```json
  // Example Request Payload
  {
    "struct": "NetworkPacket",
    "fieldName": "header",
    "fieldType": "dword",
    "comment": "Packet header"
  }

  // Example Response
  "result": {
    "struct": "NetworkPacket",
    "fieldName": "header",
    "fieldType": "dword",
    "offset": 0,
    "length": 4,
    "structSize": 4,
    "message": "Field added successfully"
  }
  ```

- **`POST /structs/updatefield`**: Update an existing field in a struct (rename, change type, or modify comment).
  - Request Payload:
    - `struct`: Name of the struct to modify (required).
    - `fieldOffset` OR `fieldName`: Identify the field to update (one required).
    - `newName`: New name for the field (optional).
    - `newType`: New data type for the field (optional).
    - `newComment`: New comment for the field (optional).
    - At least one of `newName`, `newType`, or `newComment` must be provided.
  ```json
  // Example Request Payload - rename a field
  {
    "struct": "NetworkPacket",
    "fieldName": "header",
    "newName": "packet_header",
    "newComment": "Updated packet header field"
  }

  // Example Request Payload - change type by offset
  {
    "struct": "NetworkPacket",
    "fieldOffset": 0,
    "newType": "qword"
  }

  // Example Response
  "result": {
    "struct": "NetworkPacket",
    "offset": 0,
    "originalName": "header",
    "originalType": "dword",
    "originalComment": "Packet header",
    "newName": "packet_header",
    "newType": "dword",
    "newComment": "Updated packet header field",
    "length": 4,
    "message": "Field updated successfully"
  }
  ```

- **`POST /structs/delete`**: Delete a struct data type.
  - Request Payload:
    - `name`: Name of the struct to delete (required).
  ```json
  // Example Request Payload
  {
    "name": "NetworkPacket"
  }

  // Example Response
  "result": {
    "name": "NetworkPacket",
    "path": "/network/NetworkPacket",
    "category": "/network",
    "message": "Struct deleted successfully"
  }
  ```

### 6.3 Scalars

Search for scalar (constant) values in instructions, like Ghidra's "Search For Scalars".

- **`GET /scalars`**: Find occurrences of a specific scalar value in instruction operands.
  - Query Parameters:
    - `?value=[int]`: **Required.** Value to search for (hex `0x...` / `-0x...`, or decimal).
    - `?in_function=[string]`: Only matches inside functions whose name contains this substring (case-insensitive). On a large program this is much faster: it scans only the matching functions instead of every instruction.
    - `?to_function=[string]`: Only matches where the instruction feeds a nearby call (within ~10 instructions) to a function whose name contains this substring. Useful for finding a specific argument passed to a function.
    - `?offset=[int]`: Pagination offset (default: 0).
    - `?limit=[int]`: Maximum results to return (default: 100).
  - `meta.scanTruncated` is `true` when an unfiltered or `to_function` scan hit its time budget before finishing (large programs). Results are then partial; narrow with `in_function` or a more specific value for completeness.
  ```json
  // Example Response for GET /scalars?value=0&to_function=memset
  "result": [
    {
      "address": "00401234",
      "value": 0,
      "hexValue": "0x0",
      "bitLength": 32,
      "signed": false,
      "operandIndex": 1,
      "instruction": "PUSH 0x0",
      "inFunction": "main",
      "inFunctionAddress": "00401200",
      "toFunction": "memset",
      "toFunctionAddress": "00402000"
    }
  ],
  "meta": { "offset": 0, "limit": 100, "returned": 1, "scanTruncated": false },
  "_links": {
    "self": { "href": "/scalars?value=0&to_function=memset&offset=0&limit=100" },
    "program": { "href": "/program" }
  }
  ```

### 7. Memory Segments

Represents memory blocks/sections defined in the program. 

- **`GET /segments`**: List all memory segments (e.g., `.text`, `.data`, `.bss`).
- **`GET /segments/{segment_name}`**: Get details for a specific segment (address range, permissions, size).

### 8. Memory Access

Provides raw memory access. 

- **`GET /memory/{address}`**: Read bytes from memory.
  - Query Parameters:
    - `?length=[bytes]`: Number of bytes to read (required, max limit applies).
    - `?format=[hex|base64|string]`: How to encode the returned bytes (default: hex).
  ```json
  // Example Response Fragment for GET /programs/proj%3A%2Ffile.bin/memory/0x402000?length=16&format=hex
  "result": {
    "address": "0x402000",
    "length": 16,
    "format": "hex",
    "bytes": "48656C6C6F20576F726C642100000000" // "Hello World!...."
  }
  ```
- **`PATCH /memory/{address}`**: Write bytes to memory. Requires `bytes` (in specified `format`) and `format` in the payload. Use with extreme caution.

### 9. Cross-References (XRefs)

Provides information about references to/from addresses.

- **`GET /xrefs`**: Search for cross-references. Supports pagination.
  - Query Parameters (at least one required):
    - `?to_addr=[address]`: Find references *to* this address.
    - `?from_addr=[address]`: Find references *from* this address or within the function/data at this address.
    - `?type=[CALL|READ|WRITE|DATA|POINTER|...]`: Filter by reference type.
- **`GET /functions/{address}/xrefs`**: Convenience endpoint, equivalent to `GET /xrefs?to_addr={address}` and potentially `GET /xrefs?from_addr={address}` combined or linked.
- **`GET /xrefs/to-name/{name}`**: Get the references to a symbol, found by name. The name is URL-encoded.
  - A bare name matches every namespace; a qualified name (`NS::foo`) matches that namespace only.
  - A name that resolves to nothing is a 404 with the code `SYMBOL_NOT_FOUND` — not an empty list.
  - It takes `?offset=` and `?limit=`: the page is cut before the references become DTOs, and `total` is the count of all of them.
  ```json
  // Example Response Fragment
  "result": {
    "name": "strlen",
    "symbols": [ { "name": "strlen", "address": "08001cf0", "type": "Function", "isPrimary": true } ],
    "references": [
      { "fromAddress": "08002a40", "toAddress": "08001cf0", "refType": "UNCONDITIONAL_CALL", "fromFunction": "process_data" }
    ],
    "total": 1
  }
  ```

### 10. Analysis

Provides access to Ghidra's analysis results.

- **`GET /analysis`**: Get information about the analysis status and available analyzers.
  ```json
  // Example Response
  "result": {
    "program": "mybinary.exe",
    "analysis_enabled": true,
    "available_analyzers": [
      "Function Start Analyzer",
      "Basic Block Model Analyzer",
      "Reference Analyzer",
      "Call Convention Analyzer",
      "Data Reference Analyzer",
      "Decompiler Parameter ID",
      "Stack Analyzer"
    ]
  },
  "_links": {
    "self": { "href": "/analysis" },
    "program": { "href": "/program" },
    "analyze": { "href": "/analysis", "method": "POST" },
    "callgraph": { "href": "/analysis/callgraph" }
  }
  ```

- **`POST /analysis`**: Trigger a full or partial re-analysis of the program.
  ```json
  // Example Response
  "result": {
    "program": "mybinary.exe",
    "analysis_triggered": true,
    "message": "Analysis initiated on program"
  }
  ```

- **`GET /analysis/callgraph`**: Retrieve the function call graph.
  - Query Parameters:
    - `?function=[function_name]`: Start the call graph from this function (default: entry point).
    - `?max_depth=[int]`: Maximum depth of the call graph (default: 3).
  ```json
  // Example Response
  "result": {
    "root": "main",
    "root_address": "0x401000",
    "max_depth": 3,
    "nodes": [
      {
        "id": "0x401000",
        "name": "main",
        "address": "0x401000",
        "depth": 0,
        "_links": {
          "self": { "href": "/functions/0x401000" }
        }
      },
      // ... more nodes
    ],
    "edges": [
      {
        "from": "0x401000",
        "to": "0x401100",
        "type": "call",
        "call_site": "0x401050"
      },
      // ... more edges
    ]
  }
  ```

- **`GET /analysis/callers/{address}`**: The functions that call the function at this address.
- **`GET /analysis/callees/{address}`**: The functions the function at this address calls.
  - Both take `?offset=` and `?limit=`; `result` is the page and `meta.total` the count.
  ```json
  // Example Response Fragment
  "result": [
    { "name": "main", "address": "0x401000", "signature": "int main(int argc, char** argv)" }
  ]
  ```

- **`GET /analysis/call-path`**: How one function reaches another. The call graph says who calls
  whom; this says which chain of calls goes from A to B.
  - Query Parameters:
    - `?from=[address_or_name]`: Where the path starts (required).
    - `?to=[address_or_name]`: Where the path must end (required).
    - `?max_depth=[int]`: How many hops the search may take (default: 8, at most 16).
  - Each end is an address or a function name; an address inside a function body resolves to the
    function that holds it.
  - The path returned is the **shortest** one Ghidra knows about. When there is none, the answer
    says how many functions were explored and why the search gave up.
  ```json
  // Example Response
  "result": {
    "found": true,
    "depth": 2,
    "maxDepth": 8,
    "from": { "name": "main", "address": "00401000" },
    "to": { "name": "strcmp", "address": "08001cf0" },
    "path": [
      { "name": "main", "address": "00401000" },
      { "name": "check_input", "address": "00401100" },
      { "name": "strcmp", "address": "08001cf0" }
    ],
    "visited": 14,
    "reason": null
  }
  ```

- **`GET /analysis/dataflow`**: Perform data flow analysis starting from a specific address.
  - Query Parameters:
    - `?address=[address]`: Starting address for data flow analysis (required).
    - `?direction=[forward|backward]`: Direction of data flow analysis (default: forward).
    - `?max_steps=[int]`: Maximum number of steps to analyze (default: 50).
  ```json
  // Example Response
  "result": {
    "start_address": "0x401050",
    "direction": "forward",
    "max_steps": 50,
    "steps": [
      {
        "address": "0x401050",
        "instruction": "MOV EAX, [RBP+0x8]",
        "description": "Starting point of data flow analysis"
      },
      // ... more steps
    ]
  }
  ```

### 11. Scripts (gated)

Run Ghidra scripts via the API, for multi-stage or batch operations (mass rename, signature transfer, etc.).

**Disabled by default** because running a script is arbitrary code execution. Enable on the server with `-Dghidra.dev.allowScripts=true` or env `GHYDRA_ALLOW_SCRIPTS=1`; otherwise these return `403 SCRIPTS_DISABLED`. Only enable in a trusted/dev environment.

- **`GET /scripts`**: List runnable scripts (name, path, category) from the enabled source directories.
- **`POST /scripts/run`**: Run a script and return its captured output.
  - Body (provide one of `name` or `source`):
    - `{ "name": "MyScript.java" }` / `{ "name": "Probe.py" }`: run an existing script by file name; the extension picks the provider.
    - `{ "source": "...", "language": "java" }`: compile and run ad-hoc Java `GhidraScript` source (must declare `public class <Name> extends GhidraScript`; the temp file is named after the class and removed after).
    - `{ "source": "println('PYGHIDRA_OK ' + currentProgram.getName())", "language": "python", "filename": "probe.py" }`: run a temporary **`.py`** file with the PyGhidra/Python 3 provider explicitly selected, regardless of Jython provider order or script metadata. Python 3 needs an initialized PyGhidra runtime (`pyghidraRun`); installing the extension alone does not initialize it.
    - `"args": ["a", "b"]` (optional): passed to the script (`getScriptArgs()`).
  - **Runtime selection**: `language` is `"java"` (default) or `"python"` / `"python3"` / `"pyghidra"`. An explicit `language` wins; otherwise a `filename` ending in `.py` selects Python 3 and `.java` selects Java. `filename` also preserves the original name for ad-hoc source.
  - Ad-hoc Python files use a unique temporary directory, retain the requested basename, and are removed after execution. An existing user script with that name is not overwritten.
  - Runs with the current program as `currentProgram`; use `println(...)` for output.
  - On Ghidra 12+, nonempty script error output sets `result.success` to `false` and is returned in `result.error`; partial standard output remains in `result.output`. This includes Python exceptions that older PyGhidra versions print instead of propagating to Java. Ghidra 11 retains its legacy execution API: messages routed only to its console/logger cannot be captured through a separate error writer.
  ```json
  // Example Response (ad-hoc Python 3)
  "result": {
    "script": "probe.py",
    "output": "PYGHIDRA_OK cmd.exe\n",
    "success": true,
    "error": null
  }
  ```

### 12. Raw Image

Defines a `RawImage` data type at an address so a captured framebuffer renders inline in Ghidra's Listing view instead of as an opaque byte blob.

- **`POST /raw-image/define`**: Create a `RawImage` data item at the given address. Clears any code units overlapping the target range and creates the data in a single transaction, so a failure leaves the Listing unchanged.
  - Body:
    - `address` (**required**): where the image data starts. Accepts the same forms as every other endpoint (`0x401000`, bare hex, `space::offset`).
    - `width`, `height` (**required**): image dimensions in pixels. Must both be positive.
    - `format` (optional, default `"RGB565"`): one of `RGB565`, `RGB888`, `ARGB8888`, `RGB332`, `ARGB4444`, `1bpp`, `2bpp`, `4bpp`, `8bpp`. The `1bpp`/`2bpp`/`4bpp`/`8bpp` forms accept the descriptive aliases `1bpp_monochrome`, `2bpp_grayscale`, `4bpp_grayscale`, `8bpp_grayscale`.
    - `endian` (optional, default `"little"`): `little` or `big`. Only `big` is recorded on the data; `little` is the absence of the setting.
  - The data length is derived from the format's bits-per-pixel: `ceil(width * height * bpp / 8)`.
  ```json
  // POST /raw-image/define
  // { "address": "0x401000", "width": 320, "height": 240, "format": "ARGB8888", "endian": "big" }
  "result": {
    "address": "0x401000",
    "width": 320,
    "height": 240,
    "format": "ARGB8888",
    "bytes": 307200,
    "message": "RawImage defined: 320x240 ARGB8888 at 0x401000 (307200 bytes)"
  },
  "_links": {
    "self": { "href": "/raw-image/define" },
    "memory": { "href": "/memory/0x401000" }
  }
  ```
  Errors: `400 BAD_REQUEST` for a missing address, non-positive dimensions, or an unknown format. A transaction failure — most commonly that the program is read-only or locked — returns `409 TRANSACTION_FAILED`.

- **`POST /raw-image/cleanup`**: Remove RawImage data items created by the endpoint above. Clearing a code unit leaves the underlying bytes **undefined** again — it does not delete them.
  - Body (provide exactly one mode):
    - `{ "address": "0x401000" }`: clear the single RawImage at that address.
    - `{ "all": true }`: sweep every RawImage data item in the program. An empty body is treated as `all`.
  - **Atomic.** Target collection and clearing happen inside one transaction, so the set cannot drift between the read and the write, and a failure part-way through a sweep rolls the whole thing back.
  - **Idempotent.** Cleaning up when nothing is defined is *not* an error — it reports `removed: 0`.
  ```json
  // POST /raw-image/cleanup  { "address": "0x401000" }
  "result": {
    "mode": "single",
    "address": "0x401000",
    "removed": 1,
    "bytes": 307200,
    "addresses": ["0x401000"],
    "addressesTruncated": false,
    "message": "Cleared 1 RawImage data item(s), 307200 bytes"
  },
  "_links": {
    "self": { "href": "/raw-image/cleanup" },
    "define": { "href": "/raw-image/define", "method": "POST" }
  }
  ```
  `addresses` is capped at 100 entries so a whole-program sweep stays bounded; when the cap bites, `addressesTruncated` is `true` and `removed`/`bytes` still reflect the full sweep.

  Errors: `400 BAD_REQUEST` if `address` is unparseable, or if data is defined there that is **not** a RawImage (the message names the actual type) — this guard prevents clearing an unrelated data item. An empty `addresses` array in single mode means nothing was defined at that address.

### 13. BSim (signatures)

Signature similarity across a corpus. BSim is a Ghidra **feature**, not a plugin
API, so its availability is discovered by loading the class: a build may ship
without it. The database is configuration — `-Dghidra.bsim.database=<path>` or
`GHYDRA_BSIM_DATABASE=<path>` — and it is a **local H2 file**, created on first
ingest. Nothing here talks to a server.

`GET /capabilities` carries the flags this surface answers to: `features.bsim`
(engine present), `features.bsim_ingest` (a database is named),
`features.bsim_query` (the database exists), `features.bsim_apply_names`.

#### `GET /bsim/status`

- **`available`**: the signature engine is on this build's classpath.
- **`database`**: the configured path, or `null`.
- **`database_exists`**: the H2 file is on disk. Checked through the suffixes H2
  actually uses — `<path>.mv.db` (and the older `.h2.db`) — because the bare path
  a database is *named* by is never the file it lives in. Measured: a 120 KB
  database created by an ingest was reported missing when only the bare path was
  checked.
- **`ready`**: a query is possible (engine + a named database).
- **`can_ingest`**: an ingest is possible (engine + a named database; the file is
  created if absent).
- **`reason`**: what is missing, in the terms of the command that fixes it.

```json
"result": {
  "available": true,
  "database": "C:\\tmp\\sig.bsim",
  "database_exists": true,
  "ready": true,
  "can_ingest": true,
  "reason": null
}
```

#### `POST /bsim/ingest`

Generate signatures for the **open program** and insert them into the configured
database, creating it when it does not exist.

| Query parameter | Meaning |
| --- | --- |
| `max_functions` | How many functions to scan at most. **Absent = 5 000** (the default), `0` = everything, and anything above 200 000 is clamped to it. The answer reports `functions_cap` and `capped`. |
| `track_call_graph` | `true` records the call graph. **Default `false`**; with it, `where.exe` ingested 189 functions. |

The answer reports `discovered_functions`, `scanned_functions`,
`skipped_functions`, `described_functions`, `inserted_functions`,
`inserted_executables`, `created`, `seconds`, `functions_cap` (null when the
caller asked for everything) and `capped` (true when the cap stopped the scan —
a partial ingest is not the whole program). `repository` and `path` carry
`location_reason` when the program has not been saved to a project. Measured on Ghidra 12.2:
`where.exe` → **94 functions inserted in 3.1 s** into a 120 KB database.

Re-ingesting a program that is already there is **not a failure**: BSim
deduplicates by executable fingerprint, and the answer says
`success: true, already_present: true, inserted_functions: 0`.

> **The call graph is off by default.** A similarity query does not need it and it
> makes the database bigger, so it is opt-in. When asked for it works: measured,
> `where.exe` ingests **189 functions** into a call-graph database. An earlier
> version of this note claimed a call-graph database rejects the insert with a
> duplicate `callgraphtable(src,dest)` key — that was a bug on our side, not a
> limit of H2. The call-graph records have to be sorted before the insert, the way
> Ghidra's own `AddProgramToH2BSimDatabaseScript` does
> (`listAllFunctions().forEachRemaining(fd -> fd.sortCallgraph())`). They are
> sorted now.

Failure codes: `BSIM_DISABLED`, `BSIM_NO_DATABASE`, `BSIM_NO_PROGRAM`,
`BSIM_CREATE_FAILED`, `BSIM_INIT_FAILED`, `BSIM_SCAN_FAILED`,
`BSIM_INSERT_FAILED`, `BSIM_INGEST_FAILED`.

#### `GET /bsim/query`

Which stored functions look like **one function of the open program**.

| Query parameter | Meaning |
| --- | --- |
| `address` | The function address (one of `address`/`name`) |
| `name` | The function name (when no address is given) |
| `min_similarity` | Similarity floor 0..1 (absent = 0.7) |
| `min_significance` | Significance floor (absent = 0) |
| `max_matches` | How many matches to return (absent = 10, cap 200) |
| `executable` | Exact stored executable name |
| `architecture` | Exact stored Ghidra language ID |
| `compiler` | Exact stored compiler-specification ID |
| `categories` | JSON text object of category name → nonempty string value |

Each match carries `function`, `address`, `executable`, `path`, `similarity` and
`significance` — **BSim's own numbers**, and the answer's `method` line says a
match is a lead, not an identification. An empty answer states the threshold it
used (`"no stored function is at least 0.8 similar (threshold used)"`), so
"not in the corpus" cannot be mistaken for "the search was narrowed".

Metadata predicates combine with AND inside native BSim before `max_matches`
is applied. For example, URL-encode `categories={"Library":"codec","Version":"1.0"}`.
Only one value per category is accepted; duplicate keys, malformed objects,
unknown categories and unavailable native filters are rejected, never ignored.
The result's `filters` describes the predicates used; `available_categories`
lists the category names configured by the database. An empty scoped result
does not establish absence outside that scope. Filter parameters may not be
repeated.
Filtering supports native H2 and PostgreSQL backends. Elasticsearch and unknown
backends reject nonempty filters. Invalid predicates return HTTP 400
`BSIM_FILTER_INVALID`; unavailable native filter support returns HTTP 400
`BSIM_FILTER_UNSUPPORTED`.


Rows also carry an opaque `match_id`, `executable_md5`, `repository_url`,
`architecture`, `compiler`, and `reference_available`. Repository URLs contain no
userinfo/query/fragment; unusable identities cannot be resolved automatically.
Selections bind the source program/function/modification and originating profile.
The newest 256 rows survive only in that worker process.

#### `GET /bsim/overview` and `GET /bsim/batch-query`

Both require the profile's `query` grant and never apply annotations. They share
one native database/generator/query context for their source functions, with the
same thresholds and exact metadata filters as `/bsim/query`.

Overview takes `offset=0`, `max_functions=50` (1..100) and `max_matches=1` (1..10).
Batch requires `addresses`, JSON text containing 1..100 unique exact entry-point
address strings, and defaults to `max_matches=3`. Batch text is capped at 16384
characters; source-count × max-matches must be at most 200 in either mode.
The server allows up to 512 KiB for the combined HTTP request line and headers
to carry URL-encoded batch/filter text; JSON and source limits remain unchanged.
Any reverse proxy must also allow the encoded request size.
Both accept optional `expected_program` (the returned opaque `source_program_id`)
and `expected_modification`. They validate the exact in-memory Program instance
and source stamp, not its name or path; mismatches return `BSIM_MATCH_STALE`.
Overview Next carries both guards. Offset queries without guards are fresh,
unbound searches; a nonzero offset with `expected_modification` but no
`expected_program` is refused as `BSIM_BATCH_INVALID`, as are invalid batch/bounds.

Results include `mode`, `program`, `source_program_id`, `source_modification`, `filters`,
`available_categories`, thresholds, `scanned`, `searched`, `complete` and
per-source `results`: qualified `source_address`, function FQN, source stamp, success,
status (`matched`, `no_match`, `skipped`, `error`), candidate `matches`, returned
count and completeness, with an explicit reason/code where applicable. Candidate
rows have the existing reusable match IDs, bound independently to each source.
Overview also returns `offset`, `max_functions`, `next_offset` and `has_more`;
its next link carries both guards and query scope. Ranking is page-local by best
similarity/significance, not an unseen whole-program ranking. Missing signatures,
errors, skips, pagination and truncated candidates cannot prove global absence.
An omitted native source group is an incomplete per-source `error` with code
`BSIM_QUERY_UNVERIFIED`, not evidence of `no_match`.

#### Selected-match comparison

- `GET /bsim/matches/{match_id}?profile=ID&max_code_lines=1000` returns
  `{selection,target}`: exact candidate metadata and a consistent detached target
  function snapshot. Unknown/evicted IDs fail; changed/closed/other active targets
  fail with `BSIM_MATCH_STALE`. The wrong corpus profile cannot replay an ID.
- `GET /repositories/inspect-match` on the reference worker accepts flat queries
  `profile`, `match_id`, `repository_url`, `executable_md5`, `address`, optional
  `function`, `version=-1`, `max_code_lines=1000`. It opens only an approved
  repository binding at a concrete stored version, verifies MD5 and exact address,
  and returns `{match_id,identity_verified,profile,path,version,snapshot}`.
  No active selection, checkout, save or retained program cache is changed.
- `GET /bsim/matches/{match_id}/validate?profile=ID` rechecks the source after
  reference I/O and returns `{valid:true,match_id}` or a stale-selection error.

Snapshots contain program identity, qualified function address/FQN, prototype,
parameters, return type, calling convention, variadic flag, comment, a recursive
type graph, code completeness and a modification stamp. Type graphs stop at
256 nodes/depth16/4096 shape entries; code limits are 1..10000 lines per function.
Missing/truncated evidence is explicitly incomplete. Decompilation stays off EDT.
Snapshots also include `instructions`: native decoded `rows` (qualified address,
mnemonic, operand strings/types, raw hex bytes and length), `complete`, `error`,
`limit=1000`, `body_bytes` and `decoded_bytes`. The listing is detached under the
same program modification stamp; undefined bytes, partial decoding or the cap
make it incomplete. Capture remains available when C decompilation fails.

`bsim_compare_match` / `ghydra bsim compare-match` compose these read-only GETs
into `comparison.instructions` address-paired sequence alignment plus textual
C/signature/type differences and unapplied previews. Instruction rows are
equal/changed/inserted/deleted; raw operands/bytes are never normalized away.
Cross-language listings are `not_comparable`; missing/truncated listings cannot
establish equality. This is not native CodeDiffPlugin correlation or a semantic
equivalence proof. Application remains a separate prepare/apply flow.

#### Explicit selected-match signature/type application

- `GET /bsim/matches/{match_id}/selection?profile=ID` returns the exact selected
  identity without decompilation; preparation does not depend on truncated C.
- `GET /repositories/export-match` accepts the selected identity/profile queries
  used by inspection, with optional concrete `version` (`-1` selects latest).
  It verifies the reference and exports its native signature/dependency types
  without activation, checkout or mutation.
- `POST /bsim/matches/{match_id}/prepare-apply?profile=ID` accepts JSON
  `{"reference": EXPORT_RESULT}`. It validates the exact selected identity,
  target stamp, ABI and native type conflicts without changing the target.
  The response contains an exact preview and opaque worker-local `apply_token`.
  This is a trusted-coordinator endpoint: fetch the export directly from the
  approved reference worker over protected transport. The target does not
  re-resolve the reference or authenticate arbitrary forwarded archives.
  Preview `selection_identity_checked` means row/payload consistency, not an
  attestation of reference-worker origin; a digest/token is not provenance.
- `POST /bsim/matches/{match_id}/apply?profile=ID` accepts JSON
  `{"apply_token": TOKEN}`. Only this separate explicit request applies the
  prepared name/namespace, function signature and referenced native types.
  The program identity/stamp, profile, token and write permissions are rechecked.

Incompatible types are refused rather than silently overwritten. Failures roll
back the transaction. Tokens cannot be reused, retargeted, or carried across
worker restarts. No bytes, local variables or comments are transferred; neither
operation saves, checks out or checks in a program. Native read-only policy applies.
MCP tools are `bsim_prepare_apply` and `bsim_apply_match`; CLI commands are
`bsim prepare-apply` and `bsim apply-match`. A comparison is never an apply request.

Measured: `where.exe`'s `FUN_140001010` matched itself with **similarity 1.0 /
significance 26.024 in 0.8 s** (0.2 s when asked by name).

Failure codes: `BSIM_NO_FUNCTION`, `BSIM_NO_BODY` (a thunk or an external has no
signature to make), plus the ingest codes above.

#### `POST /bsim/apply-names`

Name a function after the stored function it most resembles.

| Query parameter | Meaning |
| --- | --- |
| `address` / `name` | Which function to rename |
| `min_similarity` | The floor for applying (absent = 0.8) |
| `dry_run` | **Default `true`**: report the change without making it |

The rename happens inside a Ghidra transaction, so it is undoable like any other
edit, and the answer carries the match's `similarity` and `significance` so the
change can be judged later. A function that already carries the matched name is
reported as `already_named` instead of rewritten.

Failure codes add `BSIM_NO_MATCH` (nothing above the floor), `BSIM_BELOW_THRESHOLD`,
`BSIM_NO_NAME`, `BSIM_RENAME_REFUSED`, `BSIM_RENAME_FAILED`.

Measured end to end: a function renamed locally to `my_local_name` produced
`would_rename` on the dry run (verified unchanged through
`GET /functions/{address}`) and `applied: true` on `dry_run=false`, after which the
API reported the matched name.

#### `GET /bsim/diff`

What changed between two versions, **paired by signature** rather than by
address — the complement of `GET /analysis/diff`: a function that moved address
(or lost its name in the rebuild) is reported as the same function relocated,
instead of one removal plus one addition. Both versions must have been ingested.

| Query parameter | Meaning |
| --- | --- |
| `other_executable` (**required**) | The executable name the database recorded for the other version |
| `max_functions` | How many functions to compare (absent = 25, cap 500) |
| `min_similarity` | The floor for calling two functions a pair (absent = 0.8) |

Every row carries a `class`: `same` (paired at the same address), `moved` (paired
at another address, with the pair's similarity), `not_found` (no function of the
other version above the floor), or `no_signature` (the function has no body, so it
could never be in the database). `query_failures` lists the queries that failed —
kept apart from `not_found` on purpose, because "not in the other version" would
be a lie about a function that was never ingested.

The cost is one BSim query per function (measured at 0.2–0.8 s each), so the walk
is bounded and the answer reports `not_compared`.

Measured: `where.exe` against itself — **6 of 8 compared functions paired as
`same` in 2.4 s**, and the two imported thunks came back `not_found` (they are
not in the database: ingest stores functions with a body). Against an executable
that is not in the database, every function answered `not_found` rather than an
invented pair.

Failure codes: `BSIM_NO_TARGET`, `BSIM_NO_DATABASE`, `BSIM_NO_PROGRAM`.

### Unified Search

One query across the things an analyst actually hunts for: function names, symbols, defined
strings, comments and raw bytes.

- **`GET /search`**: Search the program.
  - Query Parameters:
    - `?q=[text]` (**required**): the term to look for. Matched case-insensitively.
    - `?kinds=[kind,...]`: which kinds to search. Accepts a comma-separated value **or** the parameter repeated, so a client that sends a list is not silently reduced to its first entry. Omitted means every kind.
    - `?limit=[int]`: how many hits to return (default: 100).
  - The five kinds are `functions`, `symbols`, `strings`, `comments` and `bytes`. An unknown kind is a `400 BAD_REQUEST`.
  - The hits are **ranked**, not concatenated in kind order: an exact name match (score 100) beats a prefix (85), which beats a substring (70), which beats a match that only the snippet carries (50). A byte hit has no name to compare and scores 60; a hit that matched another way scores 30.
  - A per-kind cap of `max(10, limit / 2)` keeps one kind from filling the whole page, so a broad function match cannot hide the string, symbol, comment and byte hits. The page is topped up with the best remaining hits when the cap leaves it short.
  - `bytes` searches for the raw bytes of the query as it was written: a query that looks like hex (an even number of hex digits) is searched as hex, anything else as its ASCII bytes. At most 50 byte hits are collected.
  ```json
  // Example Response
  "result": {
    "query": "malloc",
    "kinds": ["functions", "symbols", "strings", "comments", "bytes"],
    "count": 2,
    "counts": { "function": 1, "string": 1 },
    "hits": [
      { "kind": "function", "name": "my_malloc", "address": "0x401000", "snippet": "void * my_malloc(size_t size)", "score": 70 },
      { "kind": "string", "name": "aAlloc", "address": "0x402000", "snippet": "malloc failed", "score": 50 }
    ]
  }
  ```
  Each hit carries `kind`, `name`, `address`, `snippet` and `score`. `counts` says how many of the returned hits each kind contributed.

### Batch Edits

Many analysis edits in **one** Ghidra transaction, so a batch of hundreds of edits is one
request and can be taken back as a unit.

- **`POST /batch`**: Apply a batch of operations.
  - Request body:
    - `operations` (**required**): the list of operations, each an object with an `op` name and the arguments that op needs.
    - `stopOnError` (optional, **default `true`**): with the default the whole batch runs inside one transaction, so the first failure rolls everything back and nothing is applied. With `false` every operation runs in its own transaction and the batch keeps going, reporting the failures per operation; a failing operation rolls back only itself. Use the default when atomicity matters.
  - The batch is capped at **500 operations** (`limits.max_batch_operations` in `GET /capabilities`); more is a `400 BAD_REQUEST`.
  ```json
  // Example Request
  {
    "operations": [
      { "op": "rename_function", "address": "0x401000", "new_name": "main" },
      { "op": "set_function_comment", "address": "0x401000", "comment": "the entry point" }
    ],
    "stopOnError": true
  }

  // Example Response
  "result": {
    "applied": 2,
    "failed": 0,
    "rolledBack": false,
    "results": [
      { "index": 0, "op": "rename_function", "ok": true, "error": null, "result": { "name": "main", "address": "0x401000" } },
      { "index": 1, "op": "set_function_comment", "ok": true, "error": null, "result": { "name": "main", "address": "0x401000" } }
    ]
  }
  ```
  `applied` counts the operations that succeeded, `failed` the ones that did not, and `rolledBack` is `true` when a failure aborted the batch and nothing was applied. Each entry of `results` carries the `index` of the operation, its `op`, whether it worked (`ok`), the `error` message when it did not, and the `result` of the operation when it did.

| `op` | Arguments |
| --- | --- |
| `rename_function` | `address`, `new_name` |
| `set_function_comment` | `address`, `comment` |
| `set_function_signature` | `address`, `signature` |
| `create_function` | `address`, `name` |
| `delete_function` | `address` |
| `rename_data` | `address`, `name` |
| `set_data_type` | `address`, `data_type` |
| `rename_symbol` | `address`, `new_name` |
| `delete_symbol` | `address` |
| `create_struct` | `name`, `category`, `size`, `description` |
| `add_struct_field` | `struct_name`, `field_name`, `field_type`, `offset`, `comment` |
| `delete_struct` | `name` |
| `set_comment` | `address`, `comment_type`, `comment` |
| `write_memory` | `address`, `bytes` |

  Addresses accept the same forms as every other endpoint (`0x401000`, bare hex, `space::offset`); `comment_type` is one of `plate`, `pre`, `post`, `eol`, `repeatable`; `write_memory` takes the bytes as a hex string.

### Programs by Id

The programs of the project, addressed by id instead of by name.

- **`GET /programs`**: List the programs in the project, with pagination.
  - Query Parameters:
    - `?project=[name]`: only the programs of that project — the **exact** project name.
    - `?name_contains=[text]`: only the programs whose name contains that text (case-insensitive).
    - `?offset=`, `?limit=`: the page.
  - Each entry carries `name`, `path`, `contentType`, `version`, `readOnly`, `project`, the `programId` and `isOpen` — whether the program is currently open.
  ```json
  // Example Response Fragment
  "result": [
    {
      "name": "malware.exe",
      "path": "/malware.exe",
      "contentType": "Program",
      "version": 3,
      "readOnly": false,
      "project": "MyProject",
      "programId": "MyProject:/malware.exe",
      "isOpen": true
    }
  ]
  ```
- **`GET /programs/{id}`**: One program, by id. The id is `current`, a `programId` (`project:/path/file`), a project path (`/folder/file`) or a file name.
  - The id `current` answers with the body of `GET /program`. An **open** program answers with the full program snapshot; a program that is only in the project answers with its file entry, because there is no `Program` object to inspect.
  - `404 PROGRAM_NOT_FOUND` when the id resolves to nothing.
- **`DELETE /programs/{id}`**: Close an open program.
  - Query Parameters:
    - `?force=true`: close it even when it has unsaved changes — they are discarded.
  - `404 PROGRAM_NOT_OPEN` when the id is not an open program.
  - `409 PROGRAM_HAS_UNSAVED_CHANGES` when the program has unsaved changes and `?force` was not given.
  ```json
  // Example Response
  "result": { "closed": true, "programId": "MyProject:/malware.exe", "name": "malware.exe" }
  ```

### Undo and Redo

The undo stack of the current program, so a session can be taken back as a unit.

- **`GET /program/undo-state`**: What can be undone and redone.
  ```json
  // Example Response
  "result": {
    "canUndo": true,
    "canRedo": false,
    "undoName": "Rename Function",
    "redoName": null,
    "undoStack": ["Rename Function", "Set Function Comment"],
    "redoStack": []
  }
  ```
  The stack entries are the transaction names GhidraMCP writes, so they read as the list of the edits that can be taken back.
- **`POST /program/undo?steps=[int]`**: Undo up to `steps` transactions (default: 1).
- **`POST /program/redo?steps=[int]`**: Redo up to `steps` transactions (default: 1).
  ```json
  // Example Response
  "result": { "undone": ["Rename Function"], "canUndo": false, "canRedo": true }
  ```
  The answer names the transactions that were applied (`undone` for an undo, `redone` for a redo) and says what can be undone or redone now. It stops early when the stack runs out.

## Route coverage

The sections above explain the routes that carry most of the surface. This index
lists **every** route the plugin declares, including aliases, by-name variants and
gated endpoints. A route here without a longer section behaves like the same
operation on its address counterpart; its tool and CLI equivalents are in
[GHYDRA_TOOLS.md](GHYDRA_TOOLS.md) and [GHYDRA_CLI.md](GHYDRA_CLI.md).

| Method | Route | What it answers |
| --- | --- | --- |
| `DELETE` | `/programs/*` | Close the program resolved by the wildcard (see `GET /programs/*`) |
| `DELETE` | `/structs/{name}` | Delete a struct data type |
| `GET` | `/analysis/status` | Analysis status for the current program |
| `GET` | `/classes` | List classes and namespaces in the program |
| `GET` | `/datatypes` | List data types; `?name=` searches them |
| `GET` | `/functions/by-name/{name}/disassembly` | Disassembly of a function named by FQN; the by-name variant of the address route |
| `GET` | `/functions/by-name/{name}/variables` | Variables of a function named by FQN; the by-name variant of the address route |
| `GET` | `/instances/{port}` | One discovered instance, by port |
| `GET` | `/memory/search` | Search memory for a hex byte `?pattern=` |
| `GET` | `/memory/{address}/comments/{type}` | Read a comment of the given type at an address |
| `GET` | `/memory/{address}/disassembly` | Disassemble at an arbitrary address, not tied to a function |
| `GET` | `/namespaces` | List namespaces in the program |
| `GET` | `/programs/*` | Resolve a program by `current`, program ID, project path or file name |
| `GET` | `/programs/current` | The current program |
| `GET` | `/project/files` | List files in the current Ghidra project |
| `GET` | `/projects` | List projects visible to the plugin context |
| `GET` | `/projects/{name}` | One project by name |
| `GET` | `/structs/{name}` | A struct with all its fields |
| `GET` | `/symbols/exports` | Exported symbols |
| `GET` | `/symbols/imports` | Imported symbols (external function references) |
| `GET` | `/xrefs/calls/from/{address}` | Call references from an address |
| `GET` | `/xrefs/calls/to/{address}` | Call references to an address |
| `GET` | `/xrefs/from/{address}` | All references from an address |
| `GET` | `/xrefs/to/{address}` | All references to an address |
| `PATCH` | `/data/{address}/type` | Set the data type of a data item |
| `PATCH` | `/programs/current/memory/{address}` | Write bytes to memory (use with caution) |
| `PATCH` | `/structs/{name}/fields/{fieldId}` | Rename, retype or re-comment a struct field |
| `POST` | `/analysis/run` | Run analysis on the current program |
| `POST` | `/datatypes/enum` | Create an enum data type |
| `POST` | `/datatypes/struct` | Create a struct data type |
| `POST` | `/datatypes/union` | Create a union data type |
| `POST` | `/dev/shutdown` | Gated shutdown (`-Dghidra.dev.allowShutdown=true`); `?save=true` or `?force=true` overrides the unsaved-changes refusal |
| `POST` | `/memory/{address}/comments/{type}` | Set a comment of the given type at an address |
| `POST` | `/programs/save` | Alias of `POST /program/save`; `?all=true` saves every open program with unsaved changes |
| `POST` | `/project/open` | Open a file from the project in CodeBrowser |
| `POST` | `/structs/{name}/fields` | Add a field to a struct |

---

## Design Considerations for AI Usage

- **Structured responses**: JSON format ensures predictable parsing by AI agents.
- **HATEOAS Links**: `_links` allow agents to discover available actions and related resources without hardcoding paths.
- **Address and Name Resolution**: Key elements like functions and symbols are addressable by both memory address and name where applicable.
- **Explicit Operations**: Actions like decompilation, disassembly, and analysis are distinct endpoints.
- **Pagination & Filtering**: Essential for handling potentially large datasets (symbols, functions, xrefs, disassembly).
- **Clear Error Reporting**: `success: false` and the `error` object provide actionable feedback.
- **No Injected Summaries**: The API should return raw or structured Ghidra data, leaving interpretation and summarization to the AI agent.

## 14. Worker Connections and Native Repositories

Profiles are provisioned by a human under the isolated worker account. There
is no credential-upload, profile-write or arbitrary endpoint parameter.
See [worker setup](GHYDRA_CONNECTIONS.md) and
[repository semantics](GHYDRA_REPOSITORIES.md).

| Method / route | Input | Result |
| --- | --- | --- |
| `GET /connections` | none | IDs, kinds, backends and grants only |
| `GET /repositories` | `profile` query | Native connectivity and effective read-only state |
| `GET /repositories/files` | `profile`, `path=/`, `offset=0`, `limit=100` queries | Entries, total, continuation and explicit truncation |
| `GET /repositories/inspect-match` | Bound selected-match identity queries; see §13 | Temporary verified read-only function snapshot |
| `POST /repositories/open` | JSON `profile`, `path`, optional `version=-1` | Active program and read-only state |
| `POST /repositories/checkout` | JSON `profile`, `path`, optional `exclusive=false` | Native checkout state |
| `POST /repositories/checkin` | JSON `profile`, `path`, `comment`, optional `keep_checked_out=false` | Published version and remaining checkout |

Every BSim route accepts optional `profile=ID`. Without it, the worker's
default BSim profile or existing local H2 configuration applies. Native
remote databases must already exist. `query`, `diff` and `apply-names` require
the query grant; ingest requires its own grant. Remote `database_exists`
is null until an operation connects; `connection_checked=false` makes clear
that status is not a successful remote connection test.

Repository opening does not check out a file. Program save is not check-in.
API check-in requires a saved Program and exclusive checkout; it never
silently merges or forces a conflicting version. Profile authorization is
additional to native server permissions. Repository parameters outside the
documented set are rejected.

Profile workers block both script routes even when the script opt-in flag
is set. Connection/repository failures use stable `CONNECTION_*` and
`REPOSITORY_*` codes without native exception details. An authentication,
certificate, ownership or permission failure does not fall back to another
identity or endpoint.

