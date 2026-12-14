# Plugin API Constants (`eu.starsong.ghidra.api`)

## Overview
Canonical plugin version, API version (`3000`), and port range constants shared across the Ghidra server.

## Interface
- [src/main/java/eu/starsong/ghidra/api/ApiConstants.java:ApiConstants] public class ApiConstants in package eu.starsong.ghidra.api
- [src/main/java/eu/starsong/ghidra/api/ApiConstants.java:PLUGIN_VERSION] public static final String PLUGIN_VERSION = "v3.4.0"
- [src/main/java/eu/starsong/ghidra/api/ApiConstants.java:API_VERSION] public static final int API_VERSION = 3000
- [src/main/java/eu/starsong/ghidra/api/ApiConstants.java:DEFAULT_PORT] public static final int DEFAULT_PORT = 8192
- [src/main/java/eu/starsong/ghidra/api/ApiConstants.java:MAX_PORT_ATTEMPTS] public static final int MAX_PORT_ATTEMPTS = 256

## Invariants
- None

## Side Effects
- None

## Verification
- Run: `mvn test`
