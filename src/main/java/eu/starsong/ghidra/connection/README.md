# Worker Connections & Profiles (`eu.starsong.ghidra.connection`)

## Overview
Operator-provisioned connection profiles, mutually authenticated worker TLS setup, and native Ghidra identity enforcement.

## Interface
<details>
<summary>Expand interface (6 items)</summary>

- public final class ConnectionException extends RuntimeException with constructor ConnectionException(String code, int status, String message) and accessors code(), status() [ConnectionException.java:ConnectionException]
- public record Profile(String id, String kind, String backend, String endpoint, String auth, String credentialRef, Set<String> permissions) with nativeURL(), publicView(), toString() [Profile.java:Profile]
- public final class ConnectionProfiles exposing PROPERTY ("ghydra.connections.dir"), ENV ("GHYDRA_CONNECTIONS_DIR"), directory(), enabled(), list(), require(id, kind, permission), currentBsim(), withProfile(id, kind, permission, operation), and package-private credentials(Profile), protect(Path, boolean), Credentials [ConnectionProfiles.java:ConnectionProfiles]
- public final class WorkerAuthentication exposing call(Profile, Supplier<T>), bsimServerInfo(Profile), verifyRepositoryIdentity(Profile, String) [WorkerAuthentication.java:WorkerAuthentication]
- public final class WorkerTLS exposing initialize() and package-private nativeInitializer() [WorkerTLS.java:WorkerTLS]
- public final class WorkerTLSInitializer implements ModuleInitializer with getName() and run() [WorkerTLSInitializer.java:WorkerTLSInitializer]

</details>

## Invariants
<details>
<summary>Expand invariants (13 items)</summary>

- ConnectionException must remain client-safe and must not wrap native exceptions as its cause [ConnectionException.java:ConnectionException]
- Profile copies permissions via Set.copyOf and publicView() exposes only id, kind, backend, and sorted permissions (omitting endpoint, auth, credentialRef) [Profile.java:Profile, Profile.java:publicView]
- ConnectionProfiles.directory() resolves ghydra.connections.dir before GHYDRA_CONNECTIONS_DIR and requires an absolute normalized path, failing with CONNECTION_PROFILE_INVALID (400) otherwise [ConnectionProfiles.java:directory]
- Profile and credential_ref IDs must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}; profiles.json and credentials.json must be regular files <= 1 MiB (MAX_BYTES) containing a JSON object with numeric version == 1 [ConnectionProfiles.java:ID, ConnectionProfiles.java:document]
- ConnectionProfiles.protect enforces no symlinks on any path component, ancestor directories owned by current user or uid 0 without group/other write bits (except uid 0 sticky dirs), target directory owned by user with 0700 (PRIVATE_DIRECTORY), and target file owned by user with 0600 (PRIVATE_FILE) and unix:nlink == 1 [ConnectionProfiles.java:protect]
- Profile schema validation: kind="bsim" allows backends {h2, postgresql, elasticsearch} and permissions subset of {query, ingest}; kind="ghidra" requires backend="ghidra" and permissions subset of {read, checkout, checkin}; permissions must be non-empty [ConnectionProfiles.java:parse]
- Endpoint/auth validation: h2 requires auth="none", null credential_ref, and clean absolute path <= 4096 chars; remote backends require credential_ref, valid URI without userinfo/query/fragment, backend-matching scheme (or https for elasticsearch), valid path /[A-Za-z0-9][A-Za-z0-9_.-]{0,127}, and auth in {password, pki, ssh} (ghidra), {password, pki} (postgresql), or {password} (elasticsearch) [ConnectionProfiles.java:parse]
- ConnectionProfiles.credentials verifies the profile matches profiles.json (409 CONNECTION_AUTH_REQUIRED on change), rejects blank/colon/control-char usernames and empty passwords, verifies key_store is absolute and passes protect(), and rejects non-empty key_store_password for ssh auth [ConnectionProfiles.java:credentials]
- WorkerAuthentication enforces single credential binding per endpoint key in BINDINGS, forbids unmanaged ClientUtil.isConnected logins for ghidra profiles, and rejects concurrent ghidra scopes with conflicting auth modes or host identities (409 CONNECTION_AUTH_REQUIRED) [WorkerAuthentication.java:call, WorkerAuthentication.java:bind]
- WorkerAuthentication.configureCertificate permits only one certificate keyStore path per JVM (409 CONNECTION_PROFILE_INVALID on mismatch) [WorkerAuthentication.java:configureCertificate]
- WorkerAuthentication.bsimServerInfo requires an active matching Scope and passes username without a password-bearing URL; verifyRepositoryIdentity fails with 401 CONNECTION_AUTH_FAILED on username mismatch [WorkerAuthentication.java:bsimServerInfo, WorkerAuthentication.java:verifyRepositoryIdentity]
- When ConnectionProfiles.enabled() is true, WorkerTLS ignores caller TrustManager[] in VerifiedSpi.engineInit, uses JVM default trust store or X.509 certs from -Dghidra.cacerts, and enforces HTTPS endpoint identification on SSLParameters, SSLEngine, and SSLSocket [WorkerTLS.java:trustManagers, WorkerTLS.java:VerifiedSpi, WorkerTLS.java:VerifiedSockets]
- WorkerTLSInitializer.run() terminates the JVM with exit code 78 if WorkerTLS.initialize() fails while profiles are enabled [WorkerTLSInitializer.java:run]

</details>

## Side Effects
<details>
<summary>Expand side effects (8 items)</summary>

- ConnectionProfiles.locked synchronizes on STORE_LOCK and acquires a shared FileLock on <dir>/.lock via FileChannel.open(..., READ, WRITE, NOFOLLOW_LINKS) [ConnectionProfiles.java:locked]
- ConnectionProfiles.withProfile sets and restores ThreadLocal SELECTED around operation execution [ConnectionProfiles.java:withProfile]
- ConnectionProfiles.Credentials.close() zeroes password and keyStorePassword char arrays on scope exit in WorkerAuthentication.call [ConnectionProfiles.java:Credentials, WorkerAuthentication.java:call]
- WorkerAuthentication.install installs a dynamic Proxy ClientAuthenticator via ClientUtil.setClientAuthenticator [WorkerAuthentication.java:install]
- WorkerAuthentication.call mutates ThreadLocal ACTIVE, static BINDINGS, and AUTH_SCOPES, and initializes WorkerTLS when auth != "none" [WorkerAuthentication.java:call, WorkerAuthentication.java:bind]
- WorkerAuthentication.configureCertificate sets KeyStorePasswordProvider on ApplicationKeyManagerFactory, sets JVM system property KEYSTORE_PATH_PROPERTY, initializes the native key manager factory and SSL initializer, and caches certificateStore [WorkerAuthentication.java:configureCertificate]
- WorkerTLS.initialize inserts GhydraVerifiedTLS Provider at security position 1, initializes Ghidra's native SSLContextInitializer, and replaces HttpsURLConnection.setDefaultSSLSocketFactory [WorkerTLS.java:initialize]
- WorkerTLSInitializer.run calls WorkerTLS.initialize() at module startup and invokes System.exit(78) on error when enabled [WorkerTLSInitializer.java:run]

</details>

## Verification
- Run: `mvn test`
