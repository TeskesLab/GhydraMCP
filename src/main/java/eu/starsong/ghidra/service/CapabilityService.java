package eu.starsong.ghidra.service;

import eu.starsong.ghidra.api.ApiConstants;
import eu.starsong.ghidra.resource.DevResource;
import eu.starsong.ghidra.resource.ScriptResource;
import eu.starsong.ghidra.server.GhidraContext;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Describes what one instance can do, for capability negotiation.
 *
 * <p>The bridge used to check {@code API_VERSION} by exact equality against a
 * bare {@code /plugin-version} answer, and a mismatch surfaced much later as a
 * generic "No active Ghidra instance". This is the machine-readable answer to
 * "what are you, and what do you support?": versions, the runtime, the feature
 * flags actually in effect, and the limits a client has to respect.
 *
 * <p>Only system properties and the request context are read here — no Ghidra
 * DB traversal — so this needs no EDT wrapping and no transaction.
 */
public final class CapabilityService {

    private CapabilityService() {
    }

    /** The capability payload served by {@code GET /capabilities}. */
    public static Map<String, Object> describe(GhidraContext ctx) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("plugin_version", ApiConstants.PLUGIN_VERSION);
        data.put("api_version", ApiConstants.API_VERSION);
        data.put("ghidra_version", ghidraVersion());
        data.put("java_version", System.getProperty("java.version", "unknown"));
        data.put("java_feature", Runtime.version().feature());
        data.put("headless", ctx.isHeadless());
        data.put("port", ctx.port());

        Map<String, Object> ports = new LinkedHashMap<>();
        ports.put("first", ApiConstants.DEFAULT_PORT);
        ports.put("last", ApiConstants.DEFAULT_PORT + ApiConstants.MAX_PORT_ATTEMPTS - 1);
        data.put("port_range", ports);

        Map<String, Object> features = new LinkedHashMap<>();
        features.put("scripts", ScriptResource.scriptsEnabled());
        features.put("dev_shutdown", DevResource.shutdownEnabled());
        features.put("decompiler", true);
        features.put("raw_image", true);
        features.put("inspect_address", true);
        features.put("batch_decompile", true);
        features.put("call_path", true);
        features.put("xrefs_by_name", true);
        features.put("ui_cursor", !ctx.isHeadless());
        boolean bsim = eu.starsong.ghidra.service.BSimService.available();
        boolean query = false;
        boolean ingest = false;
        try {
            var status = eu.starsong.ghidra.service.BSimService.status();
            query = Boolean.TRUE.equals(status.get("ready"))
                && !Boolean.FALSE.equals(status.get("database_exists"));
            ingest = Boolean.TRUE.equals(status.get("can_ingest"));
            for (var profile : eu.starsong.ghidra.connection.ConnectionProfiles.list()) {
                if (!"bsim".equals(profile.get("kind"))) continue;
                var grants = (java.util.Collection<?>) profile.get("permissions");
                query |= grants.contains("query");
                ingest |= grants.contains("ingest");
            }
        } catch (eu.starsong.ghidra.connection.ConnectionException | IllegalArgumentException invalid) {
            // A bad optional connection must not prevent instance discovery.
        }
        features.put("bsim", bsim);
        features.put("bsim_ingest", bsim && ingest);
        features.put("bsim_query", bsim && query);
        features.put("bsim_overview", bsim && query);
        features.put("bsim_batch_query", bsim && query);
        features.put("bsim_apply_names", bsim && query);
        features.put("connections", eu.starsong.ghidra.connection.ConnectionProfiles.enabled());
        features.put("native_repositories", eu.starsong.ghidra.connection.ConnectionProfiles.enabled());
        features.put("read_only", eu.starsong.ghidra.middleware.ReadOnlyGuard.enabled());
        features.put("audit_log", eu.starsong.ghidra.middleware.AuditTrail.enabled());
        // Optional bearer-token auth: a client that does not know it is on gets a 401 on
        // its first call, so the flag says whether a token is required.
        features.put("auth", eu.starsong.ghidra.middleware.AuthHandler.isEnabled());
        // The decompile/patch loop and the QoL endpoints.
        features.put("patch", true);
        features.put("decompile_snapshot", true);
        features.put("decompile_jobs", true);
        features.put("decompiler_styles", true);
        features.put("struct_suggestions", true);
        features.put("search", true);
        features.put("batch", true);
        features.put("undo", true);
        features.put("programs_by_id", true);
        features.put("capabilities", true);
        data.put("features", features);

        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("max_batch_targets", 200);
        limits.put("max_batch_operations", BatchService.MAX_OPERATIONS);
        limits.put("max_decompile_jobs", DecompilerService.MAX_JOBS);
        limits.put("max_port_attempts", ApiConstants.MAX_PORT_ATTEMPTS);
        limits.put("read_timeout_seconds", intProperty("ghidra.mcp.read.timeout", 900));
        data.put("limits", limits);
        data.put("compatibility", CompatibilityService.report((String) data.get("ghidra_version")));
        return data;
    }

    /**
     * Ghidra's own version, resolved reflectively so the plugin compiles against
     * both 11.x and 12.x without pinning one distribution's class layout.
     */
    public static String ghidraVersion() {
        try {
            Class<?> application = Class.forName("ghidra.framework.Application");
            Object version = application.getMethod("getApplicationVersion").invoke(null);
            return String.valueOf(version);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return System.getProperty("ghidra.version", "unknown");
        }
    }

    private static int intProperty(String name, int fallback) {
        String value = System.getProperty(name);
        if (value == null) {
            return fallback;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
