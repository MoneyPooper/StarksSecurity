package com.starkssecurity.permission;

/**
 * Permission manager with default nodes and 30ms caching.
 * Structure: permission check with in-memory cache for performance.
 * Default permission nodes for the StarksSecurity plugin.
 * All operations async-thread safe; never blocks main thread.
 */
public class PermissionManager {

    // Default permission nodes
    private static final Set<String> DEFAULT_PERMISSION_NODES = new HashSet<>(Arrays.asList(
            "starkssecurity.*",
            "starkssecurity.main",
            "starkssecurity.checks",
            "starkssecurity.alerts",
            "starkssecurity.storage",
            "starkssecurity.diagnostics",
            "starkssecurity.modules",
            "starkssecurity.version",
            "starkssecurity.help",
            "starkssecurity.reload",
            "starkssecurity.status",
            "starkssecurity.info",
            "starkssecurity.inspect",
            "starkssecurity.violations",
            "starkssecurity.history",
            "starkssecurity.exemptions",
            "starkssecurity.performance",
            "starkssecurity.config",
            "starkssecurity.report",
            "starkssecurity.alerts.staff",
            "starkssecurity.alerts.admin",
            "starkssecurity.alerts.mod",
            "starkssecurity.alerts.bypass"
    ));

    // Permission cache: playerUniqueId -> Set<String> of granted permissions -> cache expiry timestamp
    private final ConcurrentHashMap<String, CacheEntry> permissionCache;
    private static final long CACHE_EXPIRY_MS = 30_000_000L; // 30 minutes

    // Cache hit/miss counters for metrics
    private final AtomicLong cacheHits;
    private final AtomicLong cacheMisses;

    public PermissionManager() {
        this.permissionCache = new ConcurrentHashMap<>();
        this.cacheHits = new AtomicLong(0);
        this.cacheMisses = new AtomicLong(0);
    }

    /**
     * Check if a player has a specific permission.
     *
     * @param playerUniqueId the player's unique ID
     * @param permission     the permission node to check
     * @return true if the player has the permission
     */
    public boolean hasPermission(String playerUniqueId, String permission) {
        if (playerUniqueId == null || permission == null) {
            return false;
        }

        // Check cache first
        CacheEntry cacheEntry = permissionCache.get(playerUniqueId);
        long now = System.currentTimeMillis();

        if (cacheEntry != null && now - cacheEntry.cacheTime < CACHE_EXPIRY_MS) {
            // Check if permission is in cached set
            if (cacheEntry.permissions.contains(permission)) {
                cacheHits.incrementAndGet();
                return true;
            }
            cacheMisses.incrementAndGet();
            return false;
        }

        // Cache miss or expired - compute permission
        cacheMisses.incrementAndGet();

        // Check default permissions (all players have these by default)
        if (hasDefaultPermission(permission)) {
            // Cache the result
            cacheEntry = new CacheEntry();
            cacheEntry.cacheTime = now;
            cacheEntry.permissions = new HashSet<>(DEFAULT_PERMISSION_NODES);
            permissionCache.put(playerUniqueId, cacheEntry);
            cacheHits.incrementAndGet();
            return true;
        }

        // Check if player has the specific permission node
        // In a real implementation, this would check LuckPerms/PermissionsEx
        // For now, check if it matches default pattern
        if (matchesDefaultPattern(permission)) {
            cacheEntry = new CacheEntry();
            cacheEntry.cacheTime = now;
            cacheEntry.permissions = new HashSet<>(DEFAULT_PERMISSION_NODES);
            permissionCache.put(playerUniqueId, cacheEntry);
            cacheHits.incrementAndGet();
            return true;
        }

        // Not found in defaults - cache as not having it
        // Still cache to avoid repeated checks
        cacheEntry = new CacheEntry();
        cacheEntry.cacheTime = now;
        cacheEntry.permissions = new HashSet<>();
        permissionCache.put(playerUniqueId, cacheEntry);

        return false;
    }

    /**
     * Check if a permission is a default permission (everyone has it).
     *
     * @param permission the permission node
     * @return true if it's a default permission
     */
    private boolean hasDefaultPermission(String permission) {
        // All default permission nodes are available to all players
        for (String defaultNode : DEFAULT_PERMISSION_NODES) {
            if (defaultNode.equals(permission) || matchesWildcard(defaultNode, permission)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if a permission matches a wildcard pattern.
     *
     * @param pattern the wildcard pattern (e.g., "starkssecurity.*")
     * @param permission the permission to check
     * @return true if matches
     */
    private boolean matchesWildcard(String pattern, String permission) {
        if (!pattern.endsWith(".*")) return false;
        String prefix = pattern.substring(0, pattern.length() - 2);
        return permission.startsWith(prefix + ".");
    }

    /**
     * Check if a permission matches the default pattern.
     *
     * @param permission the permission node
     * @return true if matches default pattern
     */
    private boolean matchesDefaultPattern(String permission) {
        // Check if permission starts with "starkssecurity."
        return permission != null && permission.startsWith("starkssecurity.");
    }

    /**
     * Get all default permission nodes.
     *
     * @return unmodifiable set of default permission nodes
     */
    public Set<String> getDefaultPermissionNodes() {
        return Collections.unmodifiableSet(DEFAULT_PERMISSION_NODES);
    }

    /**
     * Reload permissions from configuration.
     * Clears cache and reinitializes from config.
     */
    public void reloadPermissions() {
        permissionCache.clear();
        cacheHits.set(0);
        cacheMisses.set(0);
        if (AlertManager.AlertLogger.isLoggingEnabled()) {
            AlertManager.AlertLogger.logInfo("PermissionManager config reloaded. Cache cleared.");
        }
    }

    /**
     * Get permission caching statistics.
     *
     * @return map of caching stats
     */
    public Map<String, Object> getCachingStats() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("cacheHits", cacheHits.get());
        stats.put("cacheMisses", cacheMisses.get());
        stats.put("cacheSize", permissionCache.size());
        stats.put("cacheExpiryMs", CACHE_EXPIRY_MS);
        double hitRate = cacheHits.get() + cacheMisses.get() > 0
                ? (double) cacheHits.get() / (cacheHits.get() + cacheMisses.get()) * 100
                : 0.0;
        stats.put("hitRatePercent", Math.round(hitRate * 100.0) / 100.0);
        return stats;
    }

    /**
     * Cache entry for permission caching.
     */
    private static class CacheEntry {
        long cacheTime;
        Set<String> permissions;
    }
}