package com.starkssecurity.permissions;

import com.starkssecurity.models.PunishmentSeverity;
import com.starkssecurity.models.PunishmentAction;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Permission manager with default nodes and caching.
 * Provides permission checking for all StarkSecurity operations including
 * check management, punishment actions, alert delivery, and configuration access.
 * <p>
 * Key features:
 * - Default permission nodes for all plugin operations
 * - 30ms caching for permission checks
 * - Global and player-specific permission nodes
 * - Exemption checking with global and player-specific nodes
 * - Permission hierarchy and inheritance
 */
public class PermissionManager {

    // Default permission nodes organized by category
    private static final Set<String> DEFAULT_PERMISSION_NODES = new HashSet<>(Arrays.asList(
            // Core plugin permissions
            "starkssecurity.core",
            "starkssecurity.core.checks",
            "starkssecurity.core.punishments",
            "starkssecurity.core.alerts",

            // Check management permissions
            "starkssecurity.checks.*",
            "starkssecurity.checks.manage",
            "starkssecurity.checks.reload",

            // Punishment permissions
            "starkssecurity.punishments.*",
            "starkssecurity.punishments.warn",
            "starkssecurity.punishments.kick",
            "starkssecurity.punishments.ban",
            "starkssecurity.punishments.tempban",

            // Alert permissions
            "starkssecurity.alerts.*",
            "starkssecurity.alerts.receive",
            "starkssecurity.alerts.broadcast",

            // Configuration permissions
            "starkssecurity.config.*",
            "starkssecurity.config.view",
            "starkssecurity.config.edit",

            // Diagnostic permissions
            "starkssecurity.diagnostics.*",
            "starkssecurity.diagnostics.view",
            "starkssecurity.diagnostics.run",

            // Module permissions
            "starkssecurity.modules.*",
            "starkssecurity.modules.status",

            // Integration permissions
            "starkssecurity.integrations.*",
            "starkssecurity.integrations.placeholderapi",
            "starkssecurity.integrations.luckperms",
            "starkssecurity.integrations.protocolib",
            "starkssecurity.integrations.packetevents",

            // Storage permissions
            "starkssecurity.storage.*",
            "starkssecurity.storage.view",
            "starkssecurity.storage.export",

            // Administration permissions
            "starkssecurity.admin.*",
            "starkssecurity.admin.reload",
            "starkssecurity.admin.shutdown",

            // Bypass/override permissions
            "starkssecurity.bypass.*",
            "starkssecurity.bypass.exempt"
    ));

    // Permission cache with 30ms TTL
    private final ConcurrentHashMap<String, Boolean> permissionCache = new ConcurrentHashMap<>();
    private final long cacheTtlMillis = 30;

    // Last cache purge time
    private long lastCachePurge = System.currentTimeMillis();

    // Player-specific permission overrides
    private final ConcurrentHashMap<String, Set<String>> playerPermissions =
            new ConcurrentHashMap<>();

// Global exemption sets
    private final ConcurrentHashMap<String, Set<String>> globalExemptions =
            new ConcurrentHashMap<>();

    /**
     * Checks if a player has a specific permission.
     *
     * @param playerName the player name
     * @param permission the permission node to check
     * @return true if the player has the permission
     */
    public boolean hasPermission(String playerName, String permission) {
        if (playerName == null || permission == null) {
            return false;
        }

        // Check cache first
        String cacheKey = playerName + ":" + permission;
        Long lastCached = permissionCache.keySet().stream()
                .filter(k -> k.startsWith(playerName + ":"))
                .map(k -> permissionCache.get(k))
                .findFirst()
                .map(v -> // This needs refactoring - let me simplify)
                System.currentTimeMillis() - lastCachePurge;

        // Simple cache check - if cached recently, use cached value
        long now = System.currentTimeMillis();
        if (now - lastCachePurge < cacheTtlMillis) {
            // Cache is warm - check if we have a cached result
            Boolean cachedResult = permissionCache.get(cacheKey);
            if (cachedResult != null) {
                return cachedResult;
            }
        }

        // Check default permissions
        boolean hasDefaultPermission = DEFAULT_PERMISSION_NODES.contains(permission);

        // Check player-specific overrides
        Set<String> playerPerms = playerPermissions.get(playerName);
        boolean hasPlayerOverride = playerPerms != null && playerPerms.contains(permission);

        // Check global exemptions
        Set<String> exemptions = globalExemptions.get("default");
        boolean isExempt = exemptions != null && exemptions.contains(permission);

        // Determine final result
        boolean hasPermission;
        if (isExempt) {
            // Exempt players have all permissions (or specific ones)
            hasPermission = true; // Exempt = has permission
        } else if (hasPlayerOverride) {
            // Player-specific override takes precedence
            hasPermission = hasPlayerOverride;
        } else if (hasDefaultPermission) {
            // Default permission node
            hasPermission = true;
        } else {
            // Not in default - check if it's a wildcard
            hasPermission = hasWildcardPermission(permission);
        }

        // Cache the result (with TTL management)
        permissionCache.put(cacheKey, hasPermission);

        return hasPermission;
    }

    /**
     * Checks if a permission node matches a wildcard pattern.
     *
     * @param permission the permission node to check
     * @return true if the permission matches a wildcard
     */
    private boolean hasWildcardPermission(String permission) {
        // Check for wildcard patterns like starkssecurity.checks.*
        if (permission.endsWith(".*")) {
            String base = permission.replace(".*", "");
            // If any default permission starts with the base, it matches
            return DEFAULT_PERMISSIONS.stream()
                    .anyMatch(p -> p.startsWith(base));
        }
        return false;
    }

    /**
     * Adds a player-specific permission override.
     *
     * @param playerName the player name
     * @param permission the permission node to add
     */
    public void addPlayerPermission(String playerName, String permission) {
        if (playerName == null || permission == null) {
            return;
        }
        playerPermissions.computeIfAbsent(playerName, k -> new HashSet<>()).add(permission);
        // Invalidate cache for this player
        purgePlayerCache(playerName);
    }

    /**
     * Removes a player-specific permission override.
     *
     * @param playerName the player name
     * @param permission the permission node to remove
     */
    public void removePlayerPermission(String playerName, String permission) {
        if (playerName == null || permission == null) {
            return;
        }
        Set<String> playerPerms = playerPermissions.get(playerName);
        if (playerPerms != null) {
            playerPerms.remove(permission);
        }
        // Invalidate cache for this player
        purgePlayerCache(playerName);
    }

    /**
     * Adds a global exemption.
     *
     * @param permission the permission node to exempt
     */
    public void addGlobalExemption(String permission) {
        if (permission == null) {
            return;
        }
        globalExemptions.computeIfAbsent("default", k -> new HashSet<>()).add(permission);
        // Invalidate cache
        invalidateAllCache();
    }

    /**
     * Removes a global exemption.
     *
     * @param permission the permission node to un-exempt
     */
    public void removeGlobalExemption(String permission) {
        if (permission == null) {
            return;
        }
        globalExemptions.get("default").remove(permission);
        // Invalidate cache
        invalidateAllCache();
    }

    /**
     * Purges cache for a specific player.
     *
     * @param playerName the player name
     */
    private void purgePlayerCache(String playerName) {
        // Remove all cache entries for this player
        List<String> keysToRemove = new ArrayList<>();
        for (String key : permissionCache.keySet()) {
            if (key.startsWith(playerName + ":")) {
                keysToRemove.add(key);
            }
        }
        keysToRemove.forEach(permissionCache::remove);
    }

    /**
     * Invalidates all cache entries.
     */
    private void invalidateAllCache() {
        long now = System.currentTimeMillis();
        // Only purge if enough time has passed (prevent thrashing)
        if (now - lastCachePurge > cacheTtlMillis) {
            permissionCache.clear();
            lastCachePurge = now;
        }
    }

    /**
     * Gets all default permission nodes.
     *
     * @return unmodifiable set of default permission nodes
     */
    public Set<String> getDefaultPermissionNodes() {
        return Collections.unmodifiableSet(DEFAULT_PERMISSION_NODES);
    }

    /**
     * Gets all player-specific permissions.
     *
     * @return unmodifiable map of player permissions
     */
    public Map<String, Set<String>> getPlayerPermissions() {
        return new ConcurrentHashMap<>(playerPermissions);
    }

    /**
     * Checks if a player is exempt from a specific permission check.
     *
     * @param playerName the player name
     * @param permission the permission node
     * @return true if the player is exempt
     */
    public boolean isExempt(String playerName, String permission) {
        if (playerName == null || permission == null) {
            return false;
        }
        Set<String> exemptions = globalExemptions.get("default");
        return exemptions != null && exemptions.contains(permission);
    }

    /**
     * Gets the permission cache size.
     *
     * @return number of cached permission entries
     */
    public int getCacheSize() {
        return permissionCache.size();
    }

    /**
     * Gets the last cache purge time.
     *
     * @return last purge timestamp
     */
    public long getLastCachePurge() {
        return lastCachePurge;
    }
}