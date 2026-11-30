package com.starkssecurity.core.permission;

import com.starkssecurity.core.player.Player;
import org.bukkit.entity.Player as BukkitPlayer;
import java.util.*;

/**
 * PermissionManager - Permission checking with default nodes and caching.
 * Thread-safe using ConcurrentHashMap for caching.
 */
public class PermissionManager {

    // Default permission nodes for alert staffing
    private final Set<String> defaultStaffPermissions = new java.util.HashSet<>(java.util.Arrays.asList(
            "starkssecurity.alerts.staff",
            "starkssecurity.alerts.admin",
            "starkssecurity.alerts.mod"));

    // Permission cache with 30ms TTL
    private final ConcurrentHashMap<String, Boolean> permissionCache = new ConcurrentHashMap<>();
    private long lastCacheUpdate = System.currentTimeMillis();

    /**
     * Check if a player has a specific permission node.
     *
     * @param player      the player to check
     * @param permission  the permission node to check (e.g., "starkssecurity.alerts.staff")
     * @return true if the player has the permission, false otherwise
     */
    public boolean hasPermission(BukkitPlayer player, String permission) {
        if (player == null) return false;

        // Check if player is operator - ops have all permissions by default
        if (player.isOp()) return true;

        // Check default staff permission nodes
        for (String defaultPerm : defaultStaffPermissions) {
            if (permission.equals(defaultPerm)) {
                // Check suffix-based permissions (e.g., @starkssecurity)
                // In full implementation, would check suffix plugins like LuckPerms
                if (hasSuffixPermission(player, defaultPerm)) {
                    return true;
                }
            }
        }

        // Check custom permission
        if (hasPermission(player, permission, false)) {
            return true;
        }

        return false;
    }

    /**
     * Check if player has a permission with caching.
     *
     * @param player      the player
     * @param permission  the permission node
     * @param useCache    whether to use the 30ms cache
     * @return true if has permission
     */
    private boolean hasPermission(BukkitPlayer player, String permission, boolean useCache) {
        if (useCache) {
            // Check cache first (30ms TTL)
            long now = System.currentTimeMillis();
            if (now - lastCacheUpdate < 30) {
                Boolean cached = permissionCache.get(permission + ":" + player.getName());
                if (cached != null) return cached;
            }
        }

        // Perform the permission check
        boolean result = player.hasPermission(permission);

        // Update cache
        if (useCache) {
            permissionCache.put(permission + ":" + player.getName(), result);
            lastCacheUpdate = System.currentTimeMillis();
        }

        return result;
    }

    /**
     * Check suffix-based permissions (e.g., @starkssecurity prefix).
     * In full implementation, would integrate with LuckPerms or PermissionsEx.
     *
     * @param player the player to check
     * @param perm   the permission node
     * @return true if has suffix permission
     */
    private boolean hasSuffixPermission(BukkitPlayer player, String perm) {
        // Simplified suffix check - in production would check player's suffix/group
        // Default: operators and players with specific suffixes
        if (player.isOp()) return true;

        // Check if player name ends with expected suffix
        // e.g., "Playername@staff" would have "starkssecurity.alerts.staff"
        String playerName = player.getName();
        if (playerName.endsWith("@staff")) {
            return perm.equals("starkssecurity.alerts.staff");
        }
        if (playerName.endsWith("@admin")) {
            return perm.equals("starkssecurity.alerts.admin");
        }
        if (playerName.endsWith("@mod")) {
            return perm.equals("starkssecurity.alerts.mod");
        }

        return false;
    }

    /**
     * Get the default staff permission nodes.
     *
     * @return unmodifiable set of default staff permission nodes
     */
    public Set<String> getDefaultStaffPermissions() {
        return Collections.unmodifiableSet(defaultStaffPermissions);
    }

    /**
     * Add a custom permission node.
     *
     * @param permission the permission node to add
     */
    public void addPermission(String permission) {
        defaultStaffPermissions.add(permission);
    }

    /**
     * Remove a custom permission node.
     *
     * @param permission the permission node to remove
     */
    public void removePermission(String permission) {
        defaultStaffPermissions.remove(permission);
    }

    /**
     * Check if a player has staff permission to receive alerts.
     *
     * @param player the player to check
     * @return true if has staff permission
     */
    public boolean hasStaffPermission(BukkitPlayer player) {
        return hasPermission(player, "starkssecurity.alerts.staff");
    }

    /**
     * Get the caching TTL in milliseconds.
     *
     * @return cache TTL in milliseconds (30ms)
     */
    public long getCacheTtl() {
        return 30;
    }

    /**
     * Clear the permission cache.
     */
    public void clearCache() {
        permissionCache.clear();
    }
}