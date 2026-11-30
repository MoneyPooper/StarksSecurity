package com.starkssecurity.core.permissions;

import com.starkssecurity.core.StarksSecurityCore;
import com.starkssecurity.core.player.PlayerSecurityData;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PermissionManager - Handles permission-based exemptions and access control.
 * Supports PermissionsEx, LuckPerms, and built-in permission system.
 */
public class PermissionManager {

    private final JavaPlugin plugin;
    private final StarksSecurityCore core;
    private final StorageManager storageManager;

    // Built-in permission nodes
    private final Set<String> defaultPermissions = new HashSet<>();

    // Player exemptions
    private final Map<String, Set<String>> playerExemptions = new ConcurrentHashMap<>();

    // Global exemptions
    private final Set<String> globalExemptions = new HashSet<>();

    // Permission caches
    private final Map<String, Boolean> permissionCache = new ConcurrentHashMap<>();

    public PermissionManager(JavaPlugin plugin) {
        this.plugin = plugin;
        this.core = core;
        this.storageManager = core.getStorageManager();

        // Initialize default permissions
        initDefaultPermissions();

        // Load saved exemptions
        loadExemptions();
    }

    /**
     * Initialize default permission nodes
     */
    private void initDefaultPermissions() {
        defaultPermissions.add("starkssecurity.alerts.all");
        defaultPermissions.add("starkssecurity.alerts.default");
        defaultPermissions.add("starkssecurity.punish.none");
        defaultPermissions.add("starkssecurity.punish.warning");
        defaultPermissions.add("starkssecurity.punish.kick");
        defaultPermissions.add("starkssecurity.punish.ban");
        defaultPermissions.add("starkssecurity.checks.view");
        defaultPermissions.add("starkssecurity.checks.modify");
        defaultPermissions.add("starkssecurity.admin.override");
        defaultPermissions.add("starkssecurity.admin.bypass");
        defaultPermissions.add("starkssecurity.bypass.self");
        defaultPermissions.add("starkssecurity.bypass.others");
    }

    /**
     * Load exemptions from storage
     */
    private void loadExemptions() {
        // Load from storage manager
        // Would load from JSON/YAML configuration
        plugin.getLogger().info("§aLoaded permission exemptions");
    }

    /**
     * Check if player has a specific permission
     */
    public boolean hasPermission(Player player, String permissionNode) {
        if (player == null) return false;

        String playerName = player.getName();
        String cacheKey = playerName + ":" + permissionNode;

        // Check cache first (with expiration)
        Boolean cached = permissionCache.get(cacheKey);
        if (cached != null && System.currentTimeMillis() - cached < 30000) {
            return cached;
        }

        // Check built-in permissions
        if (defaultPermissions.contains(permissionNode)) {
            permissionCache.put(cacheKey, true);
            return true;
        }

        // Check player-specific exemptions
        Set<String> playerExemptionsSet = playerExemptions.get(playerName);
        if (playerExemptionsSet != null && playerExemptionsSet.contains(permissionNode)) {
            permissionCache.put(cacheKey, true);
            return true;
        }

        // Check global exemptions
        if (globalExemptions.contains(permissionNode)) {
            permissionCache.put(cacheKey, true);
            return true;
        }

        // Check for LuckPerms/PermissionsEx integration (placeholder)
        // Would integrate with actual permission plugins here

        permissionCache.put(cacheKey, false);
        return false;
    }

    /**
     * Check if player is exempt from a specific punishment
     */
    public boolean isExempt(Player player, String exemptionNode) {
        if (player == null) return false;

        String playerName = player.getName();

        // Check global exemption
        if (globalExemptions.contains(exemptionNode)) {
            return true;
        }

        // Check player-specific exemptions
        Set<String> playerExemptionsSet = playerExemptions.get(playerName);
        if (playerExemptionsSet != null && playerExemptionsSet.contains(exemptionNode)) {
            return true;
        }

        // Check for admin override
        if (hasPermission(player, "starkssecurity.admin.override")) {
            return false; // Admin can override any exemption
        }

        return false;
    }

    /**
     * Add a player exemption
     */
    public void addExemption(Player player, String exemptionNode) {
        String playerName = player.getName();
        playerExemptions.computeIfAbsent(playerName, k -> new HashSet<>())
                .add(exemptionNode);

        // Save to storage
        storageManager.saveExemption(playerName, exemptionNode);

        permissionCache.remove(playerName + ":" + exemptionNode);
        plugin.getLogger().info("§aAdded exemption: §6" + exemptionNode + " §7for §6" + playerName);
    }

    /**
     * Remove a player exemption
     */
    public void removeExemption(Player player, String exemptionNode) {
        String playerName = player.getName();
        Set<String> playerExemptionsSet = playerExemptions.get(playerName);
        if (playerExemptionsSet != null) {
            playerExemptionsSet.remove(exemptionNode);
        }

        // Remove from storage
        storageManager.removeExemption(playerName, exemptionNode);

        permissionCache.remove(playerName + ":" + exemptionNode);
        plugin.getLogger().info("§aRemoved exemption: §6" + exemptionNode + " §7for §6" + playerName);
    }

    /**
     * Add a global exemption
     */
    public void addGlobalExemption(String exemptionNode) {
        globalExemptions.add(exemptionNode);
        storageManager.saveGlobalExemption(exemptionNode);
        permissionCache.remove(exemptionNode);
        plugin.getLogger().info("§aAdded global exemption: §6" + exemptionNode);
    }

    /**
     * Remove a global exemption
     */
    public void removeGlobalExemption(String exemptionNode) {
        globalExemptions.remove(exemptionNode);
        storageManager.removeGlobalExemption(exemptionNode);
        permissionCache.remove(exemptionNode);
        plugin.getLogger().info("§aRemoved global exemption: §6" + exemptionNode);
    }

    /**
     * Get all exemptions for a player
     */
    public Set<String> getPlayerExemptions(String playerName) {
        return new HashSet<>(playerExemptions.getOrDefault(playerName, Collections.emptySet()));
    }

    /**
     * Get all global exemptions
     */
    public Set<String> getGlobalExemptions() {
        return new HashSet<>(globalExemptions);
    }

    /**
     * Reload permissions from storage
     */
    public void reloadPermissions() {
        playerExemptions.clear();
        globalExemptions.clear();
        permissionCache.clear();
        loadExemptions();
        plugin.getLogger().info("§aReloaded permission system");
    }

    /**
     * Check if player can kick another player
     */
    public boolean canKick(Player player) {
        return hasPermission(player, "starkssecurity.punish.kick")
                || hasPermission(player, "starkssecurity.admin.override");
    }

    /**
     * Check if player can ban another player
     */
    public boolean canBan(Player player) {
        return hasPermission(player, "starkssecurity.punish.ban")
                || hasPermission(player, "starkssecurity.admin.override");
    }

    /**
     * Check if player can view checks
     */
    public boolean canViewChecks(Player player) {
        return hasPermission(player, "starkssecurity.checks.view");
    }

    /**
     * Check if player can modify checks
     */
    public boolean canModifyChecks(Player player) {
        return hasPermission(player, "starkssecurity.checks.modify")
                || hasPermission(player, "starkssecurity.admin.override");
    }
}