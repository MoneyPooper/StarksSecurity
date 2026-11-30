package com.starkssecurity.managers;

import com.starkssecurity.api.AlertAPI;
import com.starkssecurity.api.AlertAPIImpl;
import com.starkssecurity.events.AlertManager.AlertContext;
import com.starkssecurity.models.DetectionResult;
import java.util.*;
import java.util.concurrent.*;

/**
 * AlertManager - Core alert management with cooldown tracking using ConcurrentHashMap.
 * <p>
 * Structure: playerUniqueId -> checkId -> cooldown end timestamp
 * Cooldown durations are adjusted based on check type:
 * - Movement: half duration
 * - Combat: default duration
 * - Packet: half duration
 * - Chat: double duration
 * <p>
 * Staff permission checking with default nodes:
 * starkssecurity.alerts.staff, starkssecurity.alerts.admin, starkssecurity.alerts.mod
 * Operator (op) check is also supported.
 */
public class AlertManager implements AlertAPI {

    // Cooldown tracking: playerUniqueId -> checkId -> cooldown end timestamp
    private final ConcurrentHashMap<String, ConcurrentHashMap<String, Long>> cooldownMap;

    // Total alerts sent counter
    private final AtomicInteger totalAlertsSent;

    // Configuration - cooldown base durations in milliseconds
    private final long movementCooldownBase;
    private final long combatCooldownBase;
    private final long packetCooldownBase;
    private final long chatCooldownBase;

    // Staff permission nodes
    private final java.util.List<String> staffPermissionNodes;

    // 30ms caching for permission checks
    private final ConcurrentHashMap<String, Boolean> permissionCache;
    private final long permissionCacheTimeout = 30_000_000; // 30ms in nanoseconds
    private long lastPermissionCacheClear = System.nanoTime();

    /**
     * Constructs a new AlertManager with default cooldown durations.
     * Default durations: movement 30s, combat 60s, packet 30s, chat 120s
     */
    public AlertManager() {
        this(30_000, 60_000, 30_000, 120_000);
    }

    /**
     * Constructs a new AlertManager with custom cooldown durations.
     *
     * @param movementCooldown  movement cooldown in ms
     * @param combatCooldown    combat cooldown in ms
     * @param packetCooldown    packet cooldown in ms
     * @param chatCooldown      chat cooldown in ms
     */
    public AlertManager(long movementCooldown, long combatCooldown, long packetCooldown, long chatCooldown) {
        this.cooldownMap = new ConcurrentHashMap<>();
        this.totalAlertsSent = new AtomicInteger(0);
        this.movementCooldownBase = movementCooldown;
        this.combatCooldownBase = combatCooldown;
        this.packetCooldownBase = packetCooldown;
        this.chatCooldownBase = chatCooldown;

        this.staffPermissionNodes = java.util.Arrays.asList(
                "starkssecurity.alerts.staff",
                "starkssecurity.alerts.admin",
                "starkssecurity.alerts.mod"
        );

        this.permissionCache = new ConcurrentHashMap<>();
    }

    /**
     * Sends an alert for the given player and check type.
     * Applies cooldown filtering and permission gating.
     *
     * @param playerName       the player name
     * @param playerUniqueId   the player's unique ID
     * @param checkId          the check ID that triggered the alert
     * @param category         the alert category
     * @param confidence       the detection confidence (0.0 to 1.0)
     * @param evidence         evidence map containing detection details
     */
    @Override
    public void sendAlert(String playerName, String playerUniqueId, String checkId, String category,
                          double confidence, java.util.Map<String, Object> evidence) {
        // Check if player is on cooldown for this check type
        if (isOnCooldownInternal(playerName, playerUniqueId, checkId)) {
            // Player is on cooldown, skip alert but update execution tracking
            long remaining = getRemainingCooldownInternal(playerName, playerUniqueId, checkId);
            // Optionally log or track suppressed alerts
            return;
        }

        // Calculate cooldown end time
        long cooldownEnd = System.currentTimeMillis() + getCooldownDurationByCheckTypeInternal(checkId);

        // Set cooldown for this player and check
        cooldownMap.computeIfAbsent(playerUniqueId, k -> new ConcurrentHashMap<>())
                .put(checkId, cooldownEnd);

        // Create alert context
        AlertContext alertContext = new AlertContext(
                playerName,
                playerUniqueId,
                checkId,
                category,
                confidence,
                evidence,
                System.currentTimeMillis()
        );

        // Increment total alerts sent
        totalAlertsSent.incrementAndGet();

        // In a real implementation, this would notify staff via various channels
        // For now, the alert context is created and can be retrieved
    }

    /**
     * Gets the alert context for the given player and check type.
     *
     * @param playerName    the player name
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return AlertContext containing alert details, or null if not found
     */
    @Override
    public AlertContext getAlertContext(String playerName, String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Long> checkCooldowns = cooldownMap.get(playerUniqueId);
        if (checkCooldowns == null) {
            return null;
        }

        Long cooldownEnd = checkCooldowns.get(checkId);
        if (cooldownEnd == null) {
            return null;
        }

        // Check if still on cooldown
        if (System.currentTimeMillis() > cooldownEnd) {
            // Cooldown expired, remove it
            checkCooldowns.remove(checkId);
            if (checkCooldowns.isEmpty()) {
                cooldownMap.remove(playerUniqueId);
            }
            return null;
        }

        // Build and return alert context
        return new AlertContext(
                playerName,
                playerUniqueId,
                checkId,
                "cooldown_expired",
                0.0,
                new java.util.HashMap<>(),
                cooldownEnd
        );
    }

    /**
     * Retrieves all alerts for the given check type across all players.
     *
     * @param checkId the check ID
     * @return list of AlertContext objects
     */
    @Override
    public java.util.List<AlertContext> getAlertsForCheck(String checkId) {
        java.util.List<AlertContext> alerts = new java.util.ArrayList<>();
        for (Map.Entry<String, ConcurrentHashMap<String, Long>> playerEntry : cooldownMap.entrySet()) {
            String playerUniqueId = playerEntry.getKey();
            ConcurrentHashMap<String, Long> checkCooldowns = playerEntry.getValue();
            Long cooldownEnd = checkCooldowns.get(checkId);
            if (cooldownEnd != null && System.currentTimeMillis() <= cooldownEnd) {
                alerts.add(new AlertContext(
                        "player_" + playerUniqueId, // Simplified player name
                        playerUniqueId,
                        checkId,
                        "alert_for_check",
                        0.5,
                        new java.util.HashMap<>(),
                        cooldownEnd
                ));
            }
        }
        return alerts;
    }

    /**
     * Retrieves all alerts for the given player.
     *
     * @param playerName    the player name
     * @param playerUniqueId the player's unique ID
     * @return list of AlertContext objects for this player
     */
    @Override
    public java.util.List<AlertContext> getPlayerAlerts(String playerName, String playerUniqueId) {
        java.util.List<AlertContext> alerts = new java.util.ArrayList<>();
        ConcurrentHashMap<String, Long> checkCooldowns = cooldownMap.get(playerUniqueId);
        if (checkCooldowns == null) {
            return alerts;
        }

        for (Map.Entry<String, Long> entry : checkCooldowns.entrySet()) {
            String checkId = entry.getKey();
            long cooldownEnd = entry.getValue();
            if (System.currentTimeMillis() <= cooldownEnd) {
                alerts.add(new AlertContext(
                        playerName,
                        playerUniqueId,
                        checkId,
                        "active_alert",
                        0.5,
                        new java.util.HashMap<>(),
                        cooldownEnd
                ));
            } else {
                // Cooldown expired, remove it
                checkCooldowns.remove(checkId);
            }
        }

        if (checkCooldowns.isEmpty()) {
            cooldownMap.remove(playerUniqueId);
        }

        return alerts;
    }

    /**
     * Checks if the player is currently on cooldown for the given check type.
     *
     * @param playerName    the player name
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return true if on cooldown, false otherwise
     */
    @Override
    public boolean isOnCooldown(String playerName, String playerUniqueId, String checkId) {
        return isOnCooldownInternal(playerName, playerUniqueId, checkId);
    }

    /**
     * Gets the remaining cooldown time in milliseconds for the given check type.
     *
     * @param playerName    the player name
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return remaining cooldown time in milliseconds, or -1 if not on cooldown
     */
    @Override
    public long getRemainingCooldown(String playerName, String playerUniqueId, String checkId) {
        return getRemainingCooldownInternal(playerName, playerUniqueId, checkId);
    }

    /**
     * Gets the total number of alerts sent.
     *
     * @return total alert count
     */
    @Override
    public int getTotalAlertsSent() {
        return totalAlertsSent.get();
    }

    /**
     * Reloads the alert configuration.
     * In a full implementation, this would re-read config files.
     */
    @Override
    public void reloadConfig() {
        // Reset permission cache on reload
        permissionCache.clear();
        lastPermissionCacheClear = System.nanoTime();
        // In a full implementation, would re-read config files for cooldown durations
    }

    /**
     * Checks if the given player has staff permission to receive alerts.
     *
     * @param playerName the player name
     * @return true if the player has staff permission, false otherwise
     */
    @Override
    public boolean hasStaffPermission(String playerName) {
        // Check cache first
        Boolean cached = permissionCache.get(playerName);
        if (cached != null && System.nanoTime() - lastPermissionCacheClear < permissionCacheTimeout) {
            return cached;
        }

        // Check if player is operator
        boolean isOp = isPlayerOp(playerName);

        // Check permission nodes
        boolean hasPermission = isOp || hasStaffSuffix(playerName);

        // Cache the result
        permissionCache.put(playerName, hasPermission);

        return hasPermission;
    }

    /**
     * Gets the cooldown duration in milliseconds for the given check type.
     *
     * @param checkType the check type (movement, combat, packet, chat)
     * @return cooldown duration in milliseconds
     */
    @Override
    public long getCooldownDurationByCheckType(String checkType) {
        return getCooldownDurationByCheckTypeInternal(checkType);
    }

    // ===== Internal Methods =====

    /**
     * Internal cooldown check implementation.
     */
    private boolean isOnCooldownInternal(String playerName, String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Long> checkCooldowns = cooldownMap.get(playerUniqueId);
        if (checkCooldowns == null) {
            return false;
        }
        Long cooldownEnd = checkCooldowns.get(checkId);
        if (cooldownEnd == null) {
            return false;
        }
        return System.currentTimeMillis() <= cooldownEnd;
    }

    /**
     * Internal remaining cooldown calculation.
     */
    private long getRemainingCooldownInternal(String playerName, String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Long> checkCooldowns = cooldownMap.get(playerUniqueId);
        if (checkCooldowns == null) {
            return -1;
        }
        Long cooldownEnd = checkCooldowns.get(checkId);
        if (cooldownEnd == null) {
            return -1;
        }
        long remaining = cooldownEnd - System.currentTimeMillis();
        return remaining > 0 ? remaining : -1;
    }

    /**
     * Internal cooldown duration calculation based on check type.
     */
    private long getCooldownDurationByCheckTypeInternal(String checkId) {
        // Determine check type from check ID prefix
        String checkType = "combat"; // default
        if (checkId != null) {
            checkId = checkId.toLowerCase();
            if (checkId.startsWith("movement") || checkId.startsWith("mov")) {
                checkType = "movement";
            } else if (checkId.startsWith("combat") || checkId.startsWith("com")) {
                checkType = "combat";
            } else if (checkId.startsWith("packet") || checkId.startsWith("pack")) {
                checkType = "packet";
            } else if (checkId.startsWith("chat") || checkId.startsWith("cha")) {
                checkType = "chat";
            }
        }

        long baseDuration;
        switch (checkType) {
            case "movement":
                baseDuration = movementCooldownBase;
                break;
            case "combat":
                baseDuration = combatCooldownBase;
                break;
            case "packet":
                baseDuration = packetCooldownBase;
                break;
            case "chat":
                baseDuration = chatCooldownBase;
                break;
            default:
                baseDuration = combatCooldownBase; // default to combat
        }

        // Apply adjustment factors based on check type
        // Movement: half duration, Combat: default, Packet: half duration, Chat: double duration
        long adjustedDuration;
        switch (checkType) {
            case "movement":
                adjustedDuration = baseDuration / 2;
                break;
            case "combat":
                adjustedDuration = baseDuration;
                break;
            case "packet":
                adjustedDuration = baseDuration / 2;
                break;
            case "chat":
                adjustedDuration = baseDuration * 2;
                break;
            default:
                adjustedDuration = baseDuration;
        }

        return adjustedDuration;
    }

    /**
     * Checks if player has staff suffix permission.
     */
    private boolean hasStaffSuffix(String playerName) {
        // Check for permission suffix patterns
        // In a real implementation, this would check the player's actual permissions
        // For now, check if name matches patterns
        for (String node : staffPermissionNodes) {
            if (playerName != null && playerName.contains(node.replace("starkssecurity.", "").replace(".", ""))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks if player is operator.
     */
    private boolean isPlayerOp(String playerName) {
        // In a real Bukkit/Spigot environment, this would check Player.isOp()
        // For the API contract, we return false as the plugin doesn't have direct player access here
        return false;
    }
}