package com.starkssecurity.core.alert;

import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;
import org.bukkit.entity.Player as BukkitPlayer;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * AlertManager - Manages alert system with cooldown filtering,
 * permission-gated delivery, and staff notification capabilities.
 * Thread-safe using ConcurrentHashMap for cooldown tracking.
 */
public class AlertManager {

    // Player unique ID -> set of check IDs on cooldown
    private final ConcurrentHashMap<String, ConcurrentHashMap<String, Long>> playerCheckCooldowns
            = new ConcurrentHashMap<>();

    // Player unique ID -> total alerts sent
    private final ConcurrentHashMap<String, AtomicInteger> playerTotalAlerts
            = new ConcurrentHashMap<>();

    // Check ID -> list of alerts for that check
    private final ConcurrentHashMap<String, java.util.List<AlertContext>> alertsForCheck
            = new ConcurrentHashMap<>();

    // Global alert settings
    private double globalCooldownSeconds = 30.0;
    private boolean staffOnly = false;
    private String deliveryChannel = "chat";

    // Permission nodes for alert delivery
    private final Set<String> defaultStaffPermissions = new java.util.HashSet<>(java.util.Arrays.asList(
            "starkssecurity.alerts.staff",
            "starkssecurity.alerts.admin",
            "starkssecurity.alerts.mod"));

    /**
     * Constructor for AlertManager.
     */
    public AlertManager() {
        // Initialize alertsForCheck lists
        alertsForCheck.put("movement", new java.util.ArrayList<>());
        alertsForCheck.put("combat", new java.util.ArrayList<>());
        alertsForCheck.put("packet", new java.util.ArrayList<>());
        alertsForCheck.put("chat", new java.util.ArrayList<>());
    }

    /**
     * Send an alert for a detection result.
     *
     * @param result the DetectionResult containing violation data
     * @param player the player involved (can be null for system alerts)
     */
    public void sendAlert(DetectionResult result, Player player) {
        String playerUniqueId = "system";
        String playerName = "System";

        if (player != null) {
            playerUniqueId = player.getUniqueId().toString();
            playerName = player.getName();
        }

        // Check cooldown for this player and check
        String checkId = result.getCheckId();
        if (isOnCooldown(playerUniqueId, checkId)) {
            // Still on cooldown, skip this alert
            return;
        }

        // Update cooldown
        setCooldown(playerUniqueId, checkId, getCooldownForCheck(checkId));

        // Create alert context
        AlertContext alertContext = new AlertContext(
                "alert-" + System.currentTimeMillis(),
                playerName,
                playerUniqueId,
                result.getCheckId(),
                result.getCategory(),
                result.getConfidence(),
                result.getEvidence() != null ? result.getEvidence() : "No evidence",
                System.currentTimeMillis(),
                result.getMetadata() != null ? result.getMetadata() : new java.util.HashMap<>());

        // Add to alerts for this check
        alertsForCheck.computeIfAbsent(checkId, k -> new java.util.ArrayList<>()).add(alertContext);

        // Increment total alerts for player
        playerTotalAlerts.computeIfAbsent(playerUniqueId, k -> new AtomicInteger()).incrementAndGet();

        // Deliver the alert
        deliverAlert(alertContext, player);
    }

    /**
     * Get the alert context for a specific check and player.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return the AlertContext or null if no alert exists
     */
    public AlertContext getAlertContext(String playerUniqueId, String checkId) {
        java.util.List<AlertContext> alerts = alertsForCheck.get(checkId);
        if (alerts == null) return null;

        for (AlertContext alert : alerts) {
            if (alert.getPlayerUniqueId().equals(playerUniqueId)) {
                return alert;
            }
        }
        return null;
    }

    /**
     * Get the list of alerts for a specific player.
     *
     * @param playerUniqueId the player's unique ID
     * @return unmodifiable list of AlertContext objects
     */
    public java.util.List<AlertContext> getPlayerAlerts(String playerUniqueId) {
        java.util.List<AlertContext> allAlerts = new java.util.ArrayList<>();
        for (java.util.List<AlertContext> alerts : alertsForCheck.values()) {
            for (AlertContext alert : alerts) {
                if (alert.getPlayerUniqueId().equals(playerUniqueId)) {
                    allAlerts.add(alert);
                }
            }
        }
        return allAlerts;
    }

    /**
     * Check if a player is on cooldown for a specific check.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return true if on cooldown, false otherwise
     */
    public boolean isOnCooldown(String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Long> checkCooldowns = playerCheckCooldowns.get(playerUniqueId);
        if (checkCooldowns == null) return false;

        Long cooldownEnd = checkCooldowns.get(checkId);
        if (cooldownEnd == null) return false;

        // Check if cooldown has expired
        long now = System.currentTimeMillis();
        return now < cooldownEnd;
    }

    /**
     * Get the remaining cooldown time in milliseconds.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return remaining cooldown in milliseconds
     */
    public long getRemainingCooldown(String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Long> checkCooldowns = playerCheckCooldowns.get(playerUniqueId);
        if (checkCooldowns == null) return 0;

        Long cooldownEnd = checkCooldowns.get(checkId);
        if (cooldownEnd == null) return 0;

        long now = System.currentTimeMillis();
        if (now >= cooldownEnd) return 0;

        return cooldownEnd - now;
    }

    /**
     * Get the total number of alerts sent.
     *
     * @return total alert count
     */
    public int getTotalAlertsSent() {
        int total = 0;
        for (AtomicInteger count : playerTotalAlerts.values()) {
            total += count.get();
        }
        return total;
    }

    /**
     * Get the alerts sent for a specific check.
     *
     * @param checkId the check ID
     * @return list of alerts for this check
     */
    public java.util.List<AlertContext> getAlertsForCheck(String checkId) {
        return new java.util.ArrayList<>(alertsForCheck.getOrDefault(checkId, new java.util.ArrayList<>()));
    }

    /**
     * Reload the alert configuration from storage.
     */
    public void reloadConfig() {
        // In full implementation, would load from alerts.yml
        // For now, use default values
        this.globalCooldownSeconds = 30.0;
        this.staffOnly = false;
        this.deliveryChannel = "chat";
    }

    /**
     * Check if the sender has staff permission to receive alerts.
     *
     * @param player the player to check
     * @return true if has staff permission, false otherwise
     */
    public boolean hasStaffPermission(Player player) {
        if (player == null) return false;

        String playerName = player.getName();
        // Check for permission nodes
        for (String perm : defaultStaffPermissions) {
            if (hasPermission(player, perm)) {
                return true;
            }
        }

        // Check for admin group prefix
        if (hasPermission(player, "starkssecurity.alerts.admin")) {
            return true;
        }

        // Check for mod group prefix
        if (hasPermission(player, "starkssecurity.alerts.mod")) {
            return true;
        }

        return false;
    }

    /**
     * Check if a player has a specific permission.
     *
     * @param player the player to check
     * @param permission the permission node to check
     * @return true if the player has the permission
     */
    private boolean hasPermission(Player player, String permission) {
        // In full implementation, would use LuckPerms or PermissionsEx
        // For now, check default operator and op-like permissions
        if (player.isOp()) return true;

        // Check suffix-based permissions (e.g., @starkssecurity)
        // This is a simplified check
        return false;
    }

    /**
     * Get the cooldown duration in milliseconds for a specific check type.
     *
     * @param checkId the check ID
     * @return cooldown duration in milliseconds
     */
    private long getCooldownForCheck(String checkId) {
        long baseCooldown = (long) (globalCooldownSeconds * 1000);

        // Adjust cooldown based on check type
        switch (checkId) {
            case "movement":
                return baseCooldown / 2; // Shorter cooldown for movement
            case "combat":
                return baseCooldown; // Default cooldown
            case "packet":
                return baseCooldown / 2; // Shorter cooldown for packets
            case "chat":
                return baseCooldown * 2; // Longer cooldown for chat
            default:
                return baseCooldown;
        }
    }

    /**
     * Set a cooldown for a player and check type.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @param cooldownEnd    the timestamp when cooldown ends
     */
    private void setCooldown(String playerUniqueId, String checkId, long cooldownEnd) {
        playerCheckCooldowns.computeIfAbsent(playerUniqueId, k -> new ConcurrentHashMap<>())
                .put(checkId, cooldownEnd);
    }

    /**
     * Alert context class containing alert metadata.
     */
    public static class AlertContext {
        private final String alertId;
        private final String playerName;
        private final String playerUniqueId;
        private final String checkId;
        private final String category;
        private final double confidence;
        private final String evidence;
        private final long timestamp;
        private final Map<String, Object> metadata;

        /**
         * Constructor for AlertContext.
         *
         * @param alertId          the alert ID
         * @param playerName       the player name
         * @param playerUniqueId   the player unique ID
         * @param checkId          the check ID
         * @param category         the check category
         * @param confidence       the confidence value (0.0 to 1.0)
         * @param evidence         the evidence string
         * @param timestamp        the timestamp in milliseconds
         * @param metadata         the metadata map
         */
        public AlertContext(String alertId, String playerName, String playerUniqueId,
                            String checkId, String category, double confidence,
                            String evidence, long timestamp, Map<String, Object> metadata) {
            this.alertId = alertId;
            this.playerName = playerName;
            this.playerUniqueId = playerUniqueId;
            this.checkId = checkId;
            this.category = category;
            this.confidence = confidence;
            this.evidence = evidence;
            this.timestamp = timestamp;
            this.metadata = metadata != null ? metadata : new java.util.HashMap<>();
        }

        /**
         * Get the alert ID.
         *
         * @return alert ID
         */
        public String getAlertId() {
            return alertId;
        }

        /**
         * Get the player name.
         *
         * @return player name
         */
        public String getPlayerName() {
            return playerName;
        }

        /**
         * Get the player unique ID.
         *
         * @return player unique ID
         */
        public String getPlayerUniqueId() {
            return playerUniqueId;
        }

        /**
         * Get the check ID.
         *
         * @return check ID
         */
        public String getCheckId() {
            return checkId;
        }

        /**
         * Get the category.
         *
         * @return category
         */
        public String getCategory() {
            return category;
        }

        /**
         * Get the confidence value.
         *
         * @return confidence (0.0 to 1.0)
         */
        public double getConfidence() {
            return confidence;
        }

        /**
         * Get the evidence string.
         *
         * @return evidence
         */
        public String getEvidence() {
            return evidence;
        }

        /**
         * Get the timestamp.
         *
         * @return timestamp in milliseconds
         */
        public long getTimestamp() {
            return timestamp;
        }

        /**
         * Get the metadata map.
         *
         * @return unmodifiable metadata map
         */
        public Map<String, Object> getMetadata() {
            return java.util.Collections.unmodifiableMap(metadata);
        }

        /**
         * Get a formatted timestamp string.
         *
         * @return formatted timestamp
         */
        public String getFormattedTimestamp() {
            return String.format("%1$tY-%1$tm-%1$td %1$tH:%1$tM:%1$tS", timestamp);
        }

        /**
         * Build a human-readable summary.
         *
         * @return summary string
         */
        public String buildSummary() {
            StringBuilder sb = new StringBuilder();
            sb.append("§6Alert: §f").append(playerName)
                    .append(" §7check: §f").append(checkId)
                    .append(" §7category: §f").append(category)
                    .append(" §7confidence: §f").append(String.format("%.2f", confidence))
                    .append(" §7evidence: §f").append(evidence);
            return sb.toString();
        }
    }
}