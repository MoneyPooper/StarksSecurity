package com.starkssecurity.core.alerts;

import com.starkssecurity.core.StarksSecurityCore;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.PlayerSecurityData;
import com.starkssecurity.core.permissions.PermissionManager;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * AlertManager - Handles real-time staff alerts for security violations.
 * Includes alert cooldowns, filtering, and permission-based delivery.
 */
public class AlertManager {

    private final JavaPlugin plugin;
    private final StarksSecurityCore core;
    private final PermissionManager permissionManager;
    private final StorageManager storageManager;

    // Alert registry by check ID
    private final Map<String, List<AlertContext>> alertHistory = new ConcurrentHashMap<>();

    // Alert cooldowns per player-check combination
    private final Map<String, Long> alertCooldowns = new ConcurrentHashMap<>();

    // Configurable alert thresholds
    private double globalAlertThreshold = 0.65;

    // Alert delivery tracking
    private final Map<String, Long> lastAlertSent = new ConcurrentHashMap<>();

    public AlertManager(JavaPlugin plugin) {
        this.plugin = plugin;
        this.core = core;
        this.permissionManager = core.getPermissionManager();
        this.storageManager = core.getStorageManager();
    }

    /**
     * Schedule an alert for delivery
     */
    public void scheduleAlert(AlertContext context) {
        String playerName = context.getPlayerName();
        String checkId = context.getCheckId();
        String cooldownKey = playerName + ":" + checkId;

        // Check cooldown
        long lastSent = lastAlertSent.getOrDefault(cooldownKey, 0L);
        long cooldownDuration = getCooldownDuration(checkId);

        if (System.currentTimeMillis() - lastSent < cooldownDuration) {
            // Too soon, skip or downgrade
            return;
        }

        // Check if alert should be filtered
        if (shouldFilterAlert(context)) {
            return;
        }

        // Check permissions for delivery
        if (!shouldDeliverAlert(context)) {
            return;
        }

        // Send the alert to staff
        sendAlert(context);

        // Update tracking
        lastAlertSent.put(cooldownKey, System.currentTimeMillis());
        alertHistory.computeIfAbsent(checkId, k -> new CopyOnWriteArrayList<>()).add(context);
    }

    /**
     * Determine if an alert should be filtered
     */
    private boolean shouldFilterAlert(AlertContext context) {
        // Filter repeated alerts for the same check
        List<AlertContext> recentAlerts = alertHistory.getOrDefault(context.getCheckId(), Collections.emptyList());
        for (AlertContext recent : recentAlerts) {
            if (recent.getPlayerName().equals(context.getPlayerName())
                    && System.currentTimeMillis() - recent.getTimestamp() < 300000) { // 5 min
                // Similar alert already sent recently, filter
                return true;
            }
        }
        return false;
    }

    /**
     * Determine if alert should be delivered based on permissions
     */
    private boolean shouldDeliverAlert(AlertContext context) {
        Player player = Bukkit.getPlayerExact(context.getPlayerName());
        if (player == null) return true; // Player not online, deliver anyway

        // Check if recipient has permission to see this type of alert
        // Staff members with appropriate permissions will receive alerts
        // This is managed by the server's permission system

        // Check global alert threshold
        if (context.getConfidence() < globalAlertThreshold) {
            return false;
        }

        return true;
    }

    /**
     * Send alert to staff
     */
    private void sendAlert(AlertContext context) {
        String message = buildAlertMessage(context);

        // Broadcast to all online staff/admins
        for (Player staff : Bukkit.getOnlinePlayers()) {
            if (hasStaffPermission(staff)) {
                staff.sendMessage(
                        "§[StarksSecurity Alert] §6" + message);
            }
        }

        // Could also send to console, Discord webhook, etc.
        plugin.getLogger().info("§[StarksSecurity] " + message);
    }

    /**
     * Build human-readable alert message
     */
    private String buildAlertMessage(AlertContext context) {
        StringBuilder sb = new StringBuilder();
        sb.append("Check: ")
          .append(context.getCheckId())
          .append(" | Player: ")
          .append(context.getPlayerName())
          .append(" (§")
          .append(context.getUniqueId())
          .append(")")
          .append(" | Confidence: ")
          .append(String.format("%.2f", context.getConfidence()))
          .append(" | Category: ")
          .append(context.getCategory());

        // Add evidence summary
        if (context.hasEvidence()) {
            sb.append(" | Evidence: ");
            Map<String, Object> evidence = context.getEvidence();
            int evidenceCount = evidence.size();
            sb.append(evidenceCount).append(" fields");
        }

        // Add severity if available
        Object severityObj = context.getMetadata("severity");
        if (severityObj != null) {
            sb.append(" | Severity: ").append(severityObj);
        }

        return sb.toString();
    }

    /**
     * Check if player has staff permission
     */
    private boolean hasStaffPermission(Player player) {
        // Check for staff/administrator permissions
        return permissionManager.hasPermission(player, "starkssecurity.alerts.all")
                || permissionManager.hasPermission(player, "starkssecurity.alerts." + context.getCheckId());
    }

    /**
     * Get cooldown duration for a check ID (ms)
     */
    private long getCooldownDuration(String checkId) {
        // Default cooldowns based on check severity
        switch (checkId) {
            case "flight":
            case "speed":
                return 60000; // 1 minute
            case "reach":
            case "invalid-movement":
                return 120000; // 2 minutes
            default:
                return 300000; // 5 minutes
        }
    }

    /**
     * Get alert history for a check
     */
    public List<AlertContext> getAlertHistory(String checkId) {
        return new ArrayList<>(alertHistory.getOrDefault(checkId, Collections.emptyList()));
    }

    /**
     * Get recent alerts (last N)
     */
    public List<AlertContext> getRecentAlerts(int count) {
        List<AlertContext> allAlerts = new ArrayList<>();
        for (List<AlertContext> history : alertHistory.values()) {
            allAlerts.addAll(history);
        }
        allAlerts.sort(Comparator.comparingLong(AlertContext::getTimestamp).reversed());
        return allAlerts.subList(0, Math.min(count, allAlerts.size()));
    }

    /**
     * Clear alerts for a player
     */
    public void clearPlayerAlerts(String playerName) {
        alertHistory.values().removeIf(history ->
                history.removeIf(context -> context.getPlayerName().equals(playerName)));
        lastAlertSent.remove(playerName + ":");
    }

    /**
     * Clear all alerts
     */
    public void clearAllAlerts() {
        alertHistory.clear();
        lastAlertSent.clear();
    }

    /**
     * Get global alert threshold
     */
    public double getGlobalAlertThreshold() {
        return globalAlertThreshold;
    }

    /**
     * Set global alert threshold
     */
    public void setGlobalAlertThreshold(double threshold) {
        this.globalAlertThreshold = Math.max(0.0, Math.min(1.0, threshold));
    }

    /**
     * Alert context model
     */
    public static class AlertContext {
        private final String playerName;
        private final String uniqueId;
        private final String checkId;
        private final String category;
        private final double confidence;
        private final Map<String, Object> evidence;
        private final long timestamp;
        private final Map<String, Object> metadata;

        public AlertContext(String playerName, String uniqueId, String checkId,
                            String category, double confidence,
                            Map<String, Object> evidence, long timestamp) {
            this.playerName = playerName;
            this.uniqueId = uniqueId;
            this.checkId = checkId;
            this.category = category;
            this.confidence = confidence;
            this.evidence = evidence != null ? new HashMap<>(evidence) : new HashMap<>();
            this.timestamp = timestamp;
            this.metadata = new HashMap<>();
        }

        // Getters
        public String getPlayerName() {
            return playerName;
        }

        public String getUniqueId() {
            return uniqueId;
        }

        public String getCheckId() {
            return checkId;
        }

        public String getCategory() {
            return category;
        }

        public double getConfidence() {
            return confidence;
        }

        /**
         * Get evidence value by key
         */
        @SuppressWarnings("unchecked")
        public <T> T getEvidence(String key) {
            return (T) evidence.get(key);
        }

        /**
         * Check if evidence contains key
         */
        public boolean hasEvidence(String key) {
            return evidence.containsKey(key);
        }

        /**
         * Get all evidence
         */
        public Map<String, Object> getEvidenceMap() {
            return new HashMap<>(evidence);
        }

        /**
         * Get metadata value
         */
        @SuppressWarnings("unchecked")
        public <T> T getMetadata(String key) {
            return (T) metadata.get(key);
        }

        /**
         * Add metadata
         */
        public void addMetadata(String key, Object value) {
            metadata.put(key, value);
        }

        /**
         * Check if metadata contains key
         */
        public boolean hasMetadata(String key) {
            return metadata.containsKey(key);
        }

        /**
         * Get all metadata entries
         */
        public Map<String, Object> getAllMetadata() {
            return new HashMap<>(metadata);
        }

        /**
         * Get formatted timestamp
         */
        public String getFormattedTimestamp() {
            return formatTimestamp(timestamp);
        }

        private static String formatTimestamp(long ms) {
            long seconds = ms / 1000;
            long minutes = seconds / 60;
            long hours = minutes / 60;
            long days = hours / 24;

            if (days > 0) {
                return days + "d " + (hours % 24) + "h ago";
            } else if (hours > 0) {
                return hours + "h " + (minutes % 60) + "m ago";
            } else if (minutes > 0) {
                return minutes + "m " + (seconds % 60) + "s ago";
            } else {
                return seconds + "s ago";
            }
        }

        /**
         * Build summary string
         */
        public String buildSummary() {
            StringBuilder sb = new StringBuilder();
            sb.append("Check: ").append(checkId);
            sb.append(" | Player: ").append(playerName);
            sb.append(" (§").append(uniqueId).append(")");
            sb.append(" | Confidence: ").append(String.format("%.2f", confidence));
            sb.append(" | Category: ").append(category);
            return sb.toString();
        }
    }
}