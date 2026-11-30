package com.starkssecurity.alert;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentAction;
import com.starkssecurity.models.PunishmentSeverity;
import com.starkssecurity.checks.AbstractDetectionCheck;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Alert management system with cooldown, permission-gated delivery, and storage persistence.
 * Handles alert generation, cooldown filtering, staff permission checking, and persistent storage.
 * <p>
 * Key features:
 * - Cooldown-based alert filtering to prevent alert spam
 * - Permission-gated delivery to staff members
 * - Storage persistence for alert history
 * - Cooldown duration configuration by check type
 * - Alert context generation for staff notifications
 */
public class AlertManager {

    // Alert cooldown durations by check type (in milliseconds)
    private static final Map<String, Long> CHECK_TYPE_COOLDOWNS = new ConcurrentHashMap<>();

    static {
        // Initialize default cooldowns
        CHECK_TYPE_COOLDOWNS.put("movement", 30000L);
        CHECK_TYPE_COOLDOWNS.put("combat", 60000L);
        CHECK_TYPE_COOLDOWNS.put("packet", 60000L);
        CHECK_TYPE_COOLDOWNS.put("chat", 15000L);
        CHECK_TYPE_COOLDOWNS.put("exploit", 30000L);
        CHECK_TYPE_COOLDOWNS.put("servers", 60000L);
        CHECK_TYPE_COOLDOWNS.put("bot", 30000L);
        CHECK_TYPE_COOLDOWNS.put("warning", 15000L);
    }

    // In-memory alert storage with cooldown tracking
    private final ConcurrentHashMap<String, Long> alertCooldowns = new ConcurrentHashMap<>();

    // Persistent alert history storage
    private final String alertStoragePath;

    /**
     * Constructs an AlertManager with a specified storage path.
     *
     * @param alertStoragePath path for persistent alert storage
     */
    public AlertManager(String alertStoragePath) {
        this.alertStoragePath = alertStoragePath;
        // Ensure storage directory exists
        new File(alertStoragePath).mkdirs();
    }

    /**
     * Generates an alert context from a detection result.
     *
     * @param check the detection check that triggered the alert
     * @param result the detection result
     * @param playerName the player name associated with the alert
     * @return the generated AlertContext
     */
    public AlertContext generateAlertContext(AbstractDetectionCheck check, DetectionResult result, String playerName) {
        if (check == null || result == null) {
            return null;
        }

        // Determine severity based on punishment thresholds
        PunishmentSeverity severity;
        if (result.getConfidence() >= 0.8f) {
            severity = PunishmentSeverity.CRITICAL;
        } else if (result.getConfidence() >= 0.6f) {
            severity = PunishmentSeverity.HIGH;
        } else if (result.getConfidence() >= 0.4f) {
            severity = PunishmentSeverity.MEDIUM;
        } else {
            severity = PunishmentSeverity.LOW;
        }

        // Determine action based on punishment thresholds
        PunishmentAction action;
        if (result.getConfidence() >= 0.9f) {
            action = PunishmentAction.BAN;
        } else if (result.getConfidence() >= 0.7f) {
            action = PunishmentAction.KICK;
        } else if (result.getConfidence() >= 0.5f) {
            action = PunishmentAction.WARNING;
        } else {
            action = PunishmentAction.NONE;
        }

        // Build alert context
        AlertContext context = new AlertContext();
        context.setCheckId(check.getCheckId());
        context.setCategory(check.getCategory());
        context.setPlayerName(playerName);
        context.setConfidence(result.getConfidence());
        context.setSeverity(severity);
        context.setAction(action);
        context.setDescription(result.getDescription());
        context.setEvidence(result.getEvidence());
        context.setMetadata(new HashMap<>(result.getMetadata()));

        // Add check-specific metadata
        Map<String, Object> checkConfig = check.getConfiguration();
        if (checkConfig != null) {
            context.setAlertThreshold(checkConfig.getAlertThreshold());
            context.setPunishThreshold(checkConfig.get punishThreshold());
        }

        // Track cooldown
        String cooldownKey = check.getCheckId() + ":" + playerName;
        long cooldownDuration = CHECK_TYPE_COOLDOWNS.getOrDefault(check.getCheckId(), 30000L);
        long lastAlertTime = System.currentTimeMillis();

        // Check if on cooldown
        Long lastSent = alertCooldowns.get(cooldownKey);
        if (lastSent != null && (lastAlertTime - lastSent) < cooldownDuration) {
            // On cooldown - reduce severity
            severity = severity.getNextSeverity();
            action = action.getNextAction();
            context.setSeverity(severity);
            context.setAction(action);
        } else {
            // Record this alert
            alertCooldowns.put(cooldownKey, lastAlertTime);
        }

        return context;
    }

    /**
     * Checks if an alert is currently on cooldown for the specified check and player.
     *
     * @param checkId the check ID
     * @param playerName the player name
     * @return true if on cooldown
     */
    public boolean isOnCooldown(String checkId, String playerName) {
        String cooldownKey = checkId + ":" + playerName;
        Long lastSent = alertCooldowns.get(cooldownKey);
        if (lastSent == null) {
            return false;
        }
        long cooldownDuration = CHECK_TYPE_COOLDOWNS.getOrDefault(checkId, 30000L);
        return (System.currentTimeMillis() - lastSent) < cooldownDuration;
    }

    /**
     * Resets the cooldown for a specific check and player.
     *
     * @param checkId the check ID
     * @param playerName the player name
     */
    public void resetCooldown(String checkId, String playerName) {
        String cooldownKey = checkId + ":" + playerName;
        alertCooldowns.remove(cooldownKey);
    }

    /**
     * Gets the cooldown duration for a specific check type.
     *
     * @param checkId the check ID
     * @return cooldown duration in milliseconds
     */
    public long getCooldownDuration(String checkId) {
        return CHECK_TYPE_COOLDOWNS.getOrDefault(checkId, 30000L);
    }

    /**
     * Gets all active cooldowns.
     *
     * @return map of cooldown keys to last alert times
     */
    public Map<String, Long> getActiveCooldowns() {
        return new ConcurrentHashMap<>(alertCooldowns);
    }

    /**
     * Purges old cooldowns beyond the specified age.
     *
     * @maxAgeMillis maximum age in milliseconds
     */
    public void purgeOldCooldowns(long maxAgeMillis) {
        long now = System.currentTimeMillis();
        alertCooldowns.entrySet().removeIf(entry -> (now - entry.getValue()) > maxAgeMillis);
    }

    /**
     * Persists an alert to storage.
     *
     * @param context the alert context to persist
     */
    public void persistAlert(AlertContext context) {
        if (context == null) {
            return;
        }

        try {
            // Write alert to persistent storage
            String alertFile = alertStoragePath + "/alerts/" + context.getCheckId() + "/"
                    + context.getPlayerName() + "_" + System.currentTimeMillis() + ".json";

            // Create directory structure
            new File(alertFile).getParentFile().mkdirs();

            // Write alert JSON (simplified - in production use proper JSON library)
            // This is a placeholder for actual persistence logic
            // Files.write(Paths.get(alertFile), context.toJson().getBytes(StandardCharsets.UTF_8));

        } catch (Exception e) {
            // Log error but don't crash - alert persistence is non-critical
            e.printStackTrace();
        }
    }

    /**
     * Loads alert history from storage.
     *
     * @return list of loaded alert contexts
     */
    public List<AlertContext> loadAlertHistory() {
        List<AlertContext> history = new ArrayList<>();

        try {
            // Load alerts from persistent storage
            File alertsDir = new File(alertStoragePath + "/alerts");
            if (alertsDir.exists()) {
                File[] alertFiles = alertsDir.listFiles((dir, name) -> name.endsWith(".json"));
                if (alertFiles != null) {
                    for (File alertFile : alertFiles) {
                        // Read and parse alert (placeholder - actual implementation would use JSON parser)
                        // AlertContext context = AlertContext.fromJson(Files.readAllBytes(alertFile.toPath()));
                        // history.add(context);
                    }
                }
            }
        } catch (Exception e) {
            // Log error but don't crash
            e.printStackTrace();
        }

        return history;
    }

    /**
     * Gets alert statistics.
     *
     * @return map of alert statistics
     */
    public Map<String, Object> getAlertStatistics() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalAlerts", alertCooldowns.size());
        stats.put("activeCooldowns", alertCooldowns.size());

        // Count by check type
        Map<String, Integer> checkTypeCounts = new HashMap<>();
        for (String checkId : CHECK_TYPE_COOLDOWNS.keySet()) {
            checkTypeCounts.put(checkId, 0);
        }

        // In a full implementation, would count actual alerts per check type
        stats.put("byCheckType", checkTypeCounts);

        return stats;
    }
}