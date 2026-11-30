package com.starkssecurity.core.protection;

import com.starkssecurity.core.StarksSecurityCore;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.player.PlayerSecurityData;
import com.starkssecurity.core.storage.StorageManager;
import com.starkssecurity.core.alerts.AlertManager;
import com.starkssecurity.core.permissions.PermissionManager;
import org.bukkit.entity.Player;
import org.bukkit.Bukkit;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * ProtectionManager - Handles all punishment and restriction actions.
 * Never punishes based solely on weak or unverified detection signals.
 */
public class ProtectionManager {

    private final JavaPlugin plugin;
    private final StarksSecurityCore core;
    private final StorageManager storageManager;
    private final AlertManager alertManager;
    private final PermissionManager permissionManager;

    // Punishment tracking
    private final Map<String, Integer> playerViolationCount = new ConcurrentHashMap<>();
    private final Map<String, Long> playerLastViolationTime = new ConcurrentHashMap<>();
    private final Map<String, List<PunishmentRecord>> playerPunishmentHistory = new ConcurrentHashMap<>();

    public ProtectionManager(JavaPlugin plugin, StarksSecurityCore core) {
        this.plugin = plugin;
        this.core = core;
        this.storageManager = core.getStorageManager();
        this.alertManager = core.getAlertManager();
        this.permissionManager = core.getPermissionManager();
    }

    /**
     * Evaluate whether a punishment should be applied for the given violation
     */
    public PunishmentDecision evaluatePunishment(DetectionResult result, Player player) {
        String playerName = player.getName();
        String checkId = result.getCheckId();

        // Get current violation count for this check
        int violationCount = playerViolationCount.computeIfAbsent(playerName, k -> 0);
        violationCount++;

        // Check exemptions first
        if (permissionManager.isExempt(player, "starkssecurity.punish." + checkId)) {
            return new PunishmentDecision(
                    PunishmentSeverity.NONE,
                    "Exempt from punishment for check: " + checkId,
                    false);
        }

        // Check overall player violation count exemption
        if (permissionManager.isExempt(player, "starkssecurity.punish.global")) {
            return new PunishmentDecision(
                    PunishmentSeverity.NONE,
                    "Global punishment exemption active",
                    false);
        }

        // Retrieve check configuration
        DetectionCheck check = core.getCheckRegistry().getCheck(checkId);
        if (check == null) {
            return new PunishmentDecision(
                    PunishmentSeverity.NONE,
                    "Check not found: " + checkId,
                    false);
        }

        CheckConfiguration config = check.getConfiguration();
        if (config == null) {
            return new PunishmentDecision(
                    PunishmentSeverity.NONE,
                    "No configuration for check: " + checkId,
                    false);
        }

        // Evaluate punishment threshold
        int punishThreshold = config.getPunishThreshold();
        PunishmentSeverity severity = determineSeverity(violationCount, punishThreshold, config);

        // Never punish based solely on weak signals
        if (result.getConfidence() < config.getSeverityThreshold() && severity != PunishmentSeverity.NONE) {
            // Downgrade severity if confidence is low
            severity = PunishmentSeverity.WARNING;
        }

        // Determine the punishment action
        PunishmentAction action = determineAction(severity, config);

        // Build violation record
        playerViolationCount.put(playerName, violationCount);
        playerLastViolationTime.put(playerName, System.currentTimeMillis());

        // Record in history
        PunishmentRecord record = new PunishmentRecord(
                playerName,
                checkId,
                result,
                severity,
                System.currentTimeMillis());
        playerPunishmentHistory.computeIfAbsent(playerName, k -> new ArrayList<>()).add(record);

        // Store violation in storage
        storageManager.recordViolation(playerName, checkId, result);

        // Generate staff alert if severity >= WARNING
        if (severity.ordinal() >= PunishmentSeverity.WARNING.ordinal()) {
            generateAlertForViolation(player, result, severity);
        }

        // Return decision
        return new PunishmentDecision(
                severity,
                "Check: " + checkId + " | Violations: " + violationCount +
                        " | Confidence: " + String.format("%.2f", result.getConfidence()),
                shouldExecuteAction(action, player));
    }

    /**
     * Determine severity based on violation count and configuration
     */
    private PunishmentSeverity determineSeverity(int violationCount, int punishThreshold,
                                                 CheckConfiguration config) {
        if (violationCount >= punishThreshold * 2) {
            return PunishmentSeverity.BAN;
        } else if (violationCount >= punishThreshold) {
            return PunishmentSeverity.KICK;
        } else if (violationCount >= punishThreshold / 2) {
            return PunishmentSeverity.WARNING;
        } else {
            return PunishmentSeverity.NONE;
        }
    }

    /**
     * Determine the punishment action based on severity
     */
    private PunishmentAction determineAction(PunishmentSeverity severity,
                                              CheckConfiguration config) {
        switch (severity) {
            case BAN:
                return PunishmentAction.BAN;
            case KICK:
                return PunishmentAction.KICK;
            case WARNING:
                return PunishmentAction.WARNING;
            default:
                return PunishmentAction.NONE;
        }
    }

    /**
     * Determine if action should be executed (permission checks, etc.)
     */
    private boolean shouldExecuteAction(PunishmentAction action, Player player) {
        if (action == PunishmentAction.NONE) return false;

        switch (action) {
            case KICK:
                return permissionManager.canKick(player);
            case BAN:
                return permissionManager.canBan(player);
            case WARNING:
                return true; // Always show warnings
            default:
                return false;
        }
    }

    /**
     * Generate a staff alert for the violation
     */
    private void generateAlertForViolation(Player player, DetectionResult result,
                                           PunishmentSeverity severity) {
        AlertManager.AlertContext context = new AlertManager.AlertContext(
                player.getName(),
                player.getUniqueId().toString(),
                result.getCheckId(),
                result.getCategory(),
                result.getConfidence(),
                result.getEvidence(),
                System.currentTimeMillis());

        // Add severity information to context
        context.addMetadata("severity", severity.name());
        context.addMetadata("violation-count", playerViolationCount.getOrDefault(
                player.getName(), 0));

        alertManager.scheduleAlert(context);
    }

    /**
     * Reset violation count for a player (admin override)
     */
    public void resetPlayerViolations(Player player) {
        String playerName = player.getName();
        playerViolationCount.remove(playerName);
        playerLastViolationTime.remove(playerName);
        playerPunishmentHistory.remove(playerName);
        plugin.getLogger().info("§aReset violation history for: §6" + playerName);
    }

    /**
     * Get violation count for player and check
     */
    public int getPlayerViolationCount(String playerName, String checkId) {
        int total = playerViolationCount.getOrDefault(playerName, 0);
        // Filter by check if needed (would need more complex tracking)
        return total;
    }

    /**
     * Get punishment history for a player
     */
    public List<PunishmentRecord> getPlayerPunishmentHistory(String playerName) {
        return new ArrayList<>(
                playerPunishmentHistory.getOrDefault(playerName, Collections.emptyList()));
    }

    /**
     * Get punishment record by index
     */
    public PunishmentRecord getPunishmentRecord(String playerName, int index) {
        List<PunishmentRecord> history = playerPunishmentHistory.get(playerName);
        if (history != null && index >= 0 && index < history.size()) {
            return history.get(index);
        }
        return null;
    }

    /**
     * Decay violation counts over time
     */
    public void decayViolations() {
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, Integer>> it = playerViolationCount.entrySet().iterator();

        while (it.hasNext()) {
            Map.Entry<String, Integer> entry = it.next();
            String playerName = entry.getKey();
            long lastTime = playerLastViolationTime.getOrDefault(playerName, 0L);

            // Apply decay if enough time has passed
            if (now - lastTime > 60000) { // 1 minute decay interval
                int currentCount = entry.getValue();
                double decayRate = 0.95; // Default
                int decayedCount = (int) Math.ceil(currentCount * decayRate);
                if (decayedCount < 1 && currentCount > 0) {
                    decayedCount = 1; // Keep at least 1 recent violation
                }
                if (decayedCount == 0) {
                    it.remove(); // Remove if no violations remain
                } else {
                    entry.setValue(decayedCount);
                }
                playerLastViolationTime.put(playerName, now);
            }
        }
    }

    /**
     * Punishment decision result
     */
    public static class PunishmentDecision {
        private final PunishmentSeverity severity;
        private final String reason;
        private final boolean executeAction;

        public PunishmentDecision(PunishmentSeverity severity, String reason,
                                  boolean executeAction) {
            this.severity = severity;
            this.reason = reason;
            this.executeAction = executeAction;
        }

        public PunishmentSeverity getSeverity() {
            return severity;
        }

        public String getReason() {
            return reason;
        }

        public boolean shouldExecuteAction() {
            return executeAction;
        }
    }

    /**
     * Punishment severity levels
     */
    public enum PunishmentSeverity {
        NONE("None"),
        WARNING("Warning"),
        KICK("Kick"),
        BAN("Ban"),
        TEMPORARY_BAN("Temp Ban");

        private final String displayName;

        PunishmentSeverity(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }

    /**
     * Punishment actions
     */
    public enum PunishmentAction {
        NONE("No action"),
        WARNING("Show warning"),
        KICK("Kick player"),
        BAN("Ban player"),
        TEMPORARY_BAN("Temporary ban");

        private final String displayName;

        PunishmentAction(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }

    /**
     * Punishment record for history
     */
    public static class PunishmentRecord {
        private final String playerName;
        private final String checkId;
        private final DetectionResult result;
        private final PunishmentSeverity severity;
        private final long timestamp;
        private final String actionTaken;
        private final long duration; // For temporary bans

        public PunishmentRecord(String playerName, String checkId,
                                DetectionResult result, PunishmentSeverity severity,
                                long timestamp) {
            this(playerName, checkId, result, severity, timestamp, "none", 0);
        }

        public PunishmentRecord(String playerName, String checkId,
                                DetectionResult result, PunishmentSeverity severity,
                                long timestamp, String actionTaken, long duration) {
            this.playerName = playerName;
            this.checkId = checkId;
            this.result = result;
            this.severity = severity;
            this.timestamp = timestamp;
            this.actionTaken = actionTaken;
            this.duration = duration;
        }

        public String getPlayerName() {
            return playerName;
        }

        public String getCheckId() {
            return checkId;
        }

        public DetectionResult getResult() {
            return result;
        }

        public PunishmentSeverity getSeverity() {
            return severity;
        }

        public long getTimestamp() {
            return timestamp;
        }

        public String getActionTaken() {
            return actionTaken;
        }

        public long getDuration() {
            return duration;
        }

        public boolean isTemporary() {
            return duration > 0;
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
         * Build human-readable summary
         */
        public String buildSummary() {
            StringBuilder sb = new StringBuilder();
            sb.append("§[")
              .append(checkId)
              .append("] ")
              .append(playerName)
              .append(" - ");
            sb.append(severity.getDisplayName());
            if (actionTaken != null && !actionTaken.equals("none")) {
                sb.append(" (").append(actionTaken).append(")");
            }
            sb.append(" ").append(getFormattedTimestamp());
            return sb.toString();
        }
    }
}