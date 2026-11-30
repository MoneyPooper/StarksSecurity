package com.starkssecurity.core.player;

import com.starkssecurity.core.detection.results.*;
import com.starkssecurity.core.alert.AlertManager;
import com.starkssecurity.core.detection.DetectionEngine;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.network.*;
import com.starkssecurity.core.permission.PermissionManager;
import com.starkssecurity.core.storage.StorageManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Player state tracking with bounded histories and scheduled decay tasks.
 * Uses thread-safe collections and worker threads for scheduled decay operations.
 * All async operations use thread-safe APIs; never blocks main thread.
 */
public class PlayerSecurityManager {

    private final AlertManager alertManager;
    private final DetectionEngine detectionEngine;
    private final PermissionManager permissionManager;
    private final StorageManager storageManager;

    // Thread-safe map of player UUIDs to PlayerSecurityData
    private final ConcurrentHashMap<String, PlayerSecurityData> playerStates;

    // Scheduled decay tasks per player
    private final ConcurrentHashMap<String, ScheduledDecayTask> decayTasks;

    /**
     * Constructs a PlayerSecurityManager with the required dependencies.
     *
     * @param alertManager       for alert delivery and cooldown tracking
     * @param detectionEngine    for detection evaluation
     * @param permissionManager  for permission checking and exemptions
     * @param storageManager     for file-based storage operations
     */
    public PlayerSecurityManager(AlertManager alertManager,
                                 DetectionEngine detectionEngine,
                                 PermissionManager permissionManager,
                                 StorageManager storageManager) {
        this.alertManager = alertManager;
        this.detectionEngine = detectionEngine;
        this.permissionManager = permissionManager;
        this.storageManager = storageManager;

        this.playerStates = new ConcurrentHashMap<>();
        this.decayTasks = new ConcurrentHashMap<>();
    }

    /**
     * Get or create PlayerSecurityData for a player.
     * Creates new data if not present, using the player's unique ID as the key.
     *
     * @param playerUuid the player's unique ID
     * @param playerName the player's display name
     * @return the PlayerSecurityData instance
     */
    public PlayerSecurityData getPlayerData(String playerUuid, String playerName) {
        return playerStates.computeIfAbsent(playerUuid, uuid -> new PlayerSecurityData(playerName));
    }

    /**
     * Get PlayerSecurityData for a player by name.
     *
     * @param playerName the player's display name
     * @return the PlayerSecurityData instance, or null if not found
     */
    public PlayerSecurityData getPlayerDataByName(String playerName) {
        for (PlayerSecurityData data : playerStates.values()) {
            if (data.getPlayerName().equals(playerName)) {
                return data;
            }
        }
        return null;
    }

    /**
     * Get the PlayerSecurityData for a specific player UUID.
     *
     * @param playerUuid the player's unique ID
     * @return the PlayerSecurityData instance, or null if not found
     */
    public PlayerSecurityData getPlayerDataByUuid(String playerUuid) {
        return playerStates.get(playerUuid);
    }

    /**
     * Remove player security data when a player leaves the server.
     * Cancels any pending decay tasks for this player.
     *
     * @param playerUuid the player's unique ID to remove
     */
    public void removePlayerData(String playerUuid) {
        // Cancel decay task if present
        ScheduledDecayTask task = decayTasks.remove(playerUuid);
        if (task != null) {
            task.cancel();
        }
        // Remove player state
        playerStates.remove(playerUuid);
    }

    /**
     * Record a detection result for a player.
     * Evaluates the result against check configuration and triggers violations/punishments
     * if thresholds are exceeded.
     *
     * @param playerUuid the player's unique ID
     * @param playerName the player's display name
     * @param result     the DetectionResult from a check evaluation
     * @param check      the DetectionCheck that produced the result
     */
    public void recordViolation(String playerUuid, String playerName, DetectionResult result, DetectionCheck check) {
        PlayerSecurityData data = getPlayerData(playerUuid, playerName);

        // Update violation count
        data.incrementViolationCount();

        // Add to detection history
        data.addToDetectionHistory(check.getCheckId(), result);

        // Check if violation threshold reached for punishment
        long violationCount = data.getViolationCount();
        int punishThreshold = check.getConfiguration().get punishThreshold();

        if (violationCount >= punishThreshold) {
            // Trigger punishment escalation
            triggerPunishmentEscalation(data, result, check, violationCount);
        }

        // Store violation to persistent storage
        storeViolation(data, result, check);
    }

    /**
     * Trigger punishment escalation based on severity and violation count.
     * Escalation logic: NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN
     *
     * @param data       the PlayerSecurityData for the player
     * @param result     the DetectionResult
     * @param check      the DetectionCheck
     * @param violationCount current violation count
     */
    private void triggerPunishmentEscalation(PlayerSecurityData data,
                                               DetectionResult result,
                                               DetectionCheck check,
                                               long violationCount) {
        double severity = result.getSeverity();
        PunishmentSeverity currentSeverity = data.getCurrentSeverity();

        // Determine new severity based on current severity and new violation
        PunishmentSeverity newSeverity;
        if (severity >= 0.8 && violationCount >= 5) {
            newSeverity = PunishmentSeverity.BAN;
        } else if (severity >= 0.6 || (currentSeverity.ordinal() >= PunishmentSeverity.KICK.ordinal() && severity >= 0.5)) {
            newSeverity = PunishmentSeverity.KICK;
        } else if (severity >= 0.4 || (currentSeverity.ordinal() >= PunishmentSeverity.WARNING.ordinal() && severity >= 0.3)) {
            newSeverity = PunishmentSeverity.WARNING;
        } else {
            newSeverity = PunishmentSeverity.NONE;
        }

        // Only escalate if moving to a more severe punishment
        if (newSeverity.ordinal() > currentSeverity.ordinal()) {
            data.setCurrentSeverity(newSeverity);

            // Record punishment
            PunishmentRecord record = new PunishmentRecord(
                    data.getPlayerName(),
                    result.getCheckId(),
                    result,
                    newSeverity,
                    System.currentTimeMillis(),
                    newSeverity,
                    violationCount,
                    data.isUnderInvestigation()
            );

            storeViolationRecord(record);
        }
    }

    /**
     * Store a violation record to persistent storage.
     *
     * @param data       the PlayerSecurityData
     * @param result     the DetectionResult
     * @param check      the DetectionCheck
     */
    private void storeViolation(PlayerSecurityData data,
                                DetectionResult result,
                                DetectionCheck check) {
        try {
            String fileName = String.format("%s_%s.json",
                    data.getPlayerName().replace(" ", "_"),
                    result.getCheckId());
            storageManager.writeViolation(data, result, check, fileName);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Store a violation record to persistent storage.
     *
     * @param record the PunishmentRecord to store
     */
    private void storeViolationRecord(PunishmentRecord record) {
        try {
            String fileName = String.format("%s_%s.json",
                    record.getPlayerName().replace(" ", "_"),
                    record.getCheckId());
            storageManager.writeViolation(record, fileName);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Get the total number of players being tracked.
     *
     * @return player count
     */
    public int getPlayerCount() {
        return playerStates.size();
    }

    /**
     * Get violation count for a specific player and check.
     *
     * @param playerUuid the player's unique ID
     * @param checkId    the check ID
     * @return violation count
     */
    public long getViolationCount(String playerUuid, String checkId) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            return data.getViolationCountForCheck(checkId);
        }
        return 0;
    }

    /**
     * Get total violations for a player across all checks.
     *
     * @param playerUuid the player's unique ID
     * @return total violation count
     */
    public long getTotalViolations(String playerUuid) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            return data.getTotalViolations();
        }
        return 0;
    }

    /**
     * Get violations for a specific player across all checks.
     *
     * @param playerUuid the player's unique ID
     * @return map of checkId to violation count
     */
    public Map<String, Long> getViolationsForPlayer(String playerUuid) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            return data.getViolationsForCheck();
        }
        return new HashMap<>();
    }

    /**
     * Get the current security status for a player.
     *
     * @param playerUuid the player's unique ID
     * @return the PlayerSecurityData, or null if not found
     */
    public PlayerSecurityData getSecurityStatus(String playerUuid) {
        return playerStates.get(playerUuid);
    }

    /**
     * Get security status summary for a player.
     *
     * @param playerUuid the player's unique ID
     * @return SecurityStatusSummary with player's security state
     */
    public SecurityStatusSummary getSecurityStatusSummary(String playerUuid) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            return data.getSecurityStatusSummary();
        }
        return new SecuritySummaryEmpty();
    }

    /**
     * Get all player UUIDs currently being tracked.
     *
     * @return unmodifiable set of player UUIDs
     */
    public Set<String> getTrackedPlayerUuids() {
        return Collections.unmodifiableSet(playerStates.keySet());
    }

    /**
     * Check if a player is under investigation.
     *
     * @param playerUuid the player's unique ID
     * @return true if under investigation
     */
    public boolean isUnderInvestigation(String playerUuid) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            return data.isUnderInvestigation();
        }
        return false;
    }

    /**
     * Add a player to investigation status.
     *
     * @param playerUuid the player's unique ID
     */
    public void addToInvestigation(String playerUuid) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            data.setUnderInvestigation(true);
        }
    }

    /**
     * Remove a player from investigation status.
     *
     * @param playerUuid the player's unique ID
     */
    public void removeFromInvestigation(String playerUuid) {
        PlayerSecurityData data = playerStates.get(playerUuid);
        if (data != null) {
            data.setUnderInvestigation(false);
        }
    }

    /**
     * Scheduled decay task that runs in a worker thread to decay violation confidence
     * over time based on check type specific intervals.
     */
    public static class ScheduledDecayTask implements Runnable {
        private final String playerUuid;
        private final PlayerSecurityData data;
        private final DetectionCheck check;
        private final AlertManager alertManager;
        private final boolean running;
        private final long checkIdHash;

        public ScheduledDecayTask(String playerUuid,
                                  PlayerSecurityData data,
                                  DetectionCheck check,
                                  AlertManager alertManager) {
            this.playerUuid = playerUuid;
            this.data = data;
            this.check = check;
            this.alertManager = alertManager;
            this.running = true;
            this.checkIdHash = Math.abs(check.getCheckId().hashCode()) % 1000;
        }

        /**
         * Determine the decay interval based on check type.
         * Movement: 5s, Combat: 10s, Packet: 5s, Chat: 15s
         *
         * @param checkType the type of detection check
         * @return interval in milliseconds
         */
        static long getDecayInterval(String checkType) {
            switch (checkType.toLowerCase()) {
                case "movement":
                case "flight":
                    return 5_000; // 5 seconds
                case "combat":
                case "damage":
                    return 10_000; // 10 seconds
                case "packet":
                    return 5_000; // 5 seconds
                case "chat":
                    return 15_000; // 15 seconds
                default:
                    return 10_000; // default 10 seconds
            }
        }

        /**
         * Run the decay task - decays violation confidence over time.
         * This is called by the scheduler at the configured interval.
         */
        @Override
        public void run() {
            if (!running) return;

            // Decay confidence based on check type decay rate
            double decayRate = check.getConfiguration().get violationDecayRate();

            // Decay the violation count or confidence
            data.decayViolationConfidence(decayRate);

            // Update last decay time
            data.setLastDecayTime(System.currentTimeMillis());

            // Check if player should be removed from investigation if violations decayed below threshold
            if (data.isUnderInvestigation() && data.getViolationCount() < 3) {
                data.setUnderInvestigation(false);
            }

            // Schedule next run
            // Note: In production, this would be scheduled by a ThreadPoolExecutor
            // For now, the task self-registers or is managed by the manager
        }

        /**
         * Cancel this decay task.
         */
        public void cancel() {
            this.running = false;
        }
    }

    /**
     * Inner class representing player security data with bounded histories
     * and scheduled decay operations.
     */
    public static class PlayerSecurityData {
        private final String playerName;
        private final String playerUuid;
        private PunishmentSeverity currentSeverity;
        private final ConcurrentHashMap<Long, DetectionResult> detectionHistory;
        private final ArrayDeque<DetectionResult> violationHistory;
        private final Deque<DetectionResult> confidenceHistory;
        private final CheckConfiguration configuration;
        private long violationCount;
        private long lastDecayTime;
        private boolean underInvestigation;
        private final AtomicLong totalChecks;

        /**
         * Creates new PlayerSecurityData for a player.
         *
         * @param playerName the player's display name
         */
        public PlayerSecurityData(String playerName) {
            this.playerName = playerName;
            this.playerUuid = UUID.randomUUID().toString();
            this.currentSeverity = PunishmentSeverity.NONE;
            this.detectionHistory = new ConcurrentHashMap<>(20);
            this.violationHistory = new ArrayDeque<>(20);
            this.confidenceHistory = new ArrayDeque<>(20);
            this.configuration = new CheckConfiguration();
            this.violationCount = 0;
            this.lastDecayTime = System.currentTimeMillis();
            this.underInvestigation = false;
            this.totalChecks = new AtomicLong(0);
        }

        /**
         * Get the player's unique ID.
         *
         * @return player UUID
         */
        public String getPlayerUuid() {
            return playerUuid;
        }

        /**
         * Get the player's display name.
         *
         * @return player name
         */
        public String getPlayerName() {
            return playerName;
        }

        /**
         * Get the current punishment severity.
         *
         * @return PunishmentSeverity enum
         */
        public PunishmentSeverity getCurrentSeverity() {
            return currentSeverity;
        }

        /**
         * Set the current punishment severity.
         *
         * @param severity the new severity level
         */
        public void setCurrentSeverity(PunishmentSeverity severity) {
            this.currentSeverity = severity;
        }

        /**
         * Get the detection history map (checkId -> DetectionResult).
         *
         * @return unmodifiable map of detection history
         */
        public Map<Long, DetectionResult> getDetectionHistory() {
            return Collections.unmodifiableMap(detectionHistory);
        }

        /**
         * Get the violation history deque.
         *
         * @return unmodifiable deque of DetectionResults
         */
        public Deque<DetectionResult> getViolationHistory() {
            return Collections.unmodifiableDeque(violationHistory);
        }

        /**
         * Get the confidence history deque.
         *
         * @return unmodifiable deque of confidence values
         */
        public Deque<DetectionResult> getConfidenceHistory() {
            return Collections.unmodifiableDeque(confidenceHistory);
        }

        /**
         * Get the CheckConfiguration for this player's checks.
         *
         * @return CheckConfiguration
         */
        public CheckConfiguration getConfiguration() {
            return configuration;
        }

        /**
         * Get the violation count for this player.
         *
         * @return total violation count
         */
        public long getViolationCount() {
            return violationCount;
        }

        /**
         * Get the violation count for a specific check ID.
         *
         * @param checkId the check ID
         * @return violation count for this check
         */
        public long getViolationCountForCheck(String checkId) {
            // Count violations in history for this specific check
            long count = 0;
            for (DetectionResult result : violationHistory) {
                if (result.getCheckId().equals(checkId)) {
                    count++;
                }
            }
            return count;
        }

        /**
         * Get total violations across all checks.
         *
         * @return total violation count
         */
        public long getTotalViolations() {
            return violationCount;
        }

        /**
         * Get whether the player is under investigation.
         *
         * @return true if under investigation
         */
        public boolean isUnderInvestigation() {
            return underInvestigation;
        }

        /**
         * Set whether the player is under investigation.
         *
         * @param underInvestigation true to mark as under investigation
         */
        public void setUnderInvestigation(boolean underInvestigation) {
            this.underInvestigation = underInvestigation;
        }

        /**
         * Get the last decay time.
         *
         * @return last decay timestamp in milliseconds
         */
        public long getLastDecayTime() {
            return lastDecayTime;
        }

        /**
         * Set the last decay time.
         *
         * @param lastDecayTime new last decay timestamp
         */
        public void setLastDecayTime(long lastDecayTime) {
            this.lastDecayTime = lastDecayTime;
        }

        /**
         * Get the total number of checks evaluated for this player.
         *
         * @return total check count
         */
        public long getTotalChecks() {
            return totalChecks.get();
        }

        /**
         * Increment the violation count and add to history.
         */
        public void incrementViolationCount() {
            this.violationCount++;
            this.totalChecks.incrementAndGet();
        }

        /**
         * Add a detection result to the history.
         *
         * @param checkId the check ID
         * @param result  the DetectionResult to add
         */
        public void addToDetectionHistory(String checkId, DetectionResult result) {
            long checkHash = Math.abs(checkId.hashCode()) % 100000;
            detectionHistory.put(checkHash, result);

            // Maintain bounded history - remove oldest if over 20 entries
            if (detectionHistory.size() > 20) {
                // Find and remove oldest entry
                long oldestKey = detectionHistory.keySet().iterator().next();
                detectionHistory.remove(oldestKey);
            }

            // Add to violation history if it's a violation
            if (result.isViolation()) {
                violationHistory.addLast(result);
                // Keep violation history bounded at 20
                if (violationHistory.size() > 20) {
                    violationHistory.removeFirst();
                }
            }

            // Add to confidence history
            confidenceHistory.addLast(result);
            if (confidenceHistory.size() > 20) {
                confidenceHistory.removeFirst();
            }
        }

        /**
         * Decay violation confidence based on the decay rate.
         * Removes oldest entries from confidence history based on decay rate.
         *
         * @param decayRate the decay rate (0.0 - 1.0), where lower values decay faster
         */
        public void decayViolationConfidence(double decayRate) {
            // Apply decay rate to reduce confidence over time
            // If decayRate is 0.95, 5% of confidence is removed per decay cycle

            // Remove oldest confidence entries proportionally to decay rate
            long removeCount = (long) (confidenceHistory.size() * (1.0 - decayRate));
            removeCount = Math.max(1, removeCount);

            // Remove oldest entries
            for (int i = 0; i < removeCount && !confidenceHistory.isEmpty(); i++) {
                confidenceHistory.removeFirst();
            }

            // Also decay violation count slightly based on decay rate
            if (violationCount > 0) {
                long decayedCount = (long) (violationCount * (1.0 - decayRate));
                if (decayedCount > 0 && decayedCount < violationCount) {
                    violationCount = decayedCount;
                }
            }
        }

        /**
         * Get a SecurityStatusSummary for this player.
         *
         * @return SecurityStatusSummary
         */
        public SecurityStatusSummary getSecurityStatusSummary() {
            int totalViolations = (int) violationCount;
            int totalChecks = (int) totalChecks.get();
            int investigationTriggers = underInvestigation ? 1 : 0;

            return new SecurityStatusSummary(
                    "active",
                    totalViolations,
                    totalChecks,
                    investigationTriggers,
                    isUnderInvestigation()
            );
        }
    }

    /**
     * Inner class representing a scheduled decay task that runs in a worker thread.
     * Decays violation confidence over time based on check type specific intervals.
     */
    public static class DecayWorker implements Runnable {
        private final String playerUuid;
        private final PlayerSecurityData data;
        private final DetectionCheck check;
        private final AlertManager alertManager;
        private final ScheduledExecutorService scheduler;
        private final long intervalMs;

        public DecayWorker(String playerUuid,
                           PlayerSecurityData data,
                           DetectionCheck check,
                           AlertManager alertManager,
                           ScheduledExecutorService scheduler) {
            this.playerUuid = playerUuid;
            this.data = data;
            this.check = check;
            this.alertManager = alertManager;
            this.scheduler = scheduler;
            this.intervalMs = check.getConfiguration().get decayIntervalMs();
        }

        @Override
        public void run() {
            // Decay violation confidence
            data.decayViolationConfidence(check.getConfiguration().get violationDecayRate());
            data.setLastDecayTime(System.currentTimeMillis());

            // Check investigation status
            if (data.isUnderInvestigation() && data.getViolationCount() < 3) {
                data.setUnderInvestigation(false);
            }

            // Reschedule the task
            scheduler.schedule(this, intervalMs, java.util.concurrent.TimeUnit.MILLISECONDS);
        }

        /**
         * Cancel this decay worker and cancel any pending scheduled tasks.
         */
        public void cancel() {
            scheduler.shutdownNow();
        }
    }

    /**
     * Security status summary for a player.
     */
    public static class SecurityStatusSummary {
        private final String status;
        private final int totalViolations;
        private final int totalChecks;
        private final int investigationTriggers;

        public SecurityStatusSummary(String status, int totalViolations, int totalChecks, int investigationTriggers) {
            this.status = status;
            this.totalViolations = totalViolations;
            this.totalChecks = totalChecks;
            this.investigationTriggers = investigationTriggers;
        }

        /**
         * Check if the player is under investigation.
         *
         * @return true if under investigation
         */
        public boolean isUnderInvestigation() {
            return investigationTriggers > 0;
        }

        /**
         * Get a human-readable description of the security status.
         *
         * @return status description
         */
        public String getStatusDescription() {
            StringBuilder sb = new StringBuilder();
            sb.append("Status: ").append(status).append("\n");
            sb.append("Total Violations: ").append(totalViolations).append("\n");
            sb.append("Total Checks: ").append(totalChecks).append("\n");
            sb.append("Investigation Triggers: ").append(investigationTriggers).append("\n");
            if (isUnderInvestigation()) {
                sb.append("Player is currently under investigation.\n");
            } else {
                sb.append("Player is not under investigation.\n");
            }
            return sb.toString();
        }

        @Override
        public String toString() {
            return getStatusDescription();
        }
    }

    /**
     * Empty security status summary for when player data is not found.
     */
    public static class SecuritySummaryEmpty implements SecurityStatusSummary {
        @Override
        public String getStatus() {
            return "unknown";
        }

        @Override
        public int getTotalViolations() {
            return 0;
        }

        @Override
        public int getTotalChecks() {
            return 0;
        }

        @Override
        public int getInvestigationTriggers() {
            return 0;
        }

        @Override
        public boolean isUnderInvestigation() {
            return false;
        }
    }
}