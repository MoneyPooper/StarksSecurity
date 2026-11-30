package com.starkssecurity.detection;

import com.starkssecurity.core.network.*;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.storage.StorageManager;
import com.starkssecurity.permission.PermissionManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Base detection check class with standardized architecture.
 * All detection checks extend this class and implement their specific sub-check logic.
 * Uses configuration-driven thresholds for alert/severity/punish decisions.
 * Thread-safe with ConcurrentHashMap for check management.
 * Bounded confidence history tracking with 20-entry deque.
 * Decay-based violation tracking with configurable decay rates.
 */
public abstract class DetectionCheck {

    // Check identification
    private final String checkId;
    private final String category;
    private boolean enabled;

    // Configuration thresholds
    private double alertThreshold;    // Confidence threshold for alert
    private double severityThreshold; // Severity threshold for punishment
    private int punishThreshold;      // Number of violations before punishment
    private double violationDecayRate; // Rate at which confidence decays (0.0-1.0)
    private long decayIntervalMs;     // How often decay runs (milliseconds)
    private int maxConfidenceHistory; // Maximum entries in confidence history

    // State tracking using thread-safe collections
    private final ConcurrentHashMap<String, DetectionResult> playerViolations; // playerUniqueId -> last violation result
    private final ConcurrentHashMap<String, Integer> playerViolationCount; // playerUniqueId -> violation count
    private final ConcurrentHashMap<String, Long> playerLastExecutionTime; // playerUniqueId -> last execution timestamp

    // Confidence history: playerUniqueId -> ArrayDeque<Double> (20-entry bounded deque)
    private final ConcurrentHashMap<String, ArrayDeque<Double>> confidenceHistory;

    // Execution tracking
    private final AtomicInteger totalEvaluations;
    private final AtomicInteger totalViolations;

    // References to supporting managers
    protected final StorageManager storageManager;
    protected final PermissionManager permissionManager;

    /**
     * Constructs a detection check with the given ID and category.
     *
     * @param checkId    the unique check ID
     * @param category   the check category (movement, combat, packet, chat, exploit, bot, servers, warning)
     * @param storageManager the storage manager for file-based persistence
     * @param permissionManager the permission manager for permission checking
     */
    public DetectionCheck(String checkId, String category,
                          StorageManager storageManager,
                          PermissionManager permissionManager) {
        this.checkId = checkId;
        this.category = category;
        this.enabled = true;
        this.totalEvaluations = new AtomicInteger(0);
        this.totalViolations = new AtomicInteger(0);
        this.playerViolations = new ConcurrentHashMap<>();
        this.playerViolationCount = new ConcurrentHashMap<>();
        this.playerLastExecutionTime = new ConcurrentHashMap<>();
        this.confidenceHistory = new ConcurrentHashMap<>();

        // Set default configuration values based on check type
        setDefaultConfiguration();

        // Store references
        this.storageManager = storageManager;
        this.permissionManager = permissionManager;
    }

    /**
     * Sets default configuration values for this check type.
     * Subclasses should override to provide check-specific defaults.
     */
    protected abstract void setDefaultConfiguration();

    /**
     * Gets the check ID.
     *
     * @return the check ID
     */
    public String getCheckId() {
        return checkId;
    }

    /**
     * Gets the check category.
     *
     * @return the check category
     */
    public String getCategory() {
        return category;
    }

    /**
     * Checks if the check is enabled.
     *
     * @return true if enabled
     */
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Sets the enabled state of the check.
     *
     * @param enabled the enabled state
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /**
     * Gets the alert threshold (confidence 0-1).
     *
     * @return the alert threshold
     */
    public double getAlertThreshold() {
        return alertThreshold;
    }

    /**
     * Sets the alert threshold.
     *
     * @param alertThreshold the alert threshold (0.0-1.0)
     */
    public void setAlertThreshold(double alertThreshold) {
        this.alertThreshold = Math.max(0.0, Math.min(1.0, alertThreshold));
    }

    /**
     * Gets the severity threshold (confidence 0-1).
     *
     * @return the severity threshold
     */
    public double getSeverityThreshold() {
        return severityThreshold;
    }

    /**
     * Sets the severity threshold.
     *
     * @param severityThreshold the severity threshold (0.0-1.0)
     */
    public void setSeverityThreshold(double severityThreshold) {
        this.severityThreshold = Math.max(0.0, Math.min(1.0, severityThreshold));
    }

    /**
     * Gets the punish threshold (number of violations).
     *
     * @return the punish threshold
     */
    public int getPunishThreshold() {
        return punishThreshold;
    }

    /**
     * Sets the punish threshold.
     *
     * @param punishThreshold the punish threshold (positive integer)
     */
    public void setPunishThreshold(int punishThreshold) {
        this.punishThreshold = Math.max(1, punishThreshold);
    }

    /**
     * Gets the violation decay rate (0.0-1.0).
     * Higher values = slower decay = more persistent violations.
     *
     * @return the violation decay rate
     */
    public double getViolationDecayRate() {
        return violationDecayRate;
    }

    /**
     * Sets the violation decay rate.
     *
     * @param violationDecayRate the decay rate (0.0-1.0)
     */
    public void setViolationDecayRate(double violationDecayRate) {
        this.violationDecayRate = Math.max(0.0, Math.min(1.0, violationDecayRate));
    }

    /**
     * Gets the decay interval in milliseconds.
     *
     * @return the decay interval
     */
    public long getDecayIntervalMs() {
        return decayIntervalMs;
    }

    /**
     * Sets the decay interval.
     *
     * @param decayIntervalMs the decay interval in milliseconds
     */
    public void setDecayIntervalMs(long decayIntervalMs) {
        this.decayIntervalMs = decayIntervalMs;
    }

    /**
     * Gets the maximum confidence history size.
     *
     * @return the max history size
     */
    public int getMaxConfidenceHistory() {
        return maxConfidenceHistory;
    }

    /**
     * Sets the maximum confidence history size.
     *
     * @param maxConfidenceHistory the max history size (positive integer)
     */
    public void setMaxConfidenceHistory(int maxConfidenceHistory) {
        this.maxConfidenceHistory = Math.max(1, maxConfidenceHistory);
    }

    /**
     * Evaluates a detection event and returns a DetectionResult.
     * This is the main evaluation method called by the DetectionEngine.
     *
     * @param event      the network event (MovementEvent, CombatEvent, PacketEvent, ChatEvent, etc.)
     * @param playerUniqueId the player's unique ID
     * @return DetectionResult containing violation status and confidence
     */
    public abstract DetectionResult evaluate(Event event, String playerUniqueId);

    /**
     * Adds confidence to a player's history for this check.
     * Uses decay-based tracking with bounded deque.
     *
     * @param playerUniqueId the player's unique ID
     * @param confidence     the confidence value (0.0-1.0) to add
     */
    public void addConfidence(String playerUniqueId, double confidence) {
        if (confidence < 0.0 || confidence > 1.0) return;

        ArrayDeque<Double> history = confidenceHistory.computeIfAbsent(playerUniqueId, k -> new ArrayDeque<>(maxConfidenceHistory));

        // Add new confidence entry, remove oldest if over max size
        history.addLast(confidence);
        while (history.size() > maxConfidenceHistory) {
            history.removeFirst();
        }

        // Update total violations counter if this is a violation
        if (confidence >= alertThreshold) {
            totalViolations.incrementAndGet();
        }
    }

    /**
     * Gets the average confidence for a player from their history.
     *
     * @param playerUniqueId the player's unique ID
     * @return average confidence (0.0-1.0), or 0.0 if no history
     */
    public double getAverageConfidence(String playerUniqueId) {
        ArrayDeque<Double> history = confidenceHistory.get(playerUniqueId);
        if (history == null || history.isEmpty()) return 0.0;

        double sum = 0.0;
        for (Double value : history) {
            sum += value;
        }
        return sum / history.size();
    }

    /**
     * Gets the violation count for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @return the number of violations
     */
    public int getViolationCount(String playerUniqueId) {
        return playerViolationCount.getOrDefault(playerUniqueId, 0);
    }

    /**
     * Gets the last execution time for a player and check.
     *
     * @param playerUniqueId the player's unique ID
     * @return last execution timestamp in milliseconds, or 0 if never executed
     */
    public long getLastExecutionTime(String playerUniqueId) {
        return playerLastExecutionTime.getOrDefault(playerUniqueId, 0L);
    }

    /**
     * Sets the last execution time for a player and check.
     *
     * @param playerUniqueId the player's unique ID
     * @param timestamp      the execution timestamp in milliseconds
     */
    public void setLastExecutionTime(String playerUniqueId, long timestamp) {
        playerLastExecutionTime.put(playerUniqueId, timestamp);
    }

    /**
     * Trigger violation punishment for a player.
     * Handles the punishment escalation logic: NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN
     *
     * @param playerUniqueId the player's unique ID
     * @param detectionResult the detection result that triggered the violation
     * @return the punishment action taken
     */
    public PunishmentAction triggerViolationPunishment(String playerUniqueId, DetectionResult detectionResult) {
        int currentCount = getViolationCount(playerUniqueId) + 1;
        playerViolationCount.put(playerUniqueId, currentCount);

        // Determine punishment severity based on escalation logic
        PunishmentSeverity severity;
        PunishmentAction action = PunishmentAction.NONE;

        if (currentCount >= punishThreshold) {
            // Escalate based on severity threshold and violation count
            double avgConfidence = getAverageConfidence(playerUniqueId);
            if (avgConfidence >= severityThreshold) {
                severity = PunishmentSeverity.HIGH;
                action = PunishmentAction.BAN;
            } else if (avgConfidence >= 0.5) {
                severity = PunishmentSeverity.MEDIUM;
                action = PunishmentAction.KICK;
            } else {
                severity = PunishmentSeverity.LOW;
                action = PunishmentAction.WARNING;
            }
        } else {
            // Below threshold - warning only
            severity = PunishmentSeverity.LOW;
            action = PunishmentAction.WARNING;
        }

        // Create punishment record
        PunishmentRecord record = new PunishmentRecord(
                playerUniqueId,
                checkId,
                detectionResult,
                severity,
                System.currentTimeMillis(),
                action,
                0, // No duration for permanent actions
                false // Not temporary by default
        );

        // Store the violation record
        storeViolationRecord(record);

        // Update last execution time
        setLastExecutionTime(playerUniqueId, System.currentTimeMillis());

        return action;
    }

    /**
     * Stores a violation record to persistent storage.
     *
     * @param record the punishment record to store
     */
    protected abstract void storeViolationRecord(PunishmentRecord record);

    /**
     * Updates the last execution time for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @param timestamp      the execution timestamp in milliseconds
     */
    protected void updateLastExecutionTime(String playerUniqueId, long timestamp) {
        playerLastExecutionTime.put(playerUniqueId, timestamp);
    }

    /**
     * Gets the check configuration as a Map.
     *
     * @return configuration map
     */
    public Map<String, Object> getConfiguration() {
        Map<String, Object> config = new HashMap<>();
        config.put("checkId", checkId);
        config.put("category", category);
        config.put("enabled", enabled);
        config.put("alertThreshold", alertThreshold);
        config.put("severityThreshold", severityThreshold);
        config.put("punishThreshold", punishThreshold);
        config.put("violationDecayRate", violationDecayRate);
        config.put("decayIntervalMs", decayIntervalMs);
        config.put("maxConfidenceHistory", maxConfidenceHistory);
        return config;
    }

    /**
     * Applies a configuration map to this check.
     *
     * @param config the configuration map
     */
    public void applyConfiguration(Map<String, Object> config) {
        if (config.containsKey("alertThreshold")) {
            setAlertThreshold((Double) config.get("alertThreshold"));
        }
        if (config.containsKey("severityThreshold")) {
            setSeverityThreshold((Double) config.get("severityThreshold"));
        }
        if (config.containsKey("punishThreshold")) {
            setPunishThreshold((Integer) config.get("punishThreshold"));
        }
        if (config.containsKey("violationDecayRate")) {
            setViolationDecayRate((Double) config.get("violationDecayRate"));
        }
        if (config.containsKey("decayIntervalMs")) {
            setDecayIntervalMs((Long) config.get("decayIntervalMs"));
        }
        if (config.containsKey("maxConfidenceHistory")) {
            setMaxConfidenceHistory((Integer) config.get("maxConfidenceHistory"));
        }
        if (config.containsKey("enabled")) {
            setEnabled((Boolean) config.get("enabled"));
        }
    }

    /**
     * Clones this check with a defensive copy of all state.
     * Used for thread-safe operations and serialization.
     *
     * @return a defensive copy of this check
     */
    public DetectionCheck cloneDefensiveCopy() {
        DetectionCheck clone;
        try {
            clone = (DetectionCheck) super.clone();
            // Reinitialize mutable state
            clone.playerViolations = new ConcurrentHashMap<>(this.playerViolations);
            clone.playerViolationCount = new ConcurrentHashMap<>(this.playerViolationCount);
            clone.playerLastExecutionTime = new ConcurrentHashMap<>(this.playerLastExecutionTime);
            clone.confidenceHistory = new ConcurrentHashMap<>();
            for (Map.Entry<String, ArrayDeque<Double>> entry : this.confidenceHistory.entrySet()) {
                clone.confidenceHistory.put(entry.getKey, new ArrayDeque<>(entry.getValue()));
            }
        } catch (CloneNotSupportedException e) {
            // Fallback: create a new instance with same config
            clone = createNewInstance();
        }
        return clone;
    }

    /**
     * Creates a new instance of this check type.
     * Subclasses should override to provide proper instantiation.
     *
     * @return a new instance
     */
    protected abstract DetectionCheck createNewInstance();

    /**
     * Checks if this check applies to a specific player/event combination.
     *
     * @param playerUniqueId the player's unique ID
     * @param event          the event to check
     * @return true if the check applies
     */
    public boolean appliesTo(String playerUniqueId, Event event) {
        if (!enabled) return false;
        if (playerUniqueId == null || event == null) return false;
        return true;
    }

    /**
     * Converts this check to a string representation.
     *
     * @return string representation
     */
    @Override
    public String toString() {
        return "Check{" + checkId + " [" + category + "]" + (enabled ? "" : " [DISABLED]") + "}";
    }

    /**
     * Equality check based on check ID.
     *
     * @param o the object to compare
     * @return true if equal
     */
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        DetectionCheck that = (DetectionCheck) o;
        return checkId.equals(that.checkId);
    }

    /**
     * Hash code based on check ID.
     *
     * @return hash code
     */
    @Override
    public int hashCode() {
        return checkId.hashCode();
    }

    /**
     * Gets the total number of evaluations performed by this check.
     *
     * @return total evaluations count
     */
    public int getTotalEvaluations() {
        return totalEvaluations.get();
    }

    /**
     * Increments the total evaluations counter.
     */
    protected void incrementEvaluations() {
        totalEvaluations.incrementAndGet();
    }

    /**
     * Gets the total number of violations detected by this check.
     *
     * @return total violations count
     */
    public int getTotalViolations() {
        return totalViolations.get();
    }

    /**
     * Resets the evaluation and violation counters for this check.
     */
    public void resetCounters() {
        totalEvaluations.set(0);
        totalViolations.set(0);
        playerViolationCount.clear();
        confidenceHistory.clear();
    }

    /**
     * Standardized Event interface for all network events.
     */
    public interface Event {
        // Marker interface - all event types implement this
    }
}