package com.starkssecurity.detection;

import com.starkssecurity.checks.AbstractDetectionCheck;
import com.starkssecurity.core.detection.DetectionResult;
import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.registry.CheckRegistry;
import org.bukkit.entity.Player;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Core detection engine managing check registration, evaluation, confidence tracking,
 * warning/violation decisions, execution tracking.
 * Thread-safe with ConcurrentHashMap for check management.
 */
public class DetectionEngine {

    private final CheckRegistry checkRegistry;
    private final Map<String, AbstractDetectionCheck> checkMap;
    private final Map<String, Integer> executionCounts;
    private final Map<String, Long> lastExecutionTimes;
    private final Map<String, Integer> violationCounts;
    private final Map<String, Long> lastViolationTimes;
    private final Map<String, ConcurrentHashMap<String, Double>> confidenceHistories;
    private final Set<String> enabledChecks;
    private final JavaPlugin plugin;

    public DetectionEngine(CheckRegistry checkRegistry) {
        this.checkRegistry = checkRegistry;
        this.checkMap = new ConcurrentHashMap<>();
        this.executionCounts = new ConcurrentHashMap<>();
        this.lastExecutionTimes = new ConcurrentHashMap<>();
        this.violationCounts = new ConcurrentHashMap<>();
        this.lastViolationTimes = new ConcurrentHashMap<>();
        this.confidenceHistories = new ConcurrentHashMap<>();
        this.enabledChecks = ConcurrentHashMap.newKeySet();
        this.plugin = checkRegistry instanceof com.starkssecurity.registry.CheckRegistry
                ? ((com.starkssecurity.registry.CheckRegistry) checkRegistry).getPlugin() : null;
    }

    /**
     * Register a check with the detection engine.
     *
     * @param check the check to register
     */
    public void registerCheck(AbstractDetectionCheck check) {
        String checkId = check.getCheckId();
        if (checkId != null && !checkId.isEmpty()) {
            checkMap.put(checkId, check);
            confidenceHistories.putIfAbsent(checkId, new ConcurrentHashMap<>());
            if (plugin != null) {
                plugin.getLogger().info("[DetectionEngine] Registered check: " + checkId);
            }
        }
    }

    /**
     * Unregister a check from the detection engine.
     *
     * @param check the check to unregister
     */
    public void unregisterCheck(AbstractDetectionCheck check) {
        String checkId = check.getCheckId();
        if (checkId != null) {
            checkMap.remove(checkId);
            confidenceHistories.remove(checkId);
            executionCounts.remove(checkId);
            lastExecutionTimes.remove(checkId);
            violationCounts.remove(checkId);
            lastViolationTimes.remove(checkId);
            enabledChecks.remove(checkId);
            if (plugin != null) {
                plugin.getLogger().info("[DetectionEngine] Unregistered check: " + checkId);
            }
        }
    }

    /**
     * Evaluate all registered checks against an event.
     *
     * @param event the event to evaluate
     * @return list of detection results
     */
    public List<DetectionResult> evaluateAll(Object event) {
        List<DetectionResult> results = new ArrayList<>();

        for (AbstractDetectionCheck check : checkMap.values()) {
            if (check != null && isCheckEnabled(check.getCheckId())) {
                try {
                    DetectionResult result = check.evaluate(event);
                    if (result != null) {
                        results.add(result);

                        // Track execution
                        String checkId = check.getCheckId();
                        executionCounts.merge(checkId, 1, Integer::sum);
                        lastExecutionTimes.put(checkId, System.currentTimeMillis());

                        // Track confidence and trigger violation logic
                        trackConfidenceAndViolation(check, result);
                    }
                } catch (Exception e) {
                    if (plugin != null) {
                        plugin.getLogger().warning("[DetectionEngine] Error evaluating check " + check.getCheckId() + ": " + e.getMessage());
                    }
                }
            }
        }

        return results;
    }

    /**
     * Track confidence and trigger violation/warning logic.
     *
     * @param check     the detection check
     * @param result    the detection result
     */
    private void trackConfidenceAndViolation(AbstractDetectionCheck check, DetectionResult result) {
        String checkId = check.getCheckId();
        double confidence = result.getConfidence();
        double severity = result.getSeverity();

        // Update confidence history
        ConcurrentHashMap<String, Double> history = confidenceHistories.get(checkId);
        if (history != null) {
            history.add(confidence);

            // Maintain bounded history (maxConfidenceHistory)
            // Note: In production, would enforce max size; here we allow growth with decay
        }

        // Check if confidence triggers alert
        CheckConfiguration config = check.getConfiguration();
        if (config != null && config.shouldAlert(confidence)) {
            // Alert would be sent via AlertManager
            if (plugin != null) {
                plugin.getLogger().info("[DetectionEngine] Alert triggered by check " + checkId + " with confidence " + confidence);
            }
        }

        // Check if severity triggers punishment
        if (config != null && config.shouldPunish(severity)) {
            triggerViolationPunishment(check, result);
        }
    }

    /**
     * Trigger violation punishment logic.
     *
     * @param check     the detection check
     * @param result    the detection result
     */
    private void triggerViolationPunishment(AbstractDetectionCheck check, DetectionResult result) {
        String checkId = check.getCheckId();
        String playerName = result.getEvidence() != null ?
                (result.getEvidence().containsKey("playerName") ?
                        result.getEvidence().get("playerName").toString() : "Unknown") : "Unknown";

        // Increment violation count
        violationCounts.merge(checkId, 1, Integer::sum);
        lastViolationTimes.put(checkId, System.currentTimeMillis());

        // Determine punishment based on escalation logic
        PunishmentAction action = determinePunishmentAction(violationCounts.getOrDefault(checkId, 0));

        // Create punishment record
        PunishmentRecord record = new PunishmentRecord(
                playerName,
                checkId,
                result,
                PunishmentSeverity.MEDIUM, // Default severity
                System.currentTimeMillis(),
                action,
                0, // Duration (0 for permanent)
                false // Not temporary by default
        );

        // Store the violation record
        storeViolationRecord(record);

        if (plugin != null) {
            plugin.getLogger().info("[DetectionEngine] Violation triggered by check " + checkId +
                    " for player " + playerName + " - Action: " + action.getDisplayName());
        }
    }

    /**
     * Determine punishment action based on violation count (escalation logic).
     *
     * @param violationCount the number of violations
     * @return the punishment action
     */
    private PunishmentAction determinePunishmentAction(int violationCount) {
        // Escalation: NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN
        switch (violationCount) {
            case 1:
            case 2:
                return PunishmentAction.WARNING;
            case 3:
                return PunishmentAction.KICK;
            case 4:
                return PunishmentAction.BAN;
            case 5:
            default:
                return PunishmentAction.TEMPORARY_BAN;
        }
    }

    /**
     * Store a violation record.
     *
     * @param record the punishment record to store
     */
    public void storeViolationRecord(PunishmentRecord record) {
        // Would typically persist to storage manager
        if (plugin != null) {
            plugin.getLogger().fine("[DetectionEngine] Stored violation record for " + record.getPlayerName());
        }
    }

    /**
     * Get a check by ID.
     *
     * @param checkId the check ID
     * @return the check, or null if not found
     */
    public AbstractDetectionCheck getCheck(String checkId) {
        return checkMap.get(checkId);
    }

    /**
     * Get all check IDs.
     *
     * @return list of check IDs
     */
    public List<String> getCheckIds() {
        return new ArrayList<>(checkMap.keySet());
    }

    /**
     * Get the total number of evaluations across all checks.
     *
     * @return total evaluations
     */
    public int getTotalEvaluations() {
        int total = 0;
        for (Integer count : executionCounts.values()) {
            total += count;
        }
        return total;
    }

    /**
     * Get the total number of violations across all checks.
     *
     * @return total violations
     */
    public int getTotalViolations() {
        int total = 0;
        for (Integer count : violationCounts.values()) {
            total += count;
        }
        return total;
    }

    /**
     * Get the execution count for a specific check.
     *
     * @param checkId the check ID
     * @return execution count
     */
    public int getExecutionCount(String checkId) {
        return executionCounts.getOrDefault(checkId, 0);
    }

    /**
     * Get the last execution time for a specific check.
     *
     * @param checkId the check ID
     * @return last execution time in milliseconds, or 0 if never
     */
    public long getLastExecutionTime(String checkId) {
        return lastExecutionTimes.getOrDefault(checkId, 0L);
    }

    /**
     * Check if a check is enabled.
     *
     * @param checkId the check ID
     * @return true if enabled
     */
    public boolean isCheckEnabled(String checkId) {
        return enabledChecks.contains(checkId);
    }

    /**
     * Enable a check.
     *
     * @param checkId the check ID
     */
    public void enableCheck(String checkId) {
        enabledChecks.add(checkId);
        if (plugin != null) {
            plugin.getLogger().info("[DetectionEngine] Enabled check: " + checkId);
        }
    }

    /**
     * Disable a check.
     *
     * @param checkId the check ID
     */
    public void disableCheck(String checkId) {
        enabledChecks.remove(checkId);
        if (plugin != null) {
            plugin.getLogger().info("[DetectionEngine] Disabled check: " + checkId);
        }
    }

    /**
     * Add confidence to a check's history.
     *
     * @param checkId the check ID
     * @param confidence the confidence value (0.0 - 1.0)
     */
    public void addConfidence(String checkId, double confidence) {
        ConcurrentHashMap<String, Double> history = confidenceHistories.get(checkId);
        if (history != null) {
            history.add(confidence);
        }
    }

    /**
     * Get the average confidence for a check.
     *
     * @param checkId the check ID
     * @return average confidence (0.0 - 1.0), or 0.0 if no history
     */
    public double getAverageConfidence(String checkId) {
        ConcurrentHashMap<String, Double> history = confidenceHistories.get(checkId);
        if (history == null || history.isEmpty()) {
            return 0.0;
        }

        double sum = 0.0;
        for (Double conf : history) {
            sum += conf;
        }
        return sum / history.size();
    }

    /**
     * Get the violation count for a specific check.
     *
     * @param checkId the check ID
     * @return violation count
     */
    public int getViolationCount(String checkId) {
        return violationCounts.getOrDefault(checkId, 0);
    }

    /**
     * Get the last violation time for a specific check.
     *
     * @param checkId the check ID
     * @return last violation time in milliseconds, or 0 if never
     */
    public long getLastViolationTime(String checkId) {
        return lastViolationTimes.getOrDefault(checkId, 0L);
    }

    /**
     * Create a new DetectionResult event.
     *
     * @param isViolation whether this is a violation
     * @param confidence  confidence level (0.0 - 1.0)
     * @param severity    severity level (0.0 - 1.0)
     * @param checkId     the check ID
     * @param category    the check category
     * @param description the description
     * @param evidence    evidence map
     * @param metadata    metadata map
     * @return a new DetectionResult
     */
    public DetectionResult createEvent(boolean isViolation, double confidence, double severity,
                                       String checkId, String category, String description,
                                       Map<String, String> evidence, Map<String, String> metadata) {
        return new DetectionResult(isViolation, confidence, severity, checkId, category,
                description, evidence, metadata);
    }

    /**
     * Get total checks managed.
     *
     * @return total check count
     */
    public int getTotalChecks() {
        return checkMap.size();
    }

    /**
     * Clean up resources.
     */
    public void cleanup() {
        checkMap.clear();
        executionCounts.clear();
        lastExecutionTimes.clear();
        violationCounts.clear();
        lastViolationTimes.clear();
        confidenceHistories.clear();
        enabledChecks.clear();
        if (plugin != null) {
            plugin.getLogger().info("[DetectionEngine] Detection engine cleaned up.");
        }
    }
}