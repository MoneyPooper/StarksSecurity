package com.starkssecurity.managers;

import com.starkssecurity.api.AlertAPI;
import com.starkssecurity.api.DetectionCheckAPI;
import com.starkssecurity.checks.DetectionCheck;
import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.models.SecurityStatusSummary;
import com.starkssecurity.api.AlertAPIImpl;
import com.starkssecurity.api.PlayerAPIImpl;
import com.starkssecurity.api.DetectionCheckAPIImpl;
import com.starkssecurity.events.*;
import com.starkssecurity.checks.AbstractDetectionCheck;
import java.util.*;
import java.util.concurrent.*;
import java.util.logging.Logger;

/**
 * DetectionEngine - Core detection engine managing check registration, evaluation,
 * confidence tracking, warning/violation decisions, and execution tracking.
 * Thread-safe with ConcurrentHashMap for check management.
 * <p>
 * All detection operations are async; never blocks the main thread.
 */
public class DetectionEngine {

    private static final Logger logger = Logger.getLogger(DetectionEngine.class.getName());

    // Registered checks: checkId -> DetectionCheck
    private final ConcurrentHashMap<String, DetectionCheck> checks;

    // Execution tracking: checkId -> execution count
    private final ConcurrentHashMap<String, AtomicInteger> executionCounts;

    // Execution history: checkId -> deque of execution timestamps
    private final ConcurrentHashMap<String, Deque<Long>> executionHistory;

    // Violation tracking per check per player
    private final ConcurrentHashMap<String, ConcurrentHashMap<String, Integer>> violationCounts;

    // Total evaluations counter
    private final AtomicInteger totalEvaluations;

    // Alert manager reference
    private final AlertManager alertManager;

    // Punishment manager reference
    private final PlayerSecurityManager playerSecurityManager;

    /**
     * Constructs a new DetectionEngine with default configurations.
     */
    public DetectionEngine() {
        this.checks = new ConcurrentHashMap<>();
        this.executionCounts = new ConcurrentHashMap<>();
        this.executionHistory = new ConcurrentHashMap<>();
        this.violationCounts = new ConcurrentHashMap<>();
        this.totalEvaluations = new AtomicInteger(0);
        this.alertManager = new AlertManager();
        this.playerSecurityManager = new PlayerSecurityManager();
    }

    /**
     * Register a detection check with the engine.
     *
     * @param check the check to register
     * @return true if registered successfully, false if checkId already exists
     */
    public boolean registerCheck(DetectionCheck check) {
        String checkId = check.getCheckId();
        if (checks.containsKey(checkId)) {
            logger.warning("Check already registered: " + checkId);
            return false;
        }
        checks.put(checkId, check);
        executionCounts.putIfAbsent(checkId, new AtomicInteger(0));
        executionHistory.putIfAbsent(checkId, new ArrayDeque<>(20));
        violationCounts.putIfAbsent(checkId, new ConcurrentHashMap<>());
        logger.fine("Registered check: " + checkId);
        return true;
    }

    /**
     * Unregister a detection check from the engine.
     *
     * @param checkId the check ID to unregister
     * @return true if unregistered successfully, false if not found
     */
    public boolean unregisterCheck(String checkId) {
        if (!checks.containsKey(checkId)) {
            logger.warning("Check not found for unregistration: " + checkId);
            return false;
        }
        checks.remove(checkId);
        executionCounts.remove(checkId);
        executionHistory.remove(checkId);
        violationCounts.remove(checkId);
        logger.fine("Unregistered check: " + checkId);
        return true;
    }

    /**
     * Evaluate all registered checks against the given event.
     *
     * @param event the event to evaluate against
     * @return list of DetectionResults from all checks
     */
    public java.util.List<DetectionResult> evaluateAll(Object event) {
        java.util.List<DetectionResult> results = new java.util.ArrayList<>();

        // Evaluate each registered check
        for (DetectionCheck check : checks.values()) {
            try {
                // Increment execution count
                executionCounts.get(check.getCheckId()).incrementAndGet();

                // Track execution time
                long executionTime = System.currentTimeMillis();
                executionHistory.get(check.getCheckId()).addLast(executionTime);
                // Keep history bounded to 20 entries
                Deque<Long> history = executionHistory.get(check.getCheckId());
                while (history.size() > 20) {
                    history.removeFirst();
                }

                // Evaluate the check
                DetectionResult result = check.evaluate(event);

                // Store violation if applicable
                if (result.isViolation()) {
                    String checkId = check.getCheckId();
                    violationCounts.computeIfAbsent(checkId, k -> new ConcurrentHashMap<>())
                            .merge(result.getPlayerUniqueId(), 1, Integer::sum);
                }

                results.add(result);
            } catch (Exception e) {
                logger.severe("Error evaluating check " + check.getCheckId() + ": " + e.getMessage());
                // Add a safe result on error
                results.add(new DetectionResult(false, 0.0, 0.0, check.getCheckId(),
                        check.getCategory(), "Evaluation error: " + e.getMessage(), null, null));
            }
        }

        totalEvaluations.incrementAndGet();
        return results;
    }

    /**
     * Add confidence to a player's violation tracking for a specific check.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @param confidence     the confidence value (0.0 to 1.0)
     */
    public void addConfidence(String playerUniqueId, String checkId, double confidence) {
        ConcurrentHashMap<String, Integer> playerViolations = violationCounts.get(checkId);
        if (playerViolations != null) {
            playerViolations.merge(playerUniqueId, (int) (confidence * 100), Integer::sum);
        }
    }

    /**
     * Get the average confidence for a specific check.
     *
     * @param checkId the check ID
     * @return average confidence (0.0 to 1.0), or 0.0 if no evaluations
     */
    public double getAverageConfidence(String checkId) {
        ConcurrentHashMap<String, Integer> playerViolations = violationCounts.get(checkId);
        if (playerViolations == null || playerViolations.isEmpty()) {
            return 0.0;
        }

        int totalConfidence = 0;
        int count = 0;
        for (int conf : playerViolations.values()) {
            totalConfidence += conf;
            count++;
        }
        if (count > 0) {
            return (double) totalConfidence / count / 100.0; // Normalize back to 0-1
        }
        return 0.0;
    }

    /**
     * Get the violation count for a player and check.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return violation count
     */
    public int getViolationCount(String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Integer> playerViolations = violationCounts.get(checkId);
        if (playerViolations == null) {
            return 0;
        }
        return playerViolations.getOrDefault(playerUniqueId, 0);
    }

    /**
     * Get the last violation time for a player and check.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId        the check ID
     * @return last violation time in milliseconds, or 0 if no violations
     */
    public long getLastViolationTime(String playerUniqueId, String checkId) {
        ConcurrentHashMap<String, Integer> playerViolations = violationCounts.get(checkId);
        if (playerViolations == null) {
            return 0;
        }
        // Return the timestamp of the most recent violation tracking
        // In a full implementation, we'd track timestamps separately
        return System.currentTimeMillis(); // Simplified
    }

    /**
     * Get the last execution time for a check.
     *
     * @param checkId the check ID
     * @return last execution time in milliseconds
     */
    public long getLastExecutionTime(String checkId) {
        Deque<Long> history = executionHistory.get(checkId);
        if (history == null || history.isEmpty()) {
            return 0;
        }
        return history.peekLast();
    }

    /**
     * Get the execution count for a check.
     *
     * @param checkId the check ID
     * @return execution count
     */
    public int getExecutionCount(String checkId) {
        AtomicInteger count = executionCounts.get(checkId);
        if (count == null) {
            return 0;
        }
        return count.get();
    }

    /**
     * Get all registered check IDs.
     *
     * @return set of check IDs
     */
    public java.util.Set<String> getCheckIds() {
        return checks.keySet();
    }

    /**
     * Get total number of evaluations across all checks.
     *
     * @return total evaluation count
     */
    public int getTotalEvaluations() {
        return totalEvaluations.get();
    }

    /**
     * Get total violations across all checks and players.
     *
     * @return total violation count
     */
    public int getTotalViolations() {
        int total = 0;
        for (ConcurrentHashMap<String, Integer> playerMap : violationCounts.values()) {
            for (Integer count : playerMap.values()) {
                total += count;
            }
        }
        return total;
    }

    /**
     * Get a specific check by ID.
     *
     * @param checkId the check ID
     * @return the DetectionCheck, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        return checks.get(checkId);
    }

    /**
     * Create an AlertEvent from a detection result.
     *
     * @param playerName       the player name
     * @param playerUniqueId   the player's unique ID
     * @param checkId          the check ID that triggered
     * @param category         the alert category
     * @param confidence       the detection confidence
     * @param evidence         evidence map
     * @return AlertEvent containing the detection result
     */
    public AlertEvent createAlertEvent(String playerName, String playerUniqueId,
                                        String checkId, String category, double confidence,
                                        java.util.Map<String, Object> evidence) {
        return new AlertEvent(playerName, playerUniqueId, checkId, category, confidence, evidence);
    }

    /**
     * Create a PunishmentRecord from a DetectionResult.
     *
     * @param playerName       the player name
     * @param playerUniqueId   the player's unique ID
     * @param checkId          the check ID
     * @param detectionResult  the DetectionResult
     * @param actionTaken      the punishment action
     * @param duration         the duration in milliseconds (0 = permanent)
     * @param isTemporary      whether this is a temporary punishment
     * @return PunishmentRecord
     */
    public PunishmentRecord createPunishmentRecord(String playerName, String playerUniqueId,
                                                   String checkId, DetectionResult detectionResult,
                                                   String actionTaken, int duration,
                                                   boolean isTemporary) {
        return new PunishmentRecord(playerName, checkId, detectionResult,
                detectionResult.getSeverity(), System.currentTimeMillis(),
                actionTaken, duration, isTemporary);
    }

    /**
     * Create a SecurityStatusSummary for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @return SecurityStatusSummary
     */
    public SecurityStatusSummary createStatusSummary(String playerUniqueId) {
        PlayerState playerState = playerSecurityManager.getPlayerState(playerUniqueId);
        int totalViolations = playerSecurityManager.totalViolations(playerUniqueId);
        int activeChecks = checks.size();
        boolean underInvestigation = playerSecurityManager.isUnderInvestigation(playerUniqueId);

        return new SecurityStatusSummary(
                "active",
                totalViolations,
                activeChecks,
                underInvestigation ? 1 : 0,
                underInvestigation
        );
    }

    /**
     * Internal method to trigger violation punishment logic.
     * Escalates from NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN based on violation count.
     *
     * @param playerName       the player name
     * @param playerUniqueId   the player's unique ID
     * @param checkId          the check ID
     * @param detectionResult  the DetectionResult
     * @return PunishmentRecord
     */
    private PunishmentRecord triggerViolationPunishment(String playerName, String playerUniqueId,
                                                         String checkId, DetectionResult detectionResult) {
        int violationCount = getViolationCount(playerUniqueId, checkId);

        // Determine punishment severity based on escalation logic
        String actionTaken;
        int duration = 0;
        boolean isTemporary = false;
        double severity = detectionResult.getSeverity();

        if (violationCount >= 5) {
            // Escalate to TEMPORARY_BAN
            actionTaken = "TEMPORARY_BAN";
            duration = 60_000; // 1 minute temporary
            isTemporary = true;
            severity = 1.0;
        } else if (violationCount >= 3) {
            // Escalate to BAN
            actionTaken = "BAN";
            duration = 0;
            isTemporary = false;
            severity = 0.8;
        } else if (violationCount >= 2) {
            // Escalate to KICK
            actionTaken = "KICK";
            duration = 0;
            isTemporary = false;
            severity = 0.5;
        } else if (violationCount >= 1) {
            // Issue WARNING
            actionTaken = "WARNING";
            duration = 0;
            isTemporary = false;
            severity = 0.3;
        } else {
            // No punishment
            actionTaken = "NONE";
            duration = 0;
            isTemporary = false;
            severity = 0.1;
        }

        return createPunishmentRecord(playerName, playerUniqueId, checkId, detectionResult,
                actionTaken, duration, isTemporary);
    }

    /**
     * Store a violation record in the system.
     *
     * @param playerName       the player name
     * @param playerUniqueId   the player's unique ID
     * @param checkId          the check ID
     * @param detectionResult  the DetectionResult
     */
    private void storeViolationRecord(String playerName, String playerUniqueId,
                                      String checkId, DetectionResult detectionResult) {
        PunishmentRecord record = triggerViolationPunishment(playerName, playerUniqueId, checkId, detectionResult);
        logger.fine("Stored violation record: " + record.buildSummary());
    }

    /**
     * Update the last execution time for a check.
     *
     * @param checkId the check ID
     */
    private void updateLastExecutionTime(String checkId) {
        long executionTime = System.currentTimeMillis();
        executionHistory.computeIfAbsent(checkId, k -> new ArrayDeque<>(20))
                .addLast(executionTime);
        // Keep history bounded to 20 entries
        Deque<Long> history = executionHistory.get(checkId);
        while (history.size() > 20) {
            history.removeFirst();
        }
    }

    // Inner class to access PlayerState from PlayerSecurityManager
    private static class PlayerStateHolder {
        private final com.starkssecurity.managers.PlayerSecurityManager.PlayerState state;

        public PlayerStateHolder(com.starkssecurity.managers.PlayerSecurityManager.PlayerState state) {
            this.state = state;
        }

        public DetectionResult getLastViolation() {
            return state.getLastViolation();
        }

        public int getViolationCount() {
            return state.getViolationCount();
        }

        public boolean hasModifier(String modifier) {
            return state.hasModifier(modifier);
        }

        public double getCurrentSeverity() {
            return state.getCurrentSeverity();
        }

        public java.util.List<String> getDetectionHistory() {
            return state.getDetectionHistory();
        }

        public int getTotalViolations() {
            return state.getTotalViolations();
        }

        public boolean isUnderInvestigation() {
            return state.isUnderInvestigation();
        }

        public java.util.Map<String, Object> getMetadata() {
            return state.getMetadata();
        }
    }
}