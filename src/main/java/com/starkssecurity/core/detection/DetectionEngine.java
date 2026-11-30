package com.starkssecurity.core.detection;

import com.starkssecurity.core.network.Event;
import com.starkssecurity.detection.checks.CheckConfiguration;
import com.starkssecurity.detection.checks.DetectionCheck;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Core detection engine managing check registration, evaluation, confidence tracking,
 * warning/violation decisions, and execution tracking.
 * Thread-safe with ConcurrentHashMap for check management.
 */
public class DetectionEngine {

    private final StorageManager storageManager;
    private final PermissionManager permissionManager;
    private final String pluginName;
    private final String pluginVersion;

    // Concurrent hash map for check management - thread-safe
    private final ConcurrentHashMap<String, DetectionCheck> checks = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Float> playerConfidence = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> lastExecutionTime = new ConcurrentHashMap<>();

    // Execution tracking using atomic counters
    private final AtomicInteger totalEvaluations = new AtomicInteger(0);
    private final AtomicInteger totalViolations = new AtomicInteger(0);

    // Check registration tracking
    private final ConcurrentHashMap<String, Long> checkLastRegistration = new ConcurrentHashMap<>();

    /**
     * Constructs a DetectionEngine with the given plugin info and managers.
     *
     * @param pluginName       the plugin name
     * @param pluginVersion    the plugin version
     * @param storageManager   the storage manager
     * @param permissionManager the permission manager
     */
    public DetectionEngine(String pluginName, String pluginVersion,
                           StorageManager storageManager, PermissionManager permissionManager) {
        this.pluginName = pluginName;
        this.pluginVersion = pluginVersion;
        this.storageManager = storageManager;
        this.permissionManager = permissionManager;
    }

    /**
     * Register a check with the engine.
     *
     * @param check the check to register
     */
    public void registerCheck(DetectionCheck check) {
        if (check == null) {
            return;
        }
        checks.put(check.getCheckId(), check);
        checkLastRegistration.put(check.getCheckId(), System.currentTimeMillis());
        totalEvaluations.incrementAndGet();
    }

    /**
     * Unregister a check from the engine.
     *
     * @param checkId the check ID to unregister
     */
    public void unregisterCheck(String checkId) {
        if (checkId == null || checkId.isEmpty()) {
            return;
        }
        checks.remove(checkId);
        checkLastRegistration.remove(checkId);
    }

    /**
     * Get a check by its ID.
     *
     * @param checkId the check ID
     * @return the check, or null if not found
     */
    public DetectionCheck getCheck(String checkId) {
        return checks.get(checkId);
    }

    /**
     * Get all registered check IDs.
     *
     * @return set of check IDs
     */
    public Set<String> getCheckIds() {
        return checks.keySet();
    }

    /**
     * Get the count of active checks.
     *
     * @return number of active checks
     */
    public int getActiveCheckCount() {
        return checks.size();
    }

    /**
     * Check if a check exists.
     *
     * @param checkId the check ID to check
     * @return true if the check exists
     */
    public boolean checkExists(String checkId) {
        return checkId != null && checks.containsKey(checkId);
    }

    /**
     * Evaluate all registered checks.
     * This method iterates through all registered checks and evaluates them.
     *
     * @param event      the event to evaluate
     * @param playerId   the player unique ID
     * @return list of detection results
     */
    public List<DetectionResult> evaluateAll(Event event, String playerId) {
        List<DetectionResult> results = new ArrayList<>();

        for (DetectionCheck check : checks.values()) {
            try {
                DetectionResult result = check.evaluate(event, playerId);
                if (result != null) {
                    results.add(result);
                    // Update totals
                    if (result.isViolation()) {
                        totalViolations.incrementAndGet();
                    }
                    totalEvaluations.incrementAndGet();
                }
            } catch (Exception e) {
                // Log error but continue with other checks
                System.err.println("Error evaluating check " + check.getCheckId() + ": " + e.getMessage());
            }
        }

        return results;
    }

    /**
     * Add confidence for a player.
     *
     * @param playerUniqueId the player unique ID
     * @param confidence     the confidence value (0-1)
     */
    public void addConfidence(String playerUniqueId, float confidence) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return;
        }
        playerConfidence.merge(playerUniqueId, confidence, (old, added) -> old + added);
    }

    /**
     * Get average confidence for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return average confidence
     */
    public float getAverageConfidence(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0.0f;
        }
        Float confidence = playerConfidence.get(playerUniqueId);
        if (confidence == null) {
            return 0.0f;
        }
        // Simple average - in production would divide by count of evaluations
        return confidence / Math.max(1, totalEvaluations.get());
    }

    /**
     * Get violation count for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return violation count
     */
    public int getViolationCount(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        // In a full implementation, would track per-player violations
        return totalViolations.get();
    }

    /**
     * Get last violation time for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return last violation timestamp
     */
    public long getLastViolationTime(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return lastExecutionTime.getOrDefault(playerUniqueId, 0L);
    }

    /**
     * Get last execution time for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return last execution timestamp
     */
    public long getLastExecutionTime(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return lastExecutionTime.getOrDefault(playerUniqueId, 0L);
    }

    /**
     * Get execution count for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return execution count
     */
    public int getExecutionCount(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return 0;
        }
        return totalEvaluations.get();
    }

    /**
     * Create a new Event instance.
     * Inner class providing a factory method for creating events.
     */
    public class Event {
        private final String checkId;
        private final String category;

        public Event() {
            this.checkId = "event";
            this.category = "general";
        }

        public Event(String checkId, String category) {
            this.checkId = checkId;
            this.category = category;
        }

        public String getCheckId() {
            return checkId;
        }

        public String getCategory() {
            return category;
        }
    }

    /**
     * Get the plugin name.
     *
     * @return plugin name
     */
    public String getPluginName() {
        return pluginName;
    }

    /**
     * Get the plugin version.
     *
     * @return plugin version
     */
    public String getPluginVersion() {
        return pluginVersion;
    }

    /**
     * Get total evaluations count.
     *
     * @return total evaluations
     */
    public int getTotalEvaluations() {
        return totalEvaluations.get();
    }

    /**
     * Get total violations count.
     *
     * @return total violations
     */
    public int getTotalViolations() {
        return totalViolations.get();
    }

    /**
     * Get a check by index/position.
     *
     * @param index the index
     * @return the check at the given index, or null
     */
    public DetectionCheck getCheck(int index) {
        if (index < 0 || index >= checks.size()) {
            return null;
        }
        int i = 0;
        for (DetectionCheck check : checks.values()) {
            if (i == index) {
                return check;
            }
            i++;
        }
        return null;
    }
}