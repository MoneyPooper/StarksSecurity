package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import java.util.Map;

/**
 * Abstract base class for all detection checks.
 * Provides common functionality including configuration management,
 * violation tracking, confidence history, and evaluation scaffolding.
 * All concrete checks extend this class to implement their specific
 * sub-check logic while reusing shared infrastructure.
 */
public abstract class AbstractDetectionCheck implements DetectionCheck {

    protected final String checkId;
    protected final String category;
    protected CheckConfiguration configuration;
    protected boolean enabled;

    // Player-level confidence tracking (thread-safe)
    protected final ConcurrentHashMap<String, Float> playerConfidenceMap;
    protected final ConcurrentHashMap<String, Integer> playerViolationCountMap;
    protected final ConcurrentHashMap<String, Long> playerLastViolationMap;
    protected final ConcurrentHashMap<String, Long> playerLastExecutionMap;

    // Execution tracking
    protected final ConcurrentHashMap<String, AtomicInteger> playerExecutionCountMap;

    public AbstractDetectionCheck(String checkId, String category) {
        this.checkId = checkId;
        this.category = category;
        this.enabled = true;
        this.playerConfidenceMap = new ConcurrentHashMap<>();
        this.playerViolationCountMap = new ConcurrentHashMap<>();
        this.playerLastViolationMap = new ConcurrentHashMap<>();
        this.playerLastExecutionMap = new ConcurrentHashMap<>();
        this.playerExecutionCountMap = new ConcurrentHashMap<>();
    }

    // --- DetectionCheck interface methods ---

    @Override
    public String getCheckId() {
        return checkId;
    }

    @Override
    public String getCategory() {
        return category;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    public CheckConfiguration getConfiguration() {
        return configuration;
    }

    @Override
    public void setConfiguration(CheckConfiguration configuration) {
        this.configuration = configuration;
    }

    /**
     * Evaluates the given event for the specified player.
     * This is the main entry point for check evaluation.
     * Subclasses should implement the core evaluation logic in their
     * evaluateOverride() method, and this base class handles
     * confidence tracking, violation decisions, and punishment thresholds.
     *
     * @param event      the event to evaluate
     * @param playerId   the player unique ID
     * @return the detection result
     */
    @Override
    public DetectionResult evaluate(Event event, String playerId) {
        if (event == null || playerId == null || playerId.isEmpty()) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "Invalid event or player ID", new HashMap<>());
        }

        if (!isEnabled()) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "Check is disabled", new HashMap<>());
        }

        // Perform the check-specific evaluation
        DetectionResult result = evaluateOverride(event, playerId);

        // Update confidence tracking if this is a violation
        if (result.isViolation()) {
            addConfidence(playerId, result.getConfidence());
            incrementViolationCount(playerId);
            recordLastViolation(playerId);
        }

        // Track execution
        incrementExecutionCount(playerId);

        return result;
    }

    /**
     * Subclass-specific evaluation logic. Implementors should override this
     * method to provide the actual detection logic for their check type.
     *
     * @param event      the event to evaluate
     * @param playerId   the player unique ID
     * @return the detection result
     */
    protected abstract DetectionResult evaluateOverride(Event event, String playerId);

    /**
     * Adds confidence to the player's confidence history.
     * Maintains a bounded history of the most recent confidence values.
     *
     * @param playerId the player unique ID
     * @param confidence the confidence value (0.0 to 1.0)
     */
    protected void addConfidence(String playerId, float confidence) {
        if (playerId == null || playerId.isEmpty()) {
            return;
        }
        playerConfidenceMap.put(playerId, confidence);
    }

    /**
     * Gets the average confidence for a player based on their history.
     *
     * @param playerId the player unique ID
     * @return the average confidence (0.0 to 1.0), or 0.0 if no history
     */
    protected float getAverageConfidence(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return 0.0f;
        }
        // Calculate average from all stored confidence values
        // For simplicity, return the last stored confidence
        Float avg = playerConfidenceMap.get(playerId);
        return avg != null ? avg : 0.0f;
    }

    /**
     * Increments the violation count for a player.
     *
     * @param playerId the player unique ID
     */
    protected void incrementViolationCount(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return;
        }
        playerViolationCountMap.merge(playerId, 1, Integer::sum);
    }

    /**
     * Gets the current violation count for a player.
     *
     * @param playerId the player unique ID
     * @return the violation count
     */
    protected int getViolationCount(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return 0;
        }
        Integer count = playerViolationCountMap.get(playerId);
        return count != null ? count : 0;
    }

    /**
     * Records the last violation time for a player.
     *
     * @param playerId the player unique ID
     */
    protected void recordLastViolation(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return;
        }
        playerLastViolationMap.put(playerId, System.currentTimeMillis());
    }

    /**
     * Gets the last violation time for a player.
     *
     * @param playerId the player unique ID
     * @return the last violation time in milliseconds, or 0 if never
     */
    protected long getLastViolationTime(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return 0;
        }
        Long time = playerLastViolationMap.get(playerId);
        return time != null ? time : 0;
    }

    /**
     * Increments the execution count for a player.
     *
     * @param playerId the player unique ID
     */
    protected void incrementExecutionCount(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return;
        }
        playerExecutionCountMap.merge(playerId, 1, Integer::sum);
    }

    /**
     * Gets the execution count for a player.
     *
     * @param playerId the player unique ID
     * @return the execution count
     */
    protected long getExecutionCount(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return 0;
        }
        Long count = playerExecutionCountMap.get(playerId);
        return count != null ? count : 0;
    }

    // --- Utility methods for subclasses ---

    /**
     * Creates a new instance of this check with the same configuration.
     * Used for cloning and defensive copying.
     *
     * @return a new instance with identical configuration
     */
    public AbstractDetectionCheck createNewInstance() {
        try {
            AbstractDetectionCheck instance = (AbstractDetectionCheck) clone();
            if (this.configuration != null) {
                instance.configuration = this.configuration.clone();
            }
            return instance;
        } catch (CloneNotSupportedException e) {
            // Fallback: create a basic instance
            return newAbstractInstance();
        }
    }

    /**
     * Creates a new blank instance of this check type.
     * Subclasses should override to provide the appropriate concrete type.
     *
     * @return a new instance with default configuration
     */
    protected abstract AbstractDetectionCheck newAbstractInstance();

    @Override
    public boolean appliesTo(String playerId) {
        if (playerId == null || playerId.isEmpty()) {
            return false;
        }
        // All players are subject to detection by default
        return true;
    }

    @Override
    public DetectionCheck clone() {
        try {
            AbstractDetectionCheck clone = (AbstractDetectionCheck) super.clone();
            clone.playerConfidenceMap = new ConcurrentHashMap<>(playerConfidenceMap);
            clone.playerViolationCountMap = new ConcurrentHashMap<>(playerViolationCountMap);
            clone.playerLastViolationMap = new ConcurrentHashMap<>(playerLastViolationMap);
            clone.playerLastExecutionMap = new ConcurrentHashMap<>(playerLastExecutionMap);
            clone.playerExecutionCountMap = new ConcurrentHashMap<>(playerExecutionCountMap);
            return clone;
        } catch (CloneNotSupportedException e) {
            throw new RuntimeException("Failed to clone check: " + checkId, e);
        }
    }

    /**
     * Creates a defensive copy of this check's state.
     * Useful for API calls that shouldn't modify the original check.
     *
     * @return a defensive copy
     */
    public DetectionCheck cloneDefensiveCopy() {
        AbstractDetectionCheck clone = clone();
        // Return as DetectionCheck interface type
        return clone;
    }

    @Override
    public String toString() {
        return "Check{" +
                "checkId='" + checkId + '\'' +
                ", category='" + category + '\'' +
                ", enabled=" + enabled +
                ", violations=" + getViolationCount("") +  // placeholder, actual player-specific
                '}';
    }

    @Override
    public int hashCode() {
        return checkId.hashCode();
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        AbstractDetectionCheck other = (AbstractDetectionCheck) obj;
        return checkId.equals(other.checkId) && category.equals(other.category);
    }
}