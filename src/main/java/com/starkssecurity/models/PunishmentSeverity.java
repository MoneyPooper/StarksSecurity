package com.starkssecurity.models;

/**
 * Enumeration of punishment severity levels used by the punishment engine.
 * Each severity level has a display name for user-friendly reporting.
 * <p>
 * Severity escalation policy: NONE -> LOW -> MEDIUM -> HIGH -> CRITICAL
 */
public enum PunishmentSeverity {
    /**
     * No punishment action required.
     */
    NONE("None", 0.0f),

    /**
     * Low severity punishment - typically a warning.
     */
    LOW("Low", 0.3f),

    /**
     * Medium severity punishment - kick or temporary ban.
     */
    MEDIUM("Medium", 0.5f),

    /**
     * High severity punishment - ban.
     */
    HIGH("High", 0.7f),

    /**
     * Critical severity punishment - permanent ban.
     */
    CRITICAL("Critical", 1.0f);

    private final String displayName;
    private final float weight;

    PunishmentSeverity(String displayName, float weight) {
        this.displayName = displayName;
        this.weight = weight;
    }

    /**
     * Gets the display name for this severity level.
     *
     * @return the display name
     */
    public String getDisplayName() {
        return displayName;
    }

    /**
     * Gets the numeric weight for this severity level (0.0 to 1.0).
     *
     * @return the weight
     */
    public float getWeight() {
        return weight;
    }

    /**
     * Gets the next severity level in the escalation chain.
     *
     * @return the next severity level, or this level if at the maximum
     */
    public PunishmentSeverity getNextSeverity() {
        return switch (this) {
            case NONE -> LOW;
            case LOW -> MEDIUM;
            case MEDIUM -> HIGH;
            case HIGH -> CRITICAL;
            case CRITICAL -> CRITICAL; // Already at maximum
        };
    }

    @Override
    public String toString() {
        return displayName;
    }
}