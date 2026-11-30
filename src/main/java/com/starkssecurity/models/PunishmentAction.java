package com.starkssecurity.models;

/**
 * Enumeration of punishment actions that can be taken by the punishment engine.
 * Each action level has a display name and corresponds to escalation policy:
 * NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN
 */
public enum PunishmentAction {
    /**
     * No punishment action.
     */
    NONE("None", 0),

    /**
     * Warning action - staff notification, no immediate game action.
     */
    WARNING("Warning", 1),

    /**
     * Kick action - remove player from server.
     */
    KICK("Kick", 2),

    /**
     * Ban action - permanent ban from server.
     */
    BAN("Ban", 3),

    /**
     * Temporary ban action - ban for specified duration.
     */
    TEMPORARY_BAN("Temp Ban", 4);

    private final String displayName;
    private final int level;

    PunishmentAction(String displayName, int level) {
        this.displayName = displayName;
        this.level = level;
    }

    /**
     * Gets the display name for this punishment action.
     *
     * @return the display name
     */
    public String getDisplayName() {
        return displayName;
    }

    /**
     * Gets the level of this action (0-4), used for escalation comparison.
     *
     * @return the level
     */
    public int getLevel() {
        return level;
    }

    /**
     * Checks if this action is greater than or equal to the specified level.
     *
     * @param level the level to compare against
     * @return true if this action's level >= specified level
     */
    public boolean isAtLeast(int level) {
        return this.level >= level;
    }

    /**
     * Checks if this action is greater than the specified level.
     *
     * @param level the level to compare against
     * @return true if this action's level > specified level
     */
    public boolean isGreaterThan(int level) {
        return this.level > level;
    }

    /**
     * Gets the next punishment action in the escalation chain.
     *
     * @return the next action, or this action if at maximum
     */
    public PunishmentAction getNextAction() {
        return switch (this) {
            case NONE -> WARNING;
            case WARNING -> KICK;
            case KICK -> BAN;
            case BAN -> TEMPORARY_BAN;
            case TEMPORARY_BAN -> TEMPORARY_BAN; // Already at maximum
        };
    }

    @Override
    public String toString() {
        return displayName;
    }
}