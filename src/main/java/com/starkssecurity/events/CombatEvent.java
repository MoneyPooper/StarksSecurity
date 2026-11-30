package com.starkssecurity.events;

import com.starkssecurity.readings.CombatReading;

/**
 * CombatEvent - Event class for combat-related security events.
 * Contains a CombatReading inner class for storing attack/damage data.
 */
public class CombatEvent {

    /**
     * Inner class representing a combat reading with attack data.
     * Uses a bounded history of 100 entries.
     */
    public static class CombatReading {
        // Bounded history of entries (max 100)
        private final java.util.ArrayDeque<Entry> history;

        /**
         * Entry - Inner class representing a single combat reading entry.
         */
        public static class Entry {
            public final double damage;
            public final boolean headshot;
            public final long timestamp;

            /**
             * Constructs a new Entry with the given data.
             *
             * @param damage     damage amount
             * @param headshot   whether this was a headshot
             * @param timestamp  event timestamp in milliseconds
             */
            public Entry(double damage, boolean headshot, long timestamp) {
                this.damage = damage;
                this.headshot = headshot;
                this.timestamp = timestamp;
            }

            @Override
            public String toString() {
                return "Entry{damage=" + damage + ", headshot=" + headshot + ", ts=" + timestamp + "}";
            }
        }

        /**
         * Constructs a new CombatReading with a 100-entry bounded history.
         */
        public CombatReading() {
            this.history = new java.util.ArrayDeque<>(100);
        }

        /**
         * Adds a new attack entry to the bounded history.
         * If history exceeds 100 entries, the oldest entry is removed.
         *
         * @param damage     damage amount
         * @param headshot   whether this was a headshot
         * @param timestamp  event timestamp in milliseconds
         */
        public void addAttack(double damage, boolean headshot, long timestamp) {
            Entry entry = new Entry(damage, headshot, timestamp);
            if (history.size() >= 100) {
                history.poll(); // Remove oldest entry
            }
            history.add(entry);
        }

        /**
         * Returns the number of attack entries in the bounded history.
         *
         * @return attack count (max 100)
         */
        public int getAttackCount() {
            return history.size();
        }

        /**
         * Returns the most recent (latest) attack entry.
         *
         * @return the latest Entry, or null if no entries
         */
        public Entry getMostRecentAttack() {
            if (history.isEmpty()) {
                return null;
            }
            return history.peekLast();
        }

        /**
         * Checks if a specific entry was a headshot.
         *
         * @param index the entry index
         * @return true if the entry at the given index was a headshot
         */
        public boolean hasHeadshotFlag(int index) {
            if (index < 0 || index >= history.size()) {
                return false;
            }
            var entries = java.util.List.copyOf(history);
            return entries.get(index).headshot;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder("CombatReading{history=[");
            for (int i = 0; i < history.size() && i < 5; i++) {
                sb.append(history.toArray(new Entry[0])[i]).append(", ");
            }
            if (history.size() > 5) {
                sb.append("...");
            }
            sb.append("]}");
            return sb.toString();
        }
    }

    // Event fields
    private final long timestamp;
    private final double aimPrecision;
    private final int targetsHit;
    private final double criticalRatio;
    private final double speedRatio;
    private final double damage;
    private final java.util.Map<String, Boolean> modifiers;
    private final CombatReading.CombatReading reading;

    /**
     * Constructs a new CombatEvent with the given parameters.
     *
     * @param timestamp      event timestamp in milliseconds
     * @param aimPrecision   aim precision score (0.0 to 1.0)
     * @param targetsHit     number of targets hit
     * @param criticalRatio  critical hit ratio (0.0 to 1.0)
     * @param speedRatio     speed ratio (1.0 = normal, >1.0 = fast)
     * @param damage         damage amount
     * @param modifiers      map of modifier flags
     */
    public CombatEvent(long timestamp, double aimPrecision, int targetsHit,
                       double criticalRatio, double speedRatio, double damage,
                       java.util.Map<String, Boolean> modifiers) {
        this.timestamp = timestamp;
        this.aimPrecision = aimPrecision;
        this.targetsHit = targetsHit;
        this.criticalRatio = criticalRatio;
        this.speedRatio = speedRatio;
        this.damage = damage;
        this.modifiers = modifiers;

        // Create reading if modifiers are present
        this.reading = new CombatReading.CombatReading(modifiers != null ? modifiers : new java.util.HashMap<>());
    }

    /**
     * Gets the event timestamp.
     *
     * @return timestamp in milliseconds
     */
    public long getTimestamp() {
        return timestamp;
    }

    /**
     * Gets the aim precision score.
     *
     * @return aim precision (0.0 to 1.0, 1.0 = perfect tracking)
     */
    public double getAimPrecision() {
        return aimPrecision;
    }

    /**
     * Gets the number of targets hit.
     *
     * @return targets hit count
     */
    public int getTargetsHit() {
        return targetsHit;
    }

    /**
     * Gets the critical hit ratio.
     *
     * @return critical ratio (0.0 to 1.0)
     */
    public double getCriticalRatio() {
        return criticalRatio;
    }

    /**
     * Gets the speed ratio.
     *
     * @return speed ratio (1.0 = normal)
     */
    public double getSpeedRatio() {
        return speedRatio;
    }

    /**
     * Gets the damage amount.
     *
     * @return damage value
     */
    public double getDamage() {
        return damage;
    }

    /**
     * Checks if the event has a specific modifier.
     *
     * @param modifierName the modifier name to check
     * @return true if the modifier is present
     */
    public boolean hasModifier(String modifierName) {
        return modifiers != null && modifiers.containsKey(modifierName);
    }

    /**
     * Gets the CombatReading associated with this event.
     *
     * @return CombatReading instance, or null if no reading data
     */
    public CombatReading.CombatReading getReading() {
        return reading;
    }

    @Override
    public String toString() {
        return "CombatEvent{timestamp=" + timestamp +
                ", aimPrecision=" + aimPrecision +
                ", targetsHit=" + targetsHit +
                ", criticalRatio=" + criticalRatio +
                ", speedRatio=" + speedRatio +
                ", damage=" + damage + "}";
    }
}