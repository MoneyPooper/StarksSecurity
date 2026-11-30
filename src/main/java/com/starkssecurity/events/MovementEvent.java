package com.starkssecurity.events;

import com.starkssecurity.readings.MovementReading;

/**
 * MovementEvent - Event class for movement-related security events.
 * Contains a MovementReading inner class for storing position/velocity data.
 */
public class MovementEvent {

    /**
     * Inner class representing a movement reading with position and velocity data.
     * Uses a bounded history of 50 entries.
     */
    public static class MovementReading {
        // Bounded history of entries (max 50)
        private final java.util.ArrayDeque<Entry> history;
        private int entryIndex;

        /**
         * Entry - Inner class representing a single movement reading entry.
         */
        public static class Entry {
            public final double x;
            public final double y;
            public final double z;
            public final float velocityX;
            public final float velocityY;
            public final float velocityZ;
            public final long timestamp;
            public final java.util.Map<String, Boolean> modifiers;

            /**
             * Constructs a new Entry with the given data.
             *
             * @param x            x-coordinate
             * @param y            y-coordinate
             * @param z            z-coordinate
             * @param velocityX    x-velocity
             * @param velocityY    y-velocity
             * @param velocityZ    z-velocity
             * @param timestamp    event timestamp in milliseconds
             */
            public Entry(double x, double y, double z,
                         float velocityX, float velocityY, float velocityZ,
                         long timestamp) {
                this.x = x;
                this.y = y;
                this.z = z;
                this.velocityX = velocityX;
                this.velocityY = velocityY;
                this.velocityZ = velocityZ;
                this.timestamp = timestamp;
                this.modifiers = new java.util.HashMap<>();
            }

            /**
             * Checks if a specific modifier is present.
             *
             * @param modifierName the modifier name to check
             * @return true if the modifier is present, false otherwise
             */
            public boolean hasModifier(String modifierName) {
                return modifiers.containsKey(modifierName);
            }

            @Override
            public String toString() {
                return "Entry{x=" + x + ", y=" + y + ", z=" + z +
                        ", vel=(" + velocityX + ", " + velocityY + ", " + velocityZ + "), ts=" + timestamp + "}";
            }
        }

        /**
         * Constructs a new MovementReading with a 50-entry bounded history.
         */
        public MovementReading() {
            this.history = new java.util.ArrayDeque<>(50);
            this.entryIndex = 0;
        }

        /**
         * Adds a new reading to the bounded history.
         * If history exceeds 50 entries, the oldest entry is removed.
         *
         * @param x            x-coordinate
         * @param y            y-coordinate
         * @param z            z-coordinate
         * @param velocityX    x-velocity
         * @param velocityY    y-velocity
         * @param velocityZ    z-velocity
         * @param timestamp    event timestamp in milliseconds
         */
        public void addReading(double x, double y, double z,
                               float velocityX, float velocityY, float velocityZ,
                               long timestamp) {
            Entry entry = new Entry(x, y, z, velocityX, velocityY, velocityZ, timestamp);
            if (history.size() >= 50) {
                history.poll(); // Remove oldest entry
            }
            history.add(entry);
        }

        /**
         * Returns the number of readings in the bounded history.
         *
         * @return reading count (max 50)
         */
        public int readingCount() {
            return history.size();
        }

        /**
         * Checks if a modifier is present at the given index.
         *
         * @param index the entry index
         * @return true if modifier is present, false otherwise
         */
        public boolean hasModifier(int index) {
            if (index < 0 || index >= history.size()) {
                return false;
            }
            var entries = java.util.List.copyOf(history);
            return entries.get(index).hasModifier("modifier_" + index);
        }

        /**
         * Gets the last (most recent) reading.
         *
         * @return the last Entry, or null if no readings
         */
        public Entry getLastReading() {
            if (history.isEmpty()) {
                return null;
            }
            return history.peekLast();
        }

        /**
         * Gets a specific entry by index.
         *
         * @param index the entry index (0 = oldest, size-1 = newest)
         * @return the Entry at the given index, or null if out of bounds
         */
        public Entry getEntry(int index) {
            if (index < 0 || index >= history.size()) {
                return null;
            }
            return history.toArray(new Entry[0])[index];
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder("MovementReading{history=[");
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
    private final double x;
    private final double y;
    private final double z;
    private final float velocityX;
    private final float velocityY;
    private final float velocityZ;
    private final float flightFactor;
    private final float speedFactor;
    private final double xDiff;
    private final double zDiff;
    private final double consistencyScore;
    private final java.util.Map<String, Boolean> modifiers;
    private final MovementReading.MovementReading reading;

    /**
     * Constructs a new MovementEvent with the given parameters.
     *
     * @param timestamp        event timestamp in milliseconds
     * @param x                x-coordinate
     * @param y                y-coordinate
     * @param z                z-coordinate
     * @param velocityX        x-velocity
     * @param velocityY        y-velocity
     * @param velocityZ        z-velocity
     * @param flightFactor     flight factor (how much the entity is flying)
     * @param speedFactor      speed factor (how much the entity is speeding)
     * @param xDiff            x-distance traveled
     * @param zDiff            z-distance traveled
     * @param consistencyScore movement consistency score (0.0 to 1.0)
     * @param modifiers        map of modifier flags
     */
    public MovementEvent(long timestamp, double x, double y, double z,
                         float velocityX, float velocityY, float velocityZ,
                         float flightFactor, float speedFactor,
                         double xDiff, double zDiff, double consistencyScore,
                         java.util.Map<String, Boolean> modifiers) {
        this.timestamp = timestamp;
        this.x = x;
        this.y = y;
        this.z = z;
        this.velocityX = velocityX;
        this.velocityY = velocityY;
        this.velocityZ = velocityZ;
        this.flightFactor = flightFactor;
        this.speedFactor = speedFactor;
        this.xDiff = xDiff;
        this.zDiff = zDiff;
        this.consistencyScore = consistencyScore;
        this.modifiers = modifiers;

        // Create reading if modifiers are present
        this.reading = new MovementReading.MovementReading(modifiers != null ? modifiers : new java.util.HashMap<>());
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
     * Gets the x-coordinate.
     *
     * @return x-coordinate
     */
    public double getX() {
        return x;
    }

    /**
     * Gets the y-coordinate.
     *
     * @return y-coordinate
     */
    public double getY() {
        return y;
    }

    /**
     * Gets the z-coordinate.
     *
     * @return z-coordinate
     */
    public double getZ() {
        return z;
    }

    /**
     * Gets the x-velocity.
     *
     * @return x-velocity
     */
    public float getVelocityX() {
        return velocityX;
    }

    /**
     * Gets the y-velocity.
     *
     * @return y-velocity
     */
    public float getVelocityY() {
        return velocityY;
    }

    /**
     * Gets the z-velocity.
     *
     * @return z-velocity
     */
    public float getVelocityZ() {
        return velocityZ;
    }

    /**
     * Gets the flight factor.
     *
     * @return flight factor (0.0 to 1.0+, >1.0 indicates flying)
     */
    public float getFlightFactor() {
        return flightFactor;
    }

    /**
     * Gets the speed factor.
     *
     * @return speed factor (1.0 = normal, >1.0 = speeding)
     */
    public float getSpeedFactor() {
        return speedFactor;
    }

    /**
     * Gets the x-distance difference.
     *
     * @return x-distance
     */
    public double getXDiff() {
        return xDiff;
    }

    /**
     * Gets the z-distance difference.
     *
     * @return z-distance
     */
    public double getZDiff() {
        return zDiff;
    }

    /**
     * Gets the consistency score.
     *
     * @return consistency score (0.0 to 1.0, lower = more inconsistent)
     */
    public double getConsistencyScore() {
        return consistencyScore;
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
     * Gets the MovementReading associated with this event.
     *
     * @return MovementReading instance, or null if no reading data
     */
    public MovementReading.MovementReading getReading() {
        return reading;
    }

    @Override
    public String toString() {
        return "MovementEvent{timestamp=" + timestamp +
                ", pos=(" + x + ", " + y + ", " + z + ")" +
                ", vel=(" + velocityX + ", " + velocityY + ", " + velocityZ + ")" +
                ", flightFactor=" + flightFactor +
                ", speedFactor=" + speedFactor + "}";
    }
}