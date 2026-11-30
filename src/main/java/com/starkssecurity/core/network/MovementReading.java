package com.starkssecurity.core.network;

/**
 * MovementReading - Data container for player movement readings.
 * Holds a list of position/reading entries with timestamps and distance tracking.
 */
public class MovementReading {

    private final java.util.List<MovementReading.Entry> readings;
    private final long lastUpdateTime;
    private final double lastX, lastY, lastZ;
    private final double totalDistance;
    private final int violationCount;
    private final java.util.HashSet<String> modifiers;
    private final long timestamp;

    /**
     * Entry - A single movement reading entry.
     */
    public static class Entry {
        private final double x, y, z;
        private final float pitch, yaw;
        private final long timestamp;
        private final double velocityX, velocityY, velocityZ;

        public Entry(double x, double y, double z, float pitch, float yaw, long timestamp,
                     double velocityX, double velocityY, double velocityZ) {
            this.x = x;
            this.y = y;
            this.z = z;
            this.pitch = pitch;
            this.yaw = yaw;
            this.timestamp = timestamp;
            this.velocityX = velocityX;
            this.velocityY = velocityY;
            this.velocityZ = velocityZ;
        }

        public double getX() { return x; }
        public double getY() { return y; }
        public double getZ() { return z; }
        public float getPitch() { return pitch; }
        public float getYaw() { return yaw; }
        public long getTimestamp() { return timestamp; }
        public double getVelocityX() { return velocityX; }
        public double getVelocityY() { return velocityY; }
        public double getVelocityZ() { return velocityZ; }

        /**
         * Calculate distance from this entry to another.
         */
        public double distanceFrom(Entry other) {
            double dx = this.x - other.x;
            double dy = this.y - other.y;
            double dz = this.z - other.z;
            return Math.sqrt(dx * dx + dy * dy + dz * dz);
        }
    }

    /**
     * Constructor - Create a new MovementReading.
     */
    public MovementReading(long timestamp) {
        this.readings = new java.util.ArrayList<>();
        this.lastUpdateTime = 0;
        this.lastX = 0;
        this.lastY = 0;
        this.lastZ = 0;
        this.totalDistance = 0;
        this.violationCount = 0;
        this.modifiers = new java.util.HashSet<>();
        this.timestamp = timestamp;
    }

    /**
     * Add a new reading to the history.
     * Maintains a bounded history of 50 entries.
     *
     * @param x        X coordinate
     * @param y        Y coordinate
     * @param z        Z coordinate
     * @param pitch    pitch angle
     * @param yaw      yaw angle
     * @param velocityX X velocity component
     * @param velocityY Y velocity component
     * @param velocityZ Z velocity component
     */
    public void addReading(double x, double y, double z, float pitch, float yaw,
                           double velocityX, double velocityY, double velocityZ) {
        Entry entry = new Entry(x, y, z, pitch, yaw, System.currentTimeMillis(), velocityX, velocityY, velocityZ);
        readings.add(entry);

        // Maintain 50-entry bound - remove oldest if over
        if (readings.size() > 50) {
            readings.remove(0);
        }

        // Update tracking values
        if (!readings.isEmpty()) {
            // Calculate distance from previous reading
            if (readings.size() >= 2) {
                Entry previous = readings.get(readings.size() - 2);
                totalDistance += previous.distanceFrom(entry);
            }
            lastX = x;
            lastY = y;
            lastZ = z;
            lastUpdateTime = System.currentTimeMillis();
        }
    }

    /**
     * Calculate total distance traveled based on all readings.
     *
     * @return total distance
     */
    public double getTotalDistance() {
        return totalDistance;
    }

    /**
     * Get the last reading entry.
     *
     * @return Entry or null if no readings
     */
    public Entry getLastReading() {
        if (readings.isEmpty()) return null;
        return readings.get(readings.size() - 1);
    }

    /**
     * Get the last update time in milliseconds.
     *
     * @return last update time
     */
    public long getLastUpdateTime() {
        return lastUpdateTime;
    }

    /**
     * Get the last X coordinate.
     *
     * @return X coordinate
     */
    public double getLastX() {
        return lastX;
    }

    /**
     * Get the last Y coordinate.
     *
     * @return Y coordinate
     */
    public double getLastY() {
        return lastY;
    }

    /**
     * Get the last Z coordinate.
     *
     * @return Z coordinate
     */
    public double getLastZ() {
        return lastZ;
    }

    /**
     * Get the violation count.
     *
     * @return violation count
     */
    public int getViolationCount() {
        return violationCount;
    }

    /**
     * Add a modifier to this reading (e.g., "sprint", "fly").
     *
     * @param modifier the modifier string
     */
    public void addModifier(String modifier) {
        modifiers.add(modifier);
    }

    /**
     * Check if a modifier is present.
     *
     * @param modifier the modifier to check
     * @return true if modifier is present
     */
    public boolean hasModifier(String modifier) {
        return modifiers.contains(modifier);
    }

    /**
     * Get all modifiers.
     *
     * @return unmodifiable set of modifiers
     */
    public java.util.Set<String> getModifiers() {
        return java.util.Collections.unmodifiableSet(modifiers);
    }

    /**
     * Get the timestamp of this reading.
     *
     * @return timestamp in milliseconds
     */
    public long getTimestamp() {
        return timestamp;
    }

    /**
     * Get the number of readings in history.
     *
     * @return count of readings
     */
    public int getReadingCount() {
        return readings.size();
    }

    /**
     * Build a human-readable summary.
     *
     * @return summary string
     */
    public String buildSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("§7Movement Reading: §f").append(readings.size())
          .append(" readings, §7distance: §f").append(String.format("%.1f", totalDistance))
          .append(" blocks, §7last update: §f")
          .append(String.format("%.1f", (System.currentTimeMillis() - lastUpdateTime) / 1000.0))
          .append("s ago");
        return sb.toString();
    }
}