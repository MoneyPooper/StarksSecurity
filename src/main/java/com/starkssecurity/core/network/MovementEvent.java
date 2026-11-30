package com.starkssecurity.core.network;

/**
 * Movement event class containing movement reading data.
 * Used for movement-related detection events.
 */
public class MovementEvent {

    /**
     * Movement reading inner class containing position and velocity data.
     */
    public static class MovementReading {
        private final List<Entry> entries;
        private final List<Double> modifiers;
        private final long timestamp;
        private boolean hasModifier;

        /**
         * Entry inner class representing a single position/velocity entry.
         */
        public static class Entry {
            private final double x, y, z;
            private final double velocityX, velocityY, velocityZ;
            private final long timestamp;
            private final Map<String, Double> modifiers;

            public Entry(double x, double y, double z, double velocityX, double velocityY, double velocityZ, long timestamp) {
                this.x = x;
                this.y = y;
                this.z = z;
                this.velocityX = velocityX;
                this.velocityY = velocityY;
                this.velocityZ = velocityZ;
                this.timestamp = timestamp;
                this.modifiers = new HashMap<>();
            }

            public Entry(double x, double y, double z, long timestamp) {
                this(x, y, z, 0.0, 0.0, 0.0, timestamp);
            }

            public double getX() { return x; }
            public double getY() { return y; }
            public double getZ() { return z; }
            public double getVelocityX() { return velocityX; }
            public double getVelocityY() { return velocityY; }
            public double getVelocityZ() { return velocityZ; }
            public long getTimestamp() { return timestamp; }
            public Map<String, Double> getModifiers() { return modifiers; }
            public boolean hasModifier() { return !modifiers.isEmpty(); }
            public double getModifierSum() {
                return modifiers.values().stream().mapToDouble(Double::doubleValue).sum();
            }
        }

        public MovementReading() {
            this.entries = new ArrayList<>();
            this.modifiers = new ArrayList<>();
            this.timestamp = System.currentTimeMillis();
        }

        public MovementReading(List<Entry> entries, List<Double> modifiers) {
            this.entries = entries != null ? entries : new ArrayList<>();
            this.modifiers = modifiers != null ? modifiers : new ArrayList<>();
            this.timestamp = System.currentTimeMillis();
        }

        public void addEntry(Entry entry) {
            entries.add(entry);
        }

        public void addModifier(double modifier) {
            modifiers.add(modifier);
            hasModifier = true;
        }

        public List<Entry> getEntries() {
            return new ArrayList<>(entries);
        }

        public int getEntryCount() {
            return entries.size();
        }

        public Entry getFirstEntry() {
            return entries.isEmpty() ? null : entries.get(0);
        }

        public Entry getLastEntry() {
            return entries.isEmpty() ? null : entries.get(entries.size() - 1);
        }

        public boolean isHasModifier() {
            return hasModifier;
        }

        public List<Double> getModifiers() {
            return new ArrayList<>(modifiers);
        }

        public double getModifierSum() {
            return modifiers.stream().mapToDouble(Double::doubleValue).sum();
        }

        public long getTimestamp() {
            return timestamp;
        }

        /**
         * Gets recent entries (limited count).
         *
         * @param count number of recent entries
         * @return list of recent entries
         */
        public List<Entry> getRecentEntries(int count) {
            int start = Math.max(0, entries.size() - count);
            return new ArrayList<>(entries.subList(start, entries.size()));
        }
    }

    private final MovementReading reading;
    private final long eventTimestamp;

    public MovementEvent() {
        this.reading = new MovementReading();
        this.eventTimestamp = System.currentTimeMillis();
    }

    public MovementEvent(MovementReading reading) {
        this.reading = reading;
        this.eventTimestamp = System.currentTimeMillis();
    }

    public MovementReading getReading() {
        return reading;
    }

    public long getEventTimestamp() {
        return eventTimestamp;
    }

    /**
     * Adds a position/velocity reading to the event.
     *
     * @param x          X coordinate
     * @param y          Y coordinate
     * @param z          Z coordinate
     * @param velocityX  X velocity
     * @param velocityY  Y velocity
     * @param velocityZ  Z velocity
     * @param timestamp  timestamp in milliseconds
     */
    public void addReading(double x, double y, double z, double velocityX, double velocityY, double velocityZ, long timestamp) {
        Entry entry = new Entry(x, y, z, velocityX, velocityY, velocityZ, timestamp);
        reading.addEntry(entry);
    }

    /**
     * Adds a modifier to the event.
     *
     * @param modifier the modifier value
     */
    public void addModifier(double modifier) {
        reading.addModifier(modifier);
    }
}