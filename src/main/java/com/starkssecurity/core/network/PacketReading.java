package com.starkssecurity.core.network;

/**
 * PacketReading - Data container for packet readings.
 * Holds packet type, direction, and malformed flag data for detection.
 */
public class PacketReading {

    private final java.util.List<PacketReading.Entry> packetEntries;
    private final int packetCount;
    private final boolean malformed;
    private final java.util.HashSet<String> packetTypes;
    private final java.util.HashSet<String> directions;
    private final long timestamp;

    /**
     * Entry - A single packet reading entry.
     */
    public static class Entry {
        private final String packetType;
        private final String direction;
        private final boolean malformed;
        private final long timestamp;
        private final String reason; // Reason for flagging

        public Entry(String packetType, String direction, boolean malformed, long timestamp,
                     String reason) {
            this.packetType = packetType;
            this.direction = direction;
            this.malformed = malformed;
            this.timestamp = timestamp;
            this.reason = reason;
        }

        public String getPacketType() { return packetType; }
        public String getDirection() { return direction; }
        public boolean isMalformed() { return malformed; }
        public long getTimestamp() { return timestamp; }
        public String getReason() { return reason; }

        /**
         * Check if this is a critical/hack packet type.
         */
        public boolean isCriticalType() {
            return packetType != null && (packetType.contains("critical") || packetType.contains("hack"));
        }
    }

    /**
     * Constructor - Create a new PacketReading.
     */
    public PacketReading(long timestamp) {
        this.packetEntries = new java.util.ArrayList<>();
        this.packetCount = 0;
        this.malformed = false;
        this.packetTypes = new java.util.HashSet<>();
        this.directions = new java.util.HashSet<>();
        this.timestamp = timestamp;
    }

    /**
     * Add a new packet entry.
     * Maintains bounded history - keep last 100 entries.
     *
     * @param packetType type of packet (e.g., "player-move", "player-look", "use-bed")
     * @param direction  direction ("in", "out")
     * @param malformed  whether the packet is malformed
     * @param reason     optional reason for flagging
     */
    public void addEntry(String packetType, String direction, boolean malformed, String reason) {
        Entry entry = new Entry(packetType, direction, malformed, System.currentTimeMillis(), reason);
        packetEntries.add(entry);

        // Maintain 100-entry bound
        if (packetEntries.size() > 100) {
            packetEntries.remove(0);
        }

        // Update tracking
        packetTypes.add(packetType);
        directions.add(direction);
    }

    /**
     * Get the packet count.
     *
     * @return number of packets
     */
    public int getPacketCount() {
        return packetCount;
    }

    /**
     * Get the number of entries in history.
     *
     * @return count of entries
     */
    public int getEntryCount() {
        return packetEntries.size();
    }

    /**
     * Check if any packet is malformed.
     *
     * @return true if malformed
     */
    public boolean isMalformed() {
        return malformed;
    }

    /**
     * Get the most recent packet entry.
     *
     * @return Entry or null if none
     */
    public Entry getMostRecentEntry() {
        if (packetEntries.isEmpty()) return null;
        return packetEntries.get(packetEntries.size() - 1);
    }

    /**
     * Get the count of a specific packet type.
     *
     * @param type the packet type to count
     * @return count of this packet type
     */
    public int getPacketTypeCount(String type) {
        int count = 0;
        for (Entry entry : packetEntries) {
            if (entry.getPacketType().equals(type)) {
                count++;
            }
        }
        return count;
    }

    /**
     * Get all unique packet types.
     *
     * @return unmodifiable set of packet types
     */
    public java.util.Set<String> getPacketTypes() {
        return java.util.Collections.unmodifiableSet(packetTypes);
    }

    /**
     * Get all unique directions.
     *
     * @return unmodifiable set of directions
     */
    public java.util.Set<String> getDirections() {
        return java.util.Collections.unmodifiableSet(directions);
    }

    /**
     * Check if a specific packet type has been seen.
     *
     * @param type the packet type to check
     * @return true if type exists
     */
    public boolean hasPacketType(String type) {
        return packetTypes.contains(type);
    }

    /**
     * Get the time span of packet entries.
     *
     * @return time span in milliseconds, or 0 if none
     */
    public long getTimeSpan() {
        if (packetEntries.isEmpty()) return 0;
        long first = packetEntries.get(0).getTimestamp();
        long last = packetEntries.get(packetEntries.size() - 1).getTimestamp();
        return last - first;
    }

    /**
     * Build a human-readable summary.
     *
     * @return summary string
     */
    public String buildSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("§7Packet Reading: §f").append(packetCount)
          .append(" packets, §7types: §f").append(packetTypes.size())
          .append(", §7malformed: §f").append(malformed);
        return sb.toString();
    }
}