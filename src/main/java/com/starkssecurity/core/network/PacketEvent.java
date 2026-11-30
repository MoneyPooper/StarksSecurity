package com.starkssecurity.core.network;

/**
 * Packet event class containing packet reading data.
 * Used for packet-related detection events.
 */
public class PacketEvent {

    /**
     * Packet reading inner class containing packet type and critical type data.
     */
    public static class PacketReading {
        private final List<Entry> entries;
        private final boolean malformed;
        private final String criticalType;
        private final String packetType;
        private final long timestamp;

        /**
         * Entry inner class representing a single packet entry.
         */
        public static class Entry {
            private final String packetType;
            private final boolean malformed;
            private final boolean hasCriticalTypeFlag;
            private final String criticalType;

            public Entry(String packetType, boolean malformed, boolean hasCriticalTypeFlag, String criticalType) {
                this.packetType = packetType;
                this.malformed = malformed;
                this.hasCriticalTypeFlag = hasCriticalTypeFlag;
                this.criticalType = criticalType;
            }

            public String getPacketType() { return packetType; }
            public boolean isMalformed() { return malformed; }
            public boolean hasPacketType() { return packetType != null; }
            public boolean hasCriticalType() { return hasCriticalTypeFlag && criticalType != null; }
            public String getCriticalType() { return criticalType; }
        }

        public PacketReading() {
            this.entries = new ArrayList<>();
            this.malformed = false;
            this.criticalType = null;
            this.packetType = null;
            this.timestamp = System.currentTimeMillis();
        }

        public PacketReading(List<Entry> entries, boolean malformed, String criticalType, String packetType) {
            this.entries = entries != null ? entries : new ArrayList<>();
            this.malformed = malformed;
            this.criticalType = criticalType;
            this.packetType = packetType;
            this.timestamp = System.currentTimeMillis();
        }

        public void addEntry(Entry entry) {
            entries.add(entry);
        }

        public void setMalformed(boolean malformed) {
            this.malformed = malformed;
        }

        public void setCriticalType(String criticalType) {
            this.criticalType = criticalType;
        }

        public void setPacketType(String packetType) {
            this.packetType = packetType;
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

        public boolean isMalformed() {
            return malformed;
        }

        public String getCriticalType() {
            return criticalType;
        }

        public String getPacketType() {
            return packetType;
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

    private final PacketReading reading;
    private final long eventTimestamp;

    public PacketEvent() {
        this.reading = new PacketReading();
        this.eventTimestamp = System.currentTimeMillis();
    }

    public PacketEvent(PacketReading reading) {
        this.reading = reading;
        this.eventTimestamp = System.currentTimeMillis();
    }

    public PacketReading getReading() {
        return reading;
    }

    public long getEventTimestamp() {
        return eventTimestamp;
    }

    /**
     * Adds a packet entry to the event.
     *
     * @param packetType    the packet type
     * @param malformed     whether the packet is malformed
     * @param criticalType  the critical type, or null
     * @param timestamp     timestamp in milliseconds
     */
    public void addEntry(String packetType, boolean malformed, String criticalType, long timestamp) {
        Entry entry = new Entry(packetType, malformed, criticalType != null, criticalType);
        reading.addEntry(entry);
    }

    /**
     * Adds a packet entry with just the type.
     *
     * @param packetType the packet type
     */
    public void addEntry(String packetType) {
        addEntry(packetType, false, null, System.currentTimeMillis());
    }

    /**
     * Gets the total packet count.
     *
     * @return packet count
     */
    public int getPacketCount() {
        return entries.size();
    }

    /**
     * Gets the entries list.
     *
     * @return list of entries
     */
    public List<Entry> getEntries() {
        return reading.getEntries();
    }
}