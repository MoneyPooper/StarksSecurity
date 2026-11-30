package com.starkssecurity.core.network;

/**
 * ChatReading - Data container for chat readings.
 * Holds message data, type, length, and suspicious link flags for detection.
 */
public class ChatReading {

    private final java.util.List<ChatReading.Entry> messageEntries;
    private final int messageCount;
    private final java.util.HashSet<String> messageTypes;
    private final java.util.HashSet<String> suspiciousTlds;
    private final boolean hasSuspiciousLinks;
    private final long timestamp;

    /**
     * Entry - A single chat message entry.
     */
    public static class Entry {
        private final String message;
        private final String messageType; // "normal", "command", "chat", "action"
        private final int length;
        private final long timestamp;
        private final java.util.HashSet<String> modifiers;

        public Entry(String message, String messageType, int length, long timestamp) {
            this.message = message;
            this.messageType = messageType;
            this.length = length;
            this.timestamp = timestamp;
            this.modifiers = new java.util.HashSet<>();
        }

        public String getMessage() { return message; }
        public String getMessageType() { return messageType; }
        public int getLength() { return length; }
        public long getTimestamp() { return timestamp; }

        /**
         * Check if this is a command message.
         */
        public boolean isCommand() {
            return "command".equals(messageType);
        }

        /**
         * Check if this is a chat message (not command).
         */
        public boolean isChat() {
            return "chat".equals(messageType);
        }

        /**
         * Add a modifier to this entry.
         *
         * @param modifier the modifier (e.g., "caps", "repetitive", "suspicious")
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
    }

    /**
     * Constructor - Create a new ChatReading.
     */
    public ChatReading(long timestamp) {
        this.messageEntries = new java.util.ArrayList<>();
        this.messageCount = 0;
        this.messageTypes = new java.util.HashSet<>();
        this.suspiciousTlds = java.util.Arrays.asList(".tk", ".ml", ".ga", ".gq", ".click",
                ".download", ".racing", ".win").stream().collect(java.util.HashSet::new,
                java.util.HashSet::add, java.util.HashSet::add);
        this.hasSuspiciousLinks = false;
        this.timestamp = timestamp;
    }

    /**
     * Add a new message entry.
     * Maintains bounded history - keep last 100 entries.
     *
     * @param message    the chat message
     * @param type       the message type ("normal", "command", "chat", "action")
     * @param length     the message length in characters
     */
    public void addMessage(String message, String type, int length) {
        Entry entry = new Entry(message, type, length, System.currentTimeMillis());
        messageEntries.add(entry);

        // Maintain 100-entry bound
        if (messageEntries.size() > 100) {
            messageEntries.remove(0);
        }

        // Update tracking
        messageTypes.add(type);
    }

    /**
     * Get the message count.
     *
     * @return number of messages
     */
    public int getMessageCount() {
        return messageCount;
    }

    /**
     * Get the number of entries in history.
     *
     * @return count of entries
     */
    public int getEntryCount() {
        return messageEntries.size();
    }

    /**
     * Check if any message has suspicious links (based on TLD).
     *
     * @return true if suspicious links detected
     */
    public boolean hasSuspiciousLinks() {
        return hasSuspiciousLinks;
    }

    /**
     * Get the count of a specific message type.
     *
     * @param type the message type to count
     * @return count of this type
     */
    public int getMessageTypeCount(String type) {
        int count = 0;
        for (Entry entry : messageEntries) {
            if (entry.getMessageType().equals(type)) {
                count++;
            }
        }
        return count;
    }

    /**
     * Get all unique message types.
     *
     * @return unmodifiable set of message types
     */
    public java.util.Set<String> getMessageTypes() {
        return java.util.Collections.unmodifiableSet(messageTypes);
    }

    /**
     * Get the most recent message entry.
     *
     * @return Entry or null if none
     */
    public Entry getMostRecentEntry() {
        if (messageEntries.isEmpty()) return null;
        return messageEntries.get(messageEntries.size() - 1);
    }

    /**
     * Get the average message length.
     *
     * @return average length in characters
     */
    public double getAverageMessageLength() {
        if (messageEntries.isEmpty()) return 0.0;
        int totalLength = 0;
        for (Entry entry : messageEntries) {
            totalLength += entry.getLength();
        }
        return (double) totalLength / messageEntries.size();
    }

    /**
     * Check if a message contains a suspicious URL based on TLD.
     *
     * @param message the message to check
     * @return true if suspicious URL found
     */
    public boolean containsSuspiciousUrl(String message) {
        if (message == null) return false;
        for (String tld : suspiciousTlds) {
            if (message.contains(tld)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Build a human-readable summary.
     *
     * @return summary string
     */
    public String buildSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("§7Chat Reading: §f").append(messageCount)
          .append(" messages, §7types: §f").append(messageTypes.size())
          .append(", §7avg length: §f").append(String.format("%.1f", getAverageMessageLength()))
          .append(" chars");
        return sb.toString();
    }
}