package com.starkssecurity.core.network;

/**
 * Chat event class containing chat reading data.
 * Used for chat-related detection events.
 */
public class ChatEvent {

    /**
     * Chat reading inner class containing message and message type data.
     */
    public static class ChatReading {
        private final List<Entry> entries;
        private final long timestamp;

        /**
         * Entry inner class representing a single chat message entry.
         */
        public static class Entry {
            private final String message;
            private final String messageType;
            private final long timestamp;

            public Entry(String message, String messageType, long timestamp) {
                this.message = message;
                this.messageType = messageType;
                this.timestamp = timestamp;
            }

            public String getMessage() { return message; }
            public String getMessageType() { return messageType; }
            public long getTimestamp() { return timestamp; }

            /**
             * Check if this entry has a specific message type.
             *
             * @param type the message type to check
             * @return true if the entry has this message type
             */
            public boolean hasMessageType(String type) {
                return messageType != null && messageType.equalsIgnoreCase(type);
            }
        }

        public ChatReading() {
            this.entries = new ArrayList<>();
            this.timestamp = System.currentTimeMillis();
        }

        public ChatReading(List<Entry> entries) {
            this.entries = entries != null ? entries : new ArrayList<>();
            this.timestamp = System.currentTimeMillis();
        }

        public void addMessage(Entry entry) {
            entries.add(entry);
        }

        public void addMessage(String message, String messageType) {
            entries.add(new Entry(message, messageType, System.currentTimeMillis()));
        }

        public List<Entry> getEntries() {
            return new ArrayList<>(entries);
        }

        public int getEntryCount() {
            return entries.size();
        }

        public Entry getMostRecentEntry() {
            return entries.isEmpty() ? null : entries.get(entries.size() - 1);
        }

        public String getMostRecentMessage() {
            Entry last = getMostRecentEntry();
            return last != null ? last.getMessage() : null;
        }

        public List<String> getMessageTypes() {
            return entries.stream()
                    .map(Entry::getMessageType)
                    .filter(Objects::nonNull)
                    .distinct()
                    .collect(Collectors.toList());
        }

        public int getMessageTypeCount(String type) {
            return (int) entries.stream()
                    .filter(e -> e.hasMessageType(type))
                    .count();
        }

        public double getAverageMessageLength() {
            if (entries.isEmpty()) return 0.0;
            double totalLength = entries.stream()
                    .mapToInt(e -> e.getMessage().length())
                    .sum();
            return totalLength / entries.size();
        }

        public long getTimestamp() {
            return timestamp;
        }
    }

    private final ChatReading reading;
    private final long eventTimestamp;

    public ChatEvent() {
        this.reading = new ChatReading();
        this.eventTimestamp = System.currentTimeMillis();
    }

    public ChatEvent(ChatReading reading) {
        this.reading = reading;
        this.eventTimestamp = System.currentTimeMillis();
    }

    public ChatReading getReading() {
        return reading;
    }

    public long getEventTimestamp() {
        return eventTimestamp;
    }

    /**
     * Adds a message/messageType/entry record to the event.
     *
     * @param message      the chat message
     * @param messageType  the message type (e.g., "normal", "command", "spam")
     * @param timestamp    timestamp in milliseconds
     */
    public void addMessage(String message, String messageType, long timestamp) {
        reading.addMessage(message, messageType, timestamp);
    }

    /**
     * Adds a message with automatic timestamp.
     *
     * @param message the chat message
     * @param messageType the message type
     */
    public void addMessage(String message, String messageType) {
        reading.addMessage(message, messageType);
    }

    /**
     * Gets the total number of messages.
     *
     * @return message count
     */
    public int getMessageCount() {
        return reading.getEntryCount();
    }

    /**
     * Gets all messages.
     *
     * @return list of messages
     */
    public List<String> getMessages() {
        return reading.getEntries().stream()
                .map(Entry::getMessage)
                .collect(Collectors.toList());
    }
}