package com.starkssecurity.core.network;

/**
 * Combat event class containing combat reading data.
 * Used for combat-related detection events.
 */
public class CombatEvent {

    /**
     * Combat reading inner class containing attack and damage data.
     */
    public static class CombatReading {
        private final List<AttackEntry> entries;
        private final long timestamp;
        private boolean headshotFlag;

        /**
         * AttackEntry inner class representing a single attack record.
         */
        public static class AttackEntry {
            private final double damage;
            private final boolean headshot;
            private final long timestamp;

            public AttackEntry(double damage, boolean headshot, long timestamp) {
                this.damage = damage;
                this.headshot = headshot;
                this.timestamp = timestamp;
            }

            public double getDamage() { return damage; }
            public boolean isHeadshot() { return headshot; }
            public long getTimestamp() { return timestamp; }
        }

        public CombatReading() {
            this.entries = new ArrayList<>();
            this.timestamp = System.currentTimeMillis();
        }

        public CombatReading(List<AttackEntry> entries) {
            this.entries = entries != null ? entries : new ArrayList<>();
            this.timestamp = System.currentTimeMillis();
        }

        public void addAttack(AttackEntry entry) {
            entries.add(entry);
            if (headshot && entry.isHeadshot()) {
                // Track headshots
            }
        }

        public void setHeadshotFlag(boolean flag) {
            this.headshotFlag = flag;
        }

        public boolean hasHeadshotFlag() {
            return headshotFlag || !entries.isEmpty();
        }

        public List<AttackEntry> getEntries() {
            return new ArrayList<>(entries);
        }

        public int getEntryCount() {
            return entries.size();
        }

        public AttackEntry getMostRecentAttack() {
            return entries.isEmpty() ? null : entries.get(entries.size() - 1);
        }

        public int getAttackCount() {
            return entries.size();
        }

        public double getAverageDamage() {
            if (entries.isEmpty()) return 0.0;
            double total = entries.stream().mapToDouble(AttackEntry::getDamage).sum();
            return total / entries.size();
        }

        public long getTimestamp() {
            return timestamp;
        }
    }

    private final CombatReading reading;
    private final long eventTimestamp;

    public CombatEvent() {
        this.reading = new CombatReading();
        this.eventTimestamp = System.currentTimeMillis();
    }

    public CombatEvent(CombatReading reading) {
        this.reading = reading;
        this.eventTimestamp = System.currentTimeMillis();
    }

    public CombatReading getReading() {
        return reading;
    }

    public long getEventTimestamp() {
        return eventTimestamp;
    }

    /**
     * Adds a damage/headshot attack record to the event.
     *
     * @param damage     the damage amount
     * @param headshot   whether it was a headshot
     * @param timestamp  timestamp in milliseconds
     */
    public void addAttack(double damage, boolean headshot, long timestamp) {
        AttackEntry entry = new AttackEntry(damage, headshot, timestamp);
        reading.addAttack(entry);
    }

    /**
     * Adds a headshot flag to the event.
     *
     * @param flag the headshot flag
     */
    public void setHeadshotFlag(boolean flag) {
        reading.setHeadshotFlag(flag);
    }

    /**
     * Gets the total number of attacks.
     *
     * @return total attacks
     */
    public int getTotalAttacks() {
        return reading.getAttackCount();
    }

    /**
     * Gets the total number of critical hits.
     *
     * @return total critical hits (based on headshot flag logic)
     */
    public int getCriticalHits() {
        // Simplified: count attacks where headshot flag was set
        int count = 0;
        for (AttackEntry entry : reading.getEntries()) {
            if (entry.isHeadshot()) {
                count++;
            }
        }
        return count;
    }

    /**
     * Gets the number of unique targets hit.
     *
     * @return targets hit
     */
    public int getTargetsHit() {
        // In a real implementation, this would track unique targets
        // For now, return attack count as placeholder
        return getTotalAttacks();
    }
}