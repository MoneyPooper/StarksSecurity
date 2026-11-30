package com.starkssecurity.core.network;

/**
 * CombatReading - Data container for player combat readings.
 * Holds attack data, frequency, and patterns for detection.
 */
public class CombatReading {

    private final java.util.List<CombatReading.AttackEntry> attackEntries;
    private final int attackCount;
    private final long lastAttackTime;
    private final double totalDamageDealt;
    private final java.util.HashSet<String> attackTypes;
    private final long timestamp;

    /**
     * AttackEntry - A single attack entry.
     */
    public static class AttackEntry {
        private final String attackType;
        private final double damage;
        private final UUID targetUuid;
        private final long timestamp;

        public AttackEntry(String attackType, double damage, UUID targetUuid, long timestamp) {
            this.attackType = attackType;
            this.damage = damage;
            this.targetUuid = targetUuid;
            this.timestamp = timestamp;
        }

        public String getAttackType() { return attackType; }
        public double getDamage() { return damage; }
        public UUID getTargetUuid() { return targetUuid; }
        public long getTimestamp() { return timestamp; }

        /**
         * Check if this was a headshot (high damage to head area).
         * Simple heuristic: damage > 5.0 could indicate a headshot.
         */
        public boolean isPotentialHeadshot() {
            return damage >= 5.0;
        }
    }

    /**
     * Constructor - Create a new CombatReading.
     */
    public CombatReading(long timestamp) {
        this.attackEntries = new java.util.ArrayList<>();
        this.attackCount = 0;
        this.lastAttackTime = 0;
        this.totalDamageDealt = 0;
        this.attackTypes = new java.util.HashSet<>();
        this.timestamp = timestamp;
    }

    /**
     * Add a new attack entry.
     * Maintains bounded history.
     *
     * @param attackType type of attack (e.g., "melee", "ranged", "critical")
     * @param damage     damage dealt
     * @param targetUuid UUID of the target (or null if none)
     */
    public void addAttack(String attackType, double damage, UUID targetUuid) {
        AttackEntry entry = new AttackEntry(attackType, damage, targetUuid, System.currentTimeMillis());
        attackEntries.add(entry);

        // Maintain bounded history - keep last 100 entries
        if (attackEntries.size() > 100) {
            attackEntries.remove(0);
        }

        // Update tracking values
        attackCount++;
        totalDamageDealt += damage;
        attackTypes.add(attackType);
    }

    /**
     * Get the attack count.
     *
     * @return number of attacks
     */
    public int getAttackCount() {
        return attackCount;
    }

    /**
     * Get the last attack time in milliseconds.
     *
     * @return last attack time
     */
    public long getLastAttackTime() {
        if (!attackEntries.isEmpty()) {
            return attackEntries.get(attackEntries.size() - 1).getTimestamp();
        }
        return lastAttackTime;
    }

    /**
     * Get total damage dealt.
     *
     * @return total damage
     */
    public double getTotalDamageDealt() {
        return totalDamageDealt;
    }

    /**
     * Get the attack type count for a specific type.
     *
     * @param type the attack type to count
     * @return count of this attack type
     */
    public int getAttackTypeCount(String type) {
        int count = 0;
        for (AttackEntry entry : attackEntries) {
            if (entry.getAttackType().equals(type)) {
                count++;
            }
        }
        return count;
    }

    /**
     * Get all unique attack types.
     *
     * @return unmodifiable set of attack types
     */
    public java.util.Set<String> getAttackTypes() {
        return java.util.Collections.unmodifiableSet(attackTypes);
    }

    /**
     * Get the most recent attack entry.
     *
     * @return AttackEntry or null if none
     */
    public AttackEntry getMostRecentAttack() {
        if (attackEntries.isEmpty()) return null;
        return attackEntries.get(attackEntries.size() - 1);
    }

    /**
     * Get the average damage per attack.
     *
     * @return average damage (0 if no attacks)
     */
    public double getAverageDamage() {
        if (attackCount == 0) return 0.0;
        return totalDamageDealt / attackCount;
    }

    /**
     * Check if there have been attacks within a time window.
     *
     * @param windowMs the time window in milliseconds
     * @return true if attacks occurred within the window
     */
    public boolean hasAttacksInWindow(long windowMs) {
        if (attackEntries.isEmpty()) return false;
        long first = attackEntries.get(0).getTimestamp();
        long last = attackEntries.get(attackEntries.size() - 1).getTimestamp();
        return (last - first) <= windowMs;
    }

    /**
     * Get the time between most recent attacks.
     *
     * @return time in milliseconds between recent attacks, or 0 if only one or none
     */
    public long getTimeSinceLastAttack() {
        if (attackEntries.size() < 2) return 0;
        long last = attackEntries.get(attackEntries.size() - 1).getTimestamp();
        long secondLast = attackEntries.get(attackEntries.size() - 2).getTimestamp();
        return last - secondLast;
    }

    /**
     * Build a human-readable summary.
     *
     * @return summary string
     */
    public String buildSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("§7Combat Reading: §f").append(attackCount)
          .append(" attacks, §7total damage: §f").append(String.format("%.1f", totalDamageDealt))
          .append(" §7avg/attack: §f").append(String.format("%.2f", getAverageDamage()))
          .append(" §7types: §f").append(attackTypes.size());
        return sb.toString();
    }
}