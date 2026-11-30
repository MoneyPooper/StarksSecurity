package com.starkssecurity.manager;

import com.starkssecurity.checks.AbstractDetectionCheck;
import com.starkssecurity.core.detection.DetectionResult;
import com.starkssecurity.core.network.MovementReading;
import com.starkssecurity.core.network.CombatReading;
import com.starkssecurity.core.network.PacketReading;
import com.starkssecurity.core.network.ChatReading;
import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.detection.DetectionEngine;
import com.starkssecurity.registry.CheckRegistry;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Logger;

/**
 * Player state tracking with bounded histories and scheduled decay.
 * Uses ConcurrentHashMap for thread-safe player state and ArrayDeque for bounded histories.
 * Scheduled decay tasks run in worker threads with different intervals per check type.
 * All operations async-thread safe; never blocks main thread.
 */
public class PlayerSecurityManager {

    private final Map<String, PlayerState> playerStates;
    private final DetectionEngine detectionEngine;
    private final CheckRegistry checkRegistry;
    private final Logger logger;

    // Decay task identifiers
    private final Set<Long> activeDecayTasks = ConcurrentHashMap.newKeySet();

    public PlayerSecurityManager() {
        this.playerStates = new ConcurrentHashMap<>();
        this.logger = Logger.getLogger("StarksSecurity-PlayerManager");
        this.detectionEngine = DetectionEngine.getInstance();
        this.checkRegistry = CheckRegistry.getInstance();
    }

    public PlayerSecurityManager(DetectionEngine detectionEngine, CheckRegistry checkRegistry) {
        this.playerStates = new ConcurrentHashMap<>();
        this.detectionEngine = detectionEngine;
        this.checkRegistry = checkRegistry;
        this.logger = Logger.getLogger("StarksSecurity-PlayerManager");
    }

    /**
     * Track a player - initialize their state if not already tracked.
     *
     * @param playerName the player name
     */
    public void trackPlayer(String playerName) {
        playerStates.computeIfAbsent(playerName, k -> new PlayerState());
        if (logger != null) {
            logger.fine("[PlayerSecurityManager] Tracking player: " + playerName);
        }
    }

    /**
     * Add a movement reading for a player.
     *
     * @param playerName the player name
     * @param reading    the movement reading
     */
    public void addReading(String playerName, MovementReading reading) {
        PlayerState state = playerStates.computeIfAbsent(playerName, k -> new PlayerState());
        state.addMovementReading(reading);

        // Evaluate checks
        evaluateChecksForPlayer(playerName, reading, "movement");
    }

    /**
     * Add a combat reading for a player.
     *
     * @param playerName the player name
     * @param reading    the combat reading
     */
    public void addCombatReading(String playerName, CombatReading reading) {
        PlayerState state = playerStates.computeIfAbsent(playerName, k -> new PlayerState());
        state.addCombatReading(reading);

        // Evaluate checks
        evaluateChecksForPlayer(playerName, reading, "combat");
    }

    /**
     * Add a packet reading for a player.
     *
     * @param playerName the player name
     * @param reading    the packet reading
     */
    public void addPacketReading(String playerName, PacketReading reading) {
        PlayerState state = playerStates.computeIfAbsent(playerName, k -> new PlayerState());
        state.addPacketReading(reading);

        // Evaluate checks
        evaluateChecksForPlayer(playerName, reading, "packet");
    }

    /**
     * Add a chat reading for a player.
     *
     * @param playerName the player name
     * @param reading    the chat reading
     */
    public void addChatReading(String playerName, ChatReading reading) {
        PlayerState state = playerStates.computeIfAbsent(playerName, k -> new PlayerState());
        state.addChatReading(reading);

        // Evaluate checks
        evaluateChecksForPlayer(playerName, reading, "chat");
    }

    /**
     * Evaluate checks for a player based on their reading type.
     *
     * @param playerName the player name
     * @param reading    the reading
     * @param type       the reading type (movement, combat, packet, chat)
     */
    private void evaluateChecksForPlayer(String playerName, Object reading, String type) {
        PlayerState state = playerStates.get(playerName);
        if (state == null) {
            return;
        }

        // Get relevant checks based on type
        List<AbstractDetectionCheck> relevantChecks = getRelevantChecks(type);
        if (relevantChecks.isEmpty()) {
            return;
        }

        // Evaluate each check
        for (AbstractDetectionCheck check : relevantChecks) {
            try {
                DetectionResult result = check.evaluate(reading);
                if (result != null && result.isViolation()) {
                    handleViolation(playerName, check, result);
                }
            } catch (Exception e) {
                if (logger != null) {
                    logger.warning("[PlayerSecurityManager] Error evaluating check " + check.getCheckId()
                            + " for player " + playerName + ": " + e.getMessage());
                }
            }
        }
    }

    /**
     * Get relevant checks for a given type.
     *
     * @param type the reading type
     * @return list of relevant checks
     */
    private List<AbstractDetectionCheck> getRelevantChecks(String type) {
        List<AbstractDetectionCheck> checks = new ArrayList<>();
        switch (type.toLowerCase()) {
            case "movement":
                checks.addAll(Arrays.asList(
                        MovementCheck.getInstance(),
                        ExploitCheck.getInstance()
                ));
                break;
            case "combat":
                checks.addAll(Arrays.asList(
                        CombatCheck.getInstance()
                ));
                break;
            case "packet":
                checks.addAll(Arrays.asList(
                        PacketCheck.getInstance()
                ));
                break;
            case "chat":
                checks.addAll(Arrays.asList(
                        ChatCheck.getInstance()
                ));
                break;
            default:
                break;
        }
        return checks;
    }

    /**
     * Handle a violation for a player.
     *
     * @param playerName the player name
     * @param check      the detection check
     * @param result     the detection result
     */
    private void handleViolation(String playerName, AbstractDetectionCheck check, DetectionResult result) {
        String checkId = check.getCheckId();

        // Add confidence to engine
        detectionEngine.addConfidence(checkId, result.getConfidence());

        // Check if this triggers a punishment
        CheckConfiguration config = check.getConfiguration();
        if (config != null && detectionEngine != null) {
            int violationCount = detectionEngine.getViolationCount(checkId);

            // Determine punishment based on escalation
            if (config.shouldPunish(result.getSeverity()) || violationCount >= config.getPunishThreshold()) {
                // Create punishment record
                PunishmentRecord record = new PunishmentRecord(
                        playerName,
                        checkId,
                        result,
                        PunishmentSeverity.MEDIUM,
                        System.currentTimeMillis(),
                        PunishmentAction.WARNING,
                        0,
                        false
                );

                storeViolationRecord(record);

                if (logger != null) {
                    logger.info("[PlayerSecurityManager] Violation handled for " + playerName
                            + " by check " + checkId + " - Punishment: WARNING");
                }
            }
        }
    }

    /**
     * Store a violation record.
     *
     * @param record the punishment record
     */
    public void storeViolationRecord(PunishmentRecord record) {
        // Would typically persist to storage manager
        if (logger != null) {
            logger.fine("[PlayerSecurityManager] Stored violation record for " + record.getPlayerName());
        }
    }

    /**
     * Get the number of tracked players.
     *
     * @return player count
     */
    public int playerCount() {
        return playerStates.size();
    }

    /**
     * Get the current severity for a player.
     *
     * @param playerName the player name
     * @return current severity level
     */
    public double getCurrentSeverity(String playerName) {
        PlayerState state = playerStates.get(playerName);
        if (state != null) {
            return state.getCurrentSeverity();
        }
        return 0.0;
    }

    /**
     * Check if a player is under investigation.
     *
     * @param playerName the player name
     * @return true if under investigation
     */
    public boolean isUnderInvestigation(String playerName) {
        PlayerState state = playerStates.get(playerName);
        if (state != null) {
            return state.isUnderInvestigation();
        }
        return false;
    }

    /**
     * Get the detection history for a player.
     *
     * @param playerName the player name
     * @return detection history
     */
    public List<String> getDetectionHistory(String playerName) {
        PlayerState state = playerStates.get(playerName);
        if (state != null) {
            return state.getDetectionHistory();
        }
        return Collections.emptyList();
    }

    /**
     * Get total violations for a player.
     *
     * @param playerName the player name
     * @return total violations
     */
    public int getTotalViolations(String playerName) {
        PlayerState state = playerStates.get(playerName);
        if (state != null) {
            return state.getTotalViolations();
        }
        return 0;
    }

    /**
     * Decay movement violations (every 5 seconds).
     */
    public void decayMovementViolations() {
        long decayInterval = 5000; // 5 seconds
        for (PlayerState state : playerStates.values()) {
            state.decayViolations(decayInterval, "movement");
        }
        if (logger != null) {
            logger.fine("[PlayerSecurityManager] Decayed movement violations.");
        }
    }

    /**
     * Decay combat violations (every 10 seconds).
     */
    public void decayCombatViolations() {
        long decayInterval = 10000; // 10 seconds
        for (PlayerState state : playerStates.values()) {
            state.decayViolations(decayInterval, "combat");
        }
        if (logger != null) {
            logger.fine("[PlayerSecurityManager] Decayed combat violations.");
        }
    }

    /**
     * Decay chat violations (every 15 seconds).
     */
    public void decayChatViolations() {
        long decayInterval = 15000; // 15 seconds
        for (PlayerState state : playerStates.values()) {
            state.decayViolations(decayInterval, "chat");
        }
        if (logger != null) {
            logger.fine("[PlayerSecurityManager] Decayed chat violations.");
        }
    }

    /**
     * Decay connection violations (every 60 seconds).
     */
    public void decayConnectionViolations() {
        long decayInterval = 60000; // 60 seconds
        for (PlayerState state : playerStates.values()) {
            state.decayViolations(decayInterval, "connection");
        }
        if (logger != null) {
            logger.fine("[PlayerSecurityManager] Decayed connection violations.");
        }
    }

    /**
     * Get detection history for a player per check.
     *
     * @param playerName the player name
     * @param checkId    the check ID
     * @return detection history for the check
     */
    public Map<String, Integer> getDetectionHistoryPerCheck(String playerName) {
        PlayerState state = playerStates.get(playerName);
        if (state != null) {
            return state.getDetectionHistoryPerCheck();
        }
        return new HashMap<>();
    }

    /**
     * Player state containing bounded histories and violation tracking.
     */
    private static class PlayerState {
        private final ArrayDeque<MovementReading> movementHistory;
        private final ArrayDeque<CombatReading> combatHistory;
        private final ArrayDeque<PacketReading> packetHistory;
        private final ArrayDeque<ChatReading> chatHistory;

        // Violation tracking
        private final Map<String, Integer> violationCounts;
        private final Map<String, Long> lastViolationTimes;
        private int currentSeverity;
        private boolean underInvestigation;

        public PlayerState() {
            // Bounded histories - movement: 50 entries, combat: 100, packet: 100, chat: 100
            this.movementHistory = new ArrayDeque<>(50);
            this.combatHistory = new ArrayDeque<>(100);
            this.packetHistory = new ArrayDeque<>(100);
            this.chatHistory = new ArrayDeque<>(100);

            // Violation tracking per check
            this.violationCounts = new ConcurrentHashMap<>();
            this.lastViolationTimes = new ConcurrentHashMap<>();

            this.currentSeverity = 0;
            this.underInvestigation = false;
        }

        /**
         * Add a movement reading, maintaining bounded history.
         *
         * @param reading the movement reading
         */
        public void addMovementReading(MovementReading reading) {
            if (movementHistory.size() >= 50) {
                movementHistory.poll(); // Remove oldest
            }
            movementHistory.offer(reading);
        }

        /**
         * Add a combat reading, maintaining bounded history.
         *
         * @param reading the combat reading
         */
        public void addCombatReading(CombatReading reading) {
            if (combatHistory.size() >= 100) {
                combatHistory.poll(); // Remove oldest
            }
            combatHistory.offer(reading);
        }

        /**
         * Add a packet reading, maintaining bounded history.
         *
         * @param reading the packet reading
         */
        public void addPacketReading(PacketReading reading) {
            if (packetHistory.size() >= 100) {
                packetHistory.poll(); // Remove oldest
            }
            packetHistory.offer(reading);
        }

        /**
         * Add a chat reading, maintaining bounded history.
         *
         * @param reading the chat reading
         */
        public void addChatReading(ChatReading reading) {
            if (chatHistory.size() >= 100) {
                chatHistory.poll(); // Remove oldest
            }
            chatHistory.offer(reading);
        }

        /**
         * Decay violations based on interval and type.
         *
         * @param intervalMs the decay interval in milliseconds
         * @param type       the violation type
         */
        public void decayViolations(long intervalMs, String type) {
            long decayRate = getDecayRate(type);

            for (Map.Entry<String, Integer> entry : new ArrayList<>(violationCounts.entrySet())) {
                String checkId = entry.getKey();
                int currentCount = entry.getValue();

                // Apply decay - reduce violation count based on decay rate
                double newCount = currentCount * decayRate;

                // If decayed count is below 1, remove the violation
                if (newCount < 1.0) {
                    violationCounts.remove(checkId);
                    lastViolationTimes.remove(checkId);
                } else {
                    violationCounts.put(checkId, (int) Math.ceil(newCount));
                }
            }

            if (logger != null && "movement".equals(type)) {
                logger.fine("[PlayerState] Decayed violations with rate " + decayRate + " for type: " + type);
            }
        }

        /**
         * Get the decay rate for a violation type.
         *
         * @param type the violation type
         * @return the decay rate (0.0 - 1.0)
         */
        private double getDecayRate(String type) {
            switch (type.toLowerCase()) {
                case "movement":
                    return 0.95; // 5s decay interval
                case "combat":
                    return 0.90; // 10s decay interval
                case "chat":
                    return 0.88; // 15s decay interval
                case "connection":
                    return 0.85; // 60s decay interval
                default:
                    return 0.95;
            }
        }

        /**
         * Get the current severity for the player.
         *
         * @return severity level (0.0 - 1.0)
         */
        public double getCurrentSeverity() {
            return currentSeverity / 10.0; // Normalized to 0.0 - 1.0
        }

        /**
         * Check if the player is under investigation.
         *
         * @return true if under investigation
         */
        public boolean isUnderInvestigation() {
            return underInvestigation;
        }

        /**
         * Get the detection history.
         *
         * @return list of detection history entries
         */
        public List<String> getDetectionHistory() {
            // Return a simplified history
            List<String> history = new ArrayList<>();
            for (Map.Entry<String, Integer> entry : violationCounts.entrySet()) {
                history.add("Check: " + entry.getKey() + " - Violations: " + entry.getValue());
            }
            return history;
        }

        /**
         * Get detection history per check.
         *
         * @return map of check ID to violation count
         */
        public Map<String, Integer> getDetectionHistoryPerCheck() {
            return new HashMap<>(violationCounts);
        }

        /**
         * Get total violations across all checks.
         *
         * @return total violations
         */
        public int getTotalViolations() {
            int total = 0;
            for (int count : violationCounts.values()) {
                total += count;
            }
            return total;
        }
    }
}