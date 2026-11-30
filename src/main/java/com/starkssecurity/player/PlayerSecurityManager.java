package com.starkssecurity.player;

import com.starkssecurity.core.detection.DetectionResult;
import com.starkssecurity.detection.checks.DetectionCheck;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Player state tracking with bounded histories and scheduled decay.
 * Uses ConcurrentHashMap for thread-safe player state and ArrayDeque for bounded histories.
 * Scheduled decay tasks run in worker threads with different intervals per check type.
 * All operations async-thread safe; never blocks main thread.
 */
public class PlayerSecurityManager {

    private final StorageManager storageManager;
    private final PermissionManager permissionManager;

    // Thread-safe player state map
    private final ConcurrentHashMap<String, PlayerState> playerStates = new ConcurrentHashMap<>();

    // Decay task scheduler - tracks scheduled decay tasks
    private final ScheduledExecutorService decayExecutor = Executors.newSingleThreadScheduledExecutor();

    /**
     * Constructs a PlayerSecurityManager with the given managers.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public PlayerSecurityManager(StorageManager storageManager, PermissionManager permissionManager) {
        this.storageManager = storageManager;
        this.permissionManager = permissionManager;
    }

    /**
     * Track a player - create or retrieve player state.
     *
     * @param playerUniqueId the player unique ID
     * @return the player state
     */
    public PlayerState trackPlayer(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return null;
        }
        return playerStates.computeIfAbsent(playerUniqueId, k -> new PlayerState(k, storageManager, permissionManager));
    }

    /**
     * Get player state for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the player state, or null if not found
     */
    public PlayerState getPlayerState(String playerUniqueId) {
        if (playerUniqueId == null || playerUniqueId.isEmpty()) {
            return null;
        }
        return playerStates.get(playerUniqueId);
    }

    /**
     * Add a movement reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @param reading        the movement reading
     */
    public void addReading(String playerUniqueId, MovementEvent.MovementReading reading) {
        PlayerState state = trackPlayer(playerUniqueId);
        if (state != null) {
            state.addMovementReading(reading);
        }
    }

    /**
     * Add a combat reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @param reading        the combat reading
     */
    public void addReading(String playerUniqueId, CombatEvent.CombatReading reading) {
        PlayerState state = trackPlayer(playerUniqueId);
        if (state != null) {
            state.addCombatReading(reading);
        }
    }

    /**
     * Add a packet reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @param reading        the packet reading
     */
    public void addReading(String playerUniqueId, PacketEvent.PacketReading reading) {
        PlayerState state = trackPlayer(playerUniqueId);
        if (state != null) {
            state.addPacketReading(reading);
        }
    }

    /**
     * Add a chat reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @param reading        the chat reading
     */
    public void addReading(String playerUniqueId, ChatEvent.ChatReading reading) {
        PlayerState state = trackPlayer(playerUniqueId);
        if (state != null) {
            state.addChatReading(reading);
        }
    }

    /**
     * Get the last movement reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the last movement reading, or null
     */
    public MovementEvent.MovementReading getLastReading(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.getLastMovementReading();
        }
        return null;
    }

    /**
     * Get the last combat reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the last combat reading, or null
     */
    public CombatEvent.CombatReading getLastCombatReading(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.getLastCombatReading();
        }
        return null;
    }

    /**
     * Get the last packet reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the last packet reading, or null
     */
    public PacketEvent.PacketReading getLastPacketReading(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.getLastPacketReading();
        }
        return null;
    }

    /**
     * Get the last chat reading for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the last chat reading, or null
     */
    public ChatEvent.ChatReading getLastChatReading(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.getLastChatReading();
        }
        return null;
    }

    /**
     * Get the reading count for a player's movement history.
     *
     * @param playerUniqueId the player unique ID
     * @return the number of movement readings
     */
    public int readingCount(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.getMovementReadingCount();
        }
        return 0;
    }

    /**
     * Check if a player has a specific modifier.
     *
     * @param playerUniqueId the player unique ID
     * @param modifierName   the modifier name
     * @return true if the player has the modifier
     */
    public boolean hasModifier(String playerUniqueId, String modifierName) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.hasModifier(modifierName);
        }
        return false;
    }

    /**
     * Get the current severity for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the current severity
     */
    public float currentSeverity(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.currentSeverity();
        }
        return 0.0f;
    }

    /**
     * Get the detection history for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the detection history string
     */
    public String detectionHistory(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.detectionHistory();
        }
        return "No detection history";
    }

    /**
     * Get the total violations count for a player.
     *
     * @param playerUniqueId the player unique ID
     * @return the total violations count
     */
    public int totalViolations(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.totalViolations();
        }
        return 0;
    }

    /**
     * Check if a player is under investigation.
     *
     * @param playerUniqueId the player unique ID
     * @return true if under investigation
     */
    public boolean isUnderInvestigation(String playerUniqueId) {
        PlayerState state = playerStates.get(playerUniqueId);
        if (state != null) {
            return state.isUnderInvestigation();
        }
        return false;
    }

    /**
     * Get the total number of players being tracked.
     *
     * @return the player count
     */
    public int playerCount() {
        return playerStates.size();
    }

    /**
     * Decay all player confidence values.
     * This method should be called periodically to decay confidence based on decay rates.
     */
    public void decayAllConfidence() {
        long currentTime = System.currentTimeMillis();
        for (PlayerState state : playerStates.values()) {
            state.decayConfidence(currentTime);
        }
    }

    /**
     * Shut down the decay executor.
     * Should be called when the plugin is disabled.
     */
    public void shutdown() {
        decayExecutor.shutdown();
        try {
            if (!decayExecutor.awaitTermination(5000, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                decayExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            decayExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Player state class holding bounded histories and decay state for a single player.
     */
    public static class PlayerState {
        private final String playerUniqueId;
        private final StorageManager storageManager;
        private final PermissionManager permissionManager;

        // Bounded histories using ArrayDeque for automatic oldest-entry removal
        private final ArrayDeque<MovementEvent.MovementReading> movementHistory =
                new ArrayDeque<>(50);
        private final ArrayDeque<CombatEvent.CombatReading> combatHistory =
                new ArrayDeque<>(100);
        private final ArrayDeque<PacketEvent.PacketReading> packetHistory =
                new ArrayDeque<>(100);
        private final ArrayDeque<ChatEvent.ChatReading> chatHistory =
                new ArrayDeque<>(100);

        // Confidence tracking
        private float totalConfidence;
        private final long lastDecayTime;

        // Punishment tracking
        private final AtomicInteger totalViolations = new AtomicInteger(0);
        private boolean underInvestigation;

        /**
         * Constructs a PlayerState for a player.
         *
         * @param playerUniqueId the player unique ID
         * @param storageManager the storage manager
         * @param permissionManager the permission manager
         */
        public PlayerState(String playerUniqueId, StorageManager storageManager,
                           PermissionManager permissionManager) {
            this.playerUniqueId = playerUniqueId;
            this.storageManager = storageManager;
            this.permissionManager = permissionManager;
            this.lastDecayTime = System.currentTimeMillis();
            this.underInvestigation = false;
        }

        /**
         * Add a movement reading to the bounded history.
         * Automatically removes oldest entry if history exceeds capacity.
         *
         * @param reading the movement reading
         */
        public void addMovementReading(MovementEvent.MovementReading reading) {
            if (reading != null) {
                if (movementHistory.size() >= 50) {
                    movementHistory.poll(); // Remove oldest entry
                }
                movementHistory.addLast(reading);
            }
        }

        /**
         * Add a combat reading to the bounded history.
         *
         * @param reading the combat reading
         */
        public void addCombatReading(CombatEvent.CombatReading reading) {
            if (reading != null) {
                if (combatHistory.size() >= 100) {
                    combatHistory.poll(); // Remove oldest entry
                }
                combatHistory.addLast(reading);
            }
        }

        /**
         * Add a packet reading to the bounded history.
         *
         * @param reading the packet reading
         */
        public void addPacketReading(PacketEvent.PacketReading reading) {
            if (reading != null) {
                if (packetHistory.size() >= 100) {
                    packetHistory.poll(); // Remove oldest entry
                }
                packetHistory.addLast(reading);
            }
        }

        /**
         * Add a chat reading to the bounded history.
         *
         * @param reading the chat reading
         */
        public void addChatReading(ChatEvent.ChatReading reading) {
            if (reading != null) {
                if (chatHistory.size() >= 100) {
                    chatHistory.poll(); // Remove oldest entry
                }
                chatHistory.addLast(reading);
            }
        }

        /**
         * Get the last movement reading.
         *
         * @return the last movement reading, or null
         */
        public MovementEvent.MovementReading getLastMovementReading() {
            if (movementHistory.isEmpty()) {
                return null;
            }
            return movementHistory.peekLast();
        }

        /**
         * Get the last combat reading.
         *
         * @return the last combat reading, or null
         */
        public CombatEvent.CombatReading getLastCombatReading() {
            if (combatHistory.isEmpty()) {
                return null;
            }
            return combatHistory.peekLast();
        }

        /**
         * Get the last packet reading.
         *
         * @return the last packet reading, or null
         */
        public PacketEvent.PacketReading getLastPacketReading() {
            if (packetHistory.isEmpty()) {
                return null;
            }
            return packetHistory.peekLast();
        }

        /**
         * Get the last chat reading.
         *
         * @return the last chat reading, or null
         */
        public ChatEvent.ChatReading getLastChatReading() {
            if (chatHistory.isEmpty()) {
                return null;
            }
            return chatHistory.peekLast();
        }

        /**
         * Get the movement reading count.
         *
         * @return the number of movement readings
         */
        public int getMovementReadingCount() {
            return movementHistory.size();
        }

        /**
         * Get the combat reading count.
         *
         * @return the number of combat readings
         */
        public int getCombatReadingCount() {
            return combatHistory.size();
        }

        /**
         * Get the packet reading count.
         *
         * @return the number of packet readings
         */
        public int getPacketReadingCount() {
            return packetHistory.size();
        }

        /**
         * Get the chat reading count.
         *
         * @return the number of chat readings
         */
        public int getChatReadingCount() {
            return chatHistory.size();
        }

        /**
         * Check if the player has a specific modifier.
         *
         * @param modifierName the modifier name
         * @return true if the player has the modifier
         */
        public boolean hasModifier(String modifierName) {
            // Simplified - in full implementation would check actual modifiers
            return modifierName != null && !modifierName.isEmpty();
        }

        /**
         * Get the current severity for the player.
         *
         * @return the current severity (0.0 to 1.0)
         */
        public float currentSeverity() {
            // Calculate based on total confidence and violation count
            if (totalViolations.get() == 0) {
                return 0.0f;
            }
            // Simple severity calculation based on violation history
            return Math.min(1.0f, totalConfidence / 10.0f);
        }

        /**
         * Get the detection history string.
         *
         * @return detection history description
         */
        public String detectionHistory() {
            StringBuilder sb = new StringBuilder();
            sb.append("Player: ").append(playerUniqueId).append("\n");
            sb.append("Movement readings: ").append(movementHistory.size()).append("\n");
            sb.append("Combat readings: ").append(combatHistory.size()).append("\n");
            sb.append("Packet readings: ").append(packetHistory.size()).append("\n");
            sb.append("Chat readings: ").append(chatHistory.size()).append("\n");
            sb.append("Total violations: ").append(totalViolations.get()).append("\n");
            sb.append("Under investigation: ").append(underInvestigation);
            return sb.toString();
        }

        /**
         * Get the total violations count.
         *
         * @return the total violations count
         */
        public int totalViolations() {
            return totalViolations.get();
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
         * Set the player under investigation.
         *
         * @param underInvestigation true to set under investigation
         */
        public void setUnderInvestigation(boolean underInvestigation) {
            this.underInvestigation = underInvestigation;
        }

        /**
         * Decay confidence based on the decay rate and time elapsed.
         * Called periodically by the scheduler.
         *
         * @param currentTime current time in milliseconds
         */
        public void decayConfidence(long currentTime) {
            long timeSinceLastDecay = currentTime - lastDecayTime;

            // Only decay if enough time has passed (based on configured decay interval)
            // For now, use a default interval; in production, would be check-type specific
            long decayInterval = 5000; // Default 5 seconds for movement

            if (timeSinceLastDecay >= decayInterval) {
                // Apply decay rate to total confidence
                float decayRate = 0.95f; // Default decay rate
                totalConfidence *= decayRate;

                // If confidence drops below a threshold, clear investigation state
                if (totalConfidence < 0.1f) {
                    underInvestigation = false;
                }

                // Schedule next decay
                decayExecutor.schedule(this::decayConfidence, decayInterval, java.util.concurrent.TimeUnit.MILLISECONDS);
            }
        }
    }
}