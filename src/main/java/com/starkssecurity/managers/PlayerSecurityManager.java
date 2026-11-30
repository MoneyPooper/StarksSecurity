package com.starkssecurity.managers;

import com.starkssecurity.checks.AbstractDetectionCheck;
import com.starkssecurity.core.network.MovementEvent;
import com.starkssecurity.core.network.CombatEvent;
import com.starkssecurity.core.network.PacketEvent;
import com.starkssecurity.core.network.ChatEvent;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.SecurityStatusSummary;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.core.permission.PermissionManager;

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

    private static final Logger logger = Logger.getLogger(PlayerSecurityManager.class.getName());

    // Player state mapped by unique ID
    private final ConcurrentHashMap<String, PlayerState> playerStates;

    // Bounded histories per check type
    // Movement: 50 entries, Combat: 100 entries, Packet: 100 entries, Chat: 100 entries
    private final ConcurrentHashMap<String, ArrayDeque<MovementReading>> movementHistories;
    private final ConcurrentHashMap<String, ArrayDeque<CombatReading>> combatHistories;
    private final ConcurrentHashMap<String, ArrayDeque<PacketReading>> packetHistories;
    private final ConcurrentHashMap<String, ArrayDeque<ChatReading>> chatHistories;

    // Scheduled decay tasks
    private final ScheduledExecutorService decayExecutor;

    // Permission manager for exemption checking
    private final PermissionManager permissionManager;

    // Core detection engine reference
    private final DetectionEngine detectionEngine;

    // Configuration
    private final CheckConfiguration movementConfig;
    private final CheckConfiguration combatConfig;
    private final CheckConfiguration packetConfig;
    private final CheckConfiguration chatConfig;

    // Counter for tracking
    private final AtomicLong totalPlayerTrackings;
    private final AtomicLong totalReadingsAdded;

    public PlayerSecurityManager(
            DetectionEngine detectionEngine,
            PermissionManager permissionManager) {
        this.detectionEngine = detectionEngine;
        this.permissionManager = permissionManager;
        this.playerStates = new ConcurrentHashMap<>();
        this.movementHistories = new ConcurrentHashMap<>();
        this.combatHistories = new ConcurrentHashMap<>();
        this.packetHistories = new ConcurrentHashMap<>();
        this.chatHistories = new ConcurrentHashMap<>();
        this.decayExecutor = Executors.newScheduledThreadPool(4, r -> {
            Thread t = new Thread(r, "StarksSecurity-Decay-Thread");
            t.setDaemon(true);
            return t;
        });
        this.totalPlayerTrackings = new AtomicLong(0);
        this.totalReadingsAdded = new AtomicLong(0);

        // Initialize default configurations
        this.movementConfig = new CheckConfiguration();
        movementConfig.setAlertThreshold(0.65);
        movementConfig.setSeverityThreshold(0.50);
        movementConfig.setPunishThreshold(5);
        movementConfig.setViolationDecayRate(0.95);
        movementConfig.setDecayIntervalMs(5000);
        movementConfig.setMaxConfidenceHistory(20);

        this.combatConfig = new CheckConfiguration();
        combatConfig.setAlertThreshold(0.60);
        combatConfig.setSeverityThreshold(0.45);
        combatConfig.setPunishThreshold(3);
        combatConfig.setViolationDecayRate(0.90);
        combatConfig.setDecayIntervalMs(10000);
        combatConfig.setMaxConfidenceHistory(20);

        this.packetConfig = new CheckConfiguration();
        packetConfig.setAlertThreshold(0.70);
        packetConfig.setSeverityThreshold(0.50);
        packetConfig.setPunishThreshold(8);
        packetConfig.setViolationDecayRate(0.92);
        packetConfig.setDecayIntervalMs(5000);
        packetConfig.setMaxConfidenceHistory(20);

        this.chatConfig = new CheckConfiguration();
        chatConfig.setAlertThreshold(0.65);
        chatConfig.setSeverityThreshold(0.50);
        chatConfig.setPunishThreshold(5);
        chatConfig.setViolationDecayRate(0.88);
        chatConfig.setDecayIntervalMs(15000);
        chatConfig.setMaxConfidenceHistory(20);

        // Start scheduled decay tasks
        startDecayTasks();
    }

    /**
     * Starts the scheduled decay tasks for each check type.
     * Movement: 5s, Combat: 10s, Packet: 5s, Chat: 15s, Connection: 60s
     */
    private void startDecayTasks() {
        // Movement decay every 5 seconds
        decayExecutor.scheduleAtFixedRate(this::applyMovementDecay, 5000, 5000, java.util.concurrent.TimeUnit.MILLISECONDS);

        // Combat decay every 10 seconds
        decayExecutor.scheduleAtFixedRate(this::applyCombatDecay, 10000, 10000, java.util.concurrent.TimeUnit.MILLISECONDS);

        // Packet decay every 5 seconds
        decayExecutor.scheduleAtFixedRate(this::applyPacketDecay, 5000, 5000, java.util.concurrent.TimeUnit.MILLISECONDS);

        // Chat decay every 15 seconds
        decayExecutor.scheduleAtFixedRate(this::applyChatDecay, 15000, 15000, java.util.concurrent.TimeUnit.MILLISECONDS);

        // Connection decay every 60 seconds
        decayExecutor.scheduleAtFixedRate(this::applyConnectionDecay, 60000, 60000, java.util.concurrent.TimeUnit.MILLISECONDS);

        logger.info("PlayerSecurityManager decay tasks started");
    }

    /**
     * Tracks a player by their unique ID.
     *
     * @param playerUniqueId the player's unique ID
     */
    public void trackPlayer(String playerUniqueId) {
        playerStates.putIfAbsent(playerUniqueId, new PlayerState());
        totalPlayerTrackings.incrementAndGet();

        // Ensure bounded histories exist
        movementHistories.putIfAbsent(playerUniqueId, new ArrayDeque<>(50));
        combatHistories.putIfAbsent(playerUniqueId, new ArrayDeque<>(100));
        packetHistories.putIfAbsent(playerUniqueId, new ArrayDeque<>(100));
        chatHistories.putIfAbsent(playerUniqueId, new ArrayDeque<>(100));

        logger.fine("Tracked player: " + playerUniqueId);
    }

    /**
     * Adds a movement reading for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @param reading the movement reading to add
     */
    public void addReading(String playerUniqueId, MovementReading reading) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState == null) {
            trackPlayer(playerUniqueId);
            playerState = playerStates.get(playerUniqueId);
        }

        ArrayDeque<MovementReading> history = movementHistories.get(playerUniqueId);
        if (history != null) {
            history.addLast(reading);
            // Maintain bounded history - remove oldest if exceeding 50
            while (history.size() > 50) {
                history.removeFirst();
            }
            totalReadingsAdded.incrementAndGet();

            // Trigger evaluation after adding reading
            evaluatePlayer(playerUniqueId, reading);
        }
    }

    /**
     * Adds a combat reading (attack) for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @param reading the combat reading to add
     */
    public void addAttack(String playerUniqueId, CombatReading reading) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState == null) {
            trackPlayer(playerUniqueId);
            playerState = playerStates.get(playerUniqueId);
        }

        ArrayDeque<CombatReading> history = combatHistories.get(playerUniqueId);
        if (history != null) {
            history.addLast(reading);
            // Maintain bounded history - remove oldest if exceeding 100
            while (history.size() > 100) {
                history.removeFirst();
            }
            totalReadingsAdded.incrementAndGet();

            // Trigger evaluation after adding reading
            evaluatePlayer(playerUniqueId, reading);
        }
    }

    /**
     * Adds a packet reading for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @param reading the packet reading to add
     */
    public void addPacketEntry(String playerUniqueId, PacketReading.Entry reading) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState == null) {
            trackPlayer(playerUniqueId);
            playerState = playerStates.get(playerUniqueId);
        }

        ArrayDeque<PacketReading> history = packetHistories.get(playerUniqueId);
        if (history != null) {
            history.addLast(reading);
            // Maintain bounded history - remove oldest if exceeding 100
            while (history.size() > 100) {
                history.removeFirst();
            }
            totalReadingsAdded.incrementAndGet();

            // Trigger evaluation after adding reading
            evaluatePlayer(playerUniqueId, reading);
        }
    }

    /**
     * Adds a chat message for a player.
     *
     * @param playerUniqueId the player's unique ID
     * @param reading the chat reading to add
     */
    public void addMessage(String playerUniqueId, ChatReading reading) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState == null) {
            trackPlayer(playerUniqueId);
            playerState = playerStates.get(playerUniqueId);
        }

        ArrayDeque<ChatReading> history = chatHistories.get(playerUniqueId);
        if (history != null) {
            history.addLast(reading);
            // Maintain bounded history - remove oldest if exceeding 100
            while (history.size() > 100) {
                history.removeFirst();
            }
            totalReadingsAdded.incrementAndGet();

            // Trigger evaluation after adding reading
            evaluatePlayer(playerUniqueId, reading);
        }
    }

    /**
     * Evaluates a player against all registered checks after adding a reading.
     *
     * @param playerUniqueId the player's unique ID
     * @param reading the reading that was added
     */
    private void evaluatePlayer(String playerUniqueId, Object reading) {
        // Evaluate movement checks if it's a movement reading
        if (reading instanceof MovementReading) {
            MovementReading mr = (MovementReading) reading;
            for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
                if (check.getCategory().name().equals("MOVEMENT") || check.getCheckId().startsWith("movement")) {
                    DetectionResult result = check.evaluate(mr);
                    if (result.isViolation()) {
                        handleViolation(playerUniqueId, result);
                    }
                }
            }
        }
        // Evaluate combat checks if it's a combat reading
        else if (reading instanceof CombatReading) {
            CombatReading cr = (CombatReading) reading;
            for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
                if (check.getCategory().name().equals("COMBAT") || check.getCheckId().startsWith("combat")) {
                    DetectionResult result = check.evaluate(cr);
                    if (result.isViolation()) {
                        handleViolation(playerUniqueId, result);
                    }
                }
            }
        }
        // Evaluate packet checks if it's a packet reading
        else if (reading instanceof PacketReading.Entry) {
            PacketReading.Entry pr = (PacketReading.Entry) reading;
            for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
                if (check.getCategory().name().equals("PACKET") || check.getCheckId().startsWith("packet")) {
                    DetectionResult result = check.evaluate(pr);
                    if (result.isViolation()) {
                        handleViolation(playerUniqueId, result);
                    }
                }
            }
        }
        // Evaluate chat checks if it's a chat reading
        else if (reading instanceof ChatReading) {
            ChatReading cr = (ChatReading) reading;
            for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
                if (check.getCategory().name().equals("CHAT") || check.getCheckId().startsWith("chat")) {
                    DetectionResult result = check.evaluate(cr);
                    if (result.isViolation()) {
                        handleViolation(playerUniqueId, result);
                    }
                }
            }
        }
    }

    /**
     * Handles a violation - applies punishment and sends alerts.
     *
     * @param playerUniqueId the player's unique ID
     * @param result the detection result
     */
    private void handleViolation(String playerUniqueId, DetectionResult result) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState == null) {
            return;
        }

        // Increment violation count
        playerState.incrementViolations();

        // Record violation in detection engine
        detectionEngine.recordViolation(result.getCheckId(), result);

        // Check for punishment escalation
        PunishmentRecord punishment = determinePunishment(playerState, result);

        // Apply punishment if not NONE
        if (punishment != null && punishment.getActionTaken() != PunishmentAction.NONE) {
            applyPunishment(playerUniqueId, punishment);
        }

        // Send alert to staff
        sendAlert(playerUniqueId, result, punishment);

        // Add confidence to the check
        AbstractDetectionCheck check = detectionEngine.getCheck(result.getCheckId());
        if (check != null) {
            check.addConfidence(result.getConfidence());
        }

        logger.info("Violation handled for player " + playerUniqueId +
                " by check " + result.getCheckId() + " - punishment: " + punishment);
    }

    /**
     * Determines the appropriate punishment based on violation history and severity.
     *
     * @param playerState the player's state
     * @param result the detection result
     * @return the punishment record, or null if no punishment needed
     */
    private PunishmentRecord determinePunishment(PlayerState playerState, DetectionResult result) {
        int violationCount = playerState.getViolationCount();

        // Get the check's punishment threshold
        AbstractDetectionCheck check = detectionEngine.getCheck(result.getCheckId());
        int punishThreshold = (check != null) ? check.getConfiguration().getPunishThreshold() : 5;

        // Determine severity based on detection result
        double severity = result.getSeverity();
        PunishmentAction action = PunishmentAction.NONE;

        // Escalation logic: NONE -> WARNING -> KICK -> BAN -> TEMPORARY_BAN
        if (violationCount >= punishThreshold) {
            // Maximum punishment based on severity
            if (severity >= 0.8) {
                action = PunishmentAction.TEMPORARY_BAN;
            } else if (severity >= 0.6) {
                action = PunishmentAction.BAN;
            } else if (severity >= 0.4) {
                action = PunishmentAction.KICK;
            } else {
                action = PunishmentAction.WARNING;
            }
        } else if (violationCount >= punishThreshold - 2 && violationCount < punishThreshold) {
            // Warning zone - lower severity still triggers warning
            if (severity >= 0.7) {
                action = PunishmentAction.WARNING;
            }
        } else if (violationCount >= 1) {
            // First violation - mild action
            if (severity >= 0.8) {
                action = PunishmentAction.WARNING;
            }
        }

        // Build punishment record
        if (action != PunishmentAction.NONE) {
            long duration = isTemporaryBan(action) ? 300 : 0; // 5 minutes in seconds for temp ban
            return new PunishmentRecord(
                    playerState.getPlayerName(),
                    result.getCheckId(),
                    result,
                    PunishmentSeverity.fromDouble(severity),
                    System.currentTimeMillis(),
                    action,
                    duration,
                    isTemporaryBan(action)
            );
        }

        return null;
    }

    /**
     * Checks if the punishment action is a temporary ban.
     *
     * @param action the punishment action
     * @return true if it's a temporary ban
     */
    private boolean isTemporaryBan(PunishmentAction action) {
        return action == PunishmentAction.TEMPORARY_BAN;
    }

    /**
     * Applies a punishment to a player.
     *
     * @param playerUniqueId the player's unique ID
     * @param punishment the punishment record
     */
    private void applyPunishment(String playerUniqueId, PunishmentRecord punishment) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState == null) {
            return;
        }

        // Apply the punishment action
        punishment.applyAction();

        // Record the punishment
        playerState.addPunishmentRecord(punishment);

        // Log the punishment
        String durationInfo = punishment.isTemporary() ?
                "(temporary: " + punishment.getDuration() + "s)" : "(permanent)";
        logger.warning("Punishment applied to " + playerUniqueId + ": " +
                punishment.getActionTaken() + " " + durationInfo +
                " by check " + punishment.getCheckId());
    }

    /**
     * Sends an alert to staff about a violation.
     *
     * @param playerUniqueId the player's unique ID
     * @param result the detection result
     * @param punishment the punishment record
     */
    private void sendAlert(String playerUniqueId, DetectionResult result, PunishmentRecord punishment) {
        // Check permission - only send to staff with appropriate permissions
        if (!permissionManager.hasPermission("starkssecurity.alerts.staff") &&
                !permissionManager.hasPermission("starkssecurity.alerts.admin") &&
                !permissionManager.hasPermission("starkssecurity.alerts.mod")) {
            return;
        }

        // Check cooldown - don't spam alerts for the same check
        long cooldownEnd = getCooldownEnd(playerUniqueId, result.getCheckId());
        long now = System.currentTimeMillis();
        long cooldownDuration = getCooldownDuration(result.getCheckId());

        if (now < cooldownEnd) {
            // Still on cooldown, skip alert
            return;
        }

        // Update cooldown
        setCooldownEnd(playerUniqueId, result.getCheckId(), now + cooldownDuration);

        // Build alert context
        String alertMessage = buildAlertMessage(playerUniqueId, result, punishment);

        // In a real implementation, this would send to staff via various channels
        logger.info("ALERT: " + alertMessage);
    }

    /**
     * Builds an alert message for staff.
     *
     * @param playerUniqueId the player's unique ID
     * @param result the detection result
     * @param punishment the punishment record
     * @return the alert message string
     */
    private String buildAlertMessage(String playerUniqueId, DetectionResult result, PunishmentRecord punishment) {
        StringBuilder sb = new StringBuilder();
        sb.append("[").append(result.getCheckId()).append("] ");
        sb.append("Player: ").append(playerUniqueId).append(" ");
        sb.append("Violation: ").append(result.getDescription()).append(" ");
        sb.append("Severity: ").append(String.format("%.2f", result.getSeverity())).append(" ");
        if (punishment != null) {
            sb.append("Action: ").append(punishment.getActionTaken()).append(" ");
        }
        return sb.toString();
    }

    /**
     * Gets the cooldown end timestamp for a player-check combination.
     *
     * @param playerUniqueId the player's unique ID
     * @param checkId the check ID
     * @return the cooldown end timestamp, or 0 if not on cooldown
     */
    private long getCooldownEnd(String playerUniqueId, String checkId) {
        // In a full implementation, this would check a ConcurrentHashMap
        // For now return 0 (not on cooldown) for simplicity
        return 0;
    }

    /**
     * Gets the cooldown duration for a check type.
     *
     * @param checkId the check ID
     * @return the cooldown duration in milliseconds
     */
    private long getCooldownDuration(String checkId) {
        // Cooldown durations adjusted based on check type
        // movement: half, combat: default, packet: half, chat: double
        long baseDuration = 30000; // 30 seconds base

        switch (checkId) {
            case "movement":
            case "packet":
                return baseDuration / 2; // half for movement and packet
            case "chat":
                return baseDuration * 2; // double for chat
            default:
                return baseDuration; // default for combat and others
        }
    }

    /**
     * Applies decay to movement confidence history.
     */
    private void applyMovementDecay() {
        for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
            if (check.getCategory().name().equals("MOVEMENT")) {
                check.applyDecay();
            }
        }
    }

    /**
     * Applies decay to combat confidence history.
     */
    private void applyCombatDecay() {
        for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
            if (check.getCategory().name().equals("COMBAT")) {
                check.applyDecay();
            }
        }
    }

    /**
     * Applies decay to packet confidence history.
     */
    private void applyPacketDecay() {
        for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
            if (check.getCategory().name().equals("PACKET")) {
                check.applyDecay();
            }
        }
    }

    /**
     * Applies decay to chat confidence history.
     */
    private void applyChatDecay() {
        for (AbstractDetectionCheck check : detectionEngine.getChecks()) {
            if (check.getCategory().name().equals("CHAT")) {
                check.applyDecay();
            }
        }
    }

    /**
     * Applies decay to connection confidence history.
     */
    private void applyConnectionDecay() {
        // Connection decay - clear old entries
        for (String playerId : playerStates.keySet()) {
            PlayerState playerState = playerStates.get(playerId);
            // Decay any connection-related state
            playerState.decayConnectionState();
        }
    }

    /**
     * Gets the total number of players being tracked.
     *
     * @return player count
     */
    public int getPlayerCount() {
        return playerStates.size();
    }

    /**
     * Gets the total number of readings added across all players.
     *
     * @return total readings count
     */
    public long getTotalReadingsAdded() {
        return totalReadingsAdded.get();
    }

    /**
     * Gets the total number of players tracked.
     *
     * @ total player trackings count
     */
    public long getTotalPlayerTrackings() {
        return totalPlayerTrackings.get();
    }

    /**
     * Gets a player's state by unique ID.
     *
     * @param playerUniqueId the player's unique ID
     * @return the player state, or null if not found
     */
    public PlayerState getPlayerState(String playerUniqueId) {
        return playerStates.get(playerUniqueId);
    }

    /**
     * Inner class representing a player's security state.
     */
    public static class PlayerState {
        private final String playerName;
        private final ConcurrentHashMap<String, DetectionResult> lastViolations;
        private final AtomicLong violationCount;
        private final java.util.Deque<PunishmentRecord> punishmentHistory;
        private long lastActivityTime;

        public PlayerState() {
            this.playerName = "unknown";
            this.lastViolations = new ConcurrentHashMap<>();
            this.violationCount = new AtomicLong(0);
            this.punishmentHistory = new java.util.ArrayDeque<>(10);
            this.lastActivityTime = System.currentTimeMillis();
        }

        public PlayerState(String playerName) {
            this.playerName = playerName;
            this.lastViolations = new ConcurrentHashMap<>();
            this.violationCount = new AtomicLong(0);
            this.punishmentHistory = new java.util.ArrayDeque<>(10);
            this.lastActivityTime = System.currentTimeMillis();
        }

        public String getPlayerName() {
            return playerName;
        }

        public int getViolationCount() {
            return violationCount.get();
        }

        public void incrementViolations() {
            violationCount.incrementAndGet();
        }

        public void addPunishmentRecord(PunishmentRecord record) {
            punishmentHistory.addLast(record);
            // Maintain bounded history - remove oldest if exceeding 10
            while (punishmentHistory.size() > 10) {
                punishmentHistory.removeFirst();
            }
        }

        public java.util.Deque<PunishmentRecord> get PunishmentHistory() {
            return punishmentHistory;
        }

        public long getLastActivityTime() {
            return lastActivityTime;
        }

        public void setLastActivityTime(long lastActivityTime) {
            this.lastActivityTime = lastActivityTime;
        }

        public void decayConnectionState() {
            // Decay connection-related state
            lastActivityTime = System.currentTimeMillis();
        }
    }

    /**
     * Decays the connection state for a player.
     * Runs in worker thread.
     */
    private void decayConnectionState(String playerUniqueId) {
        PlayerState playerState = playerStates.get(playerUniqueId);
        if (playerState != null) {
            playerState.decayConnectionState();
        }
    }

    /**
     * Stops the decay executor service.
     * Should be called when the plugin is disabled.
     */
    public void stop() {
        decayExecutor.shutdownNow();
        logger.info("PlayerSecurityManager decay executor stopped");
    }
}