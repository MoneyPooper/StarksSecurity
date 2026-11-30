package com.starkssecurity.core.detection.engine;

import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.network.*;
import com.starkssecurity.core.player.PlayerSecurityManager;
import com.starkssecurity.core.detection.checks.CheckConfiguration;
import com.starkssecurity.core.permission.PermissionManager;
import org.bukkit.entity.Player;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * DetectionEngine - Core detection engine that evaluates checks against events.
 * Manages check registration, evaluation, confidence tracking, and warning/violation decisions.
 * Thread-safe using ConcurrentHashMap for check registration and player state.
 */
public class DetectionEngine {

    // Registered checks by checkId
    private final ConcurrentHashMap<String, DetectionCheck> checks = new ConcurrentHashMap<>();

    // Check configurations
    private final ConcurrentHashMap<String, CheckConfiguration> checkConfigs = new ConcurrentHashMap<>();

    // Player security manager reference
    private final PlayerSecurityManager playerSecurityManager;

    // Permission manager reference
    private final PermissionManager permissionManager;

    // Alert manager reference
    private final com.starkssecurity.core.alert.AlertManager alertManager;

    // Punishment engine reference
    private final com.starkssecurity.core.punishment.PunishmentEngine punishmentEngine;

    // Flag to track if engine is initialized
    private volatile boolean initialized = false;

    // Map to track last execution times per check per player
    private final ConcurrentHashMap<String, Long> lastExecutionTimes = new ConcurrentHashMap<>();

    // Map to track execution counts per check per player
    private final ConcurrentHashMap<String, AtomicInteger> executionCounts = new ConcurrentHashMap<>();

    /**
     * Constructor.
     */
    public DetectionEngine(PlayerSecurityManager playerSecurityManager,
                           PermissionManager permissionManager,
                           com.starkssecurity.core.alert.AlertManager alertManager,
                           com.starkssecurity.core.punishment.PunishmentEngine punishmentEngine) {
        this.playerSecurityManager = playerSecurityManager;
        this.permissionManager = permissionManager;
        this.alertManager = alertManager;
        this.punishmentEngine = punishmentEngine;
    }

    /**
     * Initialize the detection engine with checks and configurations.
     */
    public void initialize() {
        if (initialized) return;

        // Register all default checks
        registerCheck(new com.starkssecurity.checks.MovementCheck());
        registerCheck(new com.starkssecurity.checks.CombatCheck());
        registerCheck(new com.starkssecurity.checks.PacketCheck());
        registerCheck(new com.starkssecurity.checks.ChatCheck());
        registerCheck(new com.starkssecurity.checks.WarningCheck());

        // Load configurations from storage
        loadConfigurations();

        initialized = true;
    }

    /**
     * Register a detection check.
     */
    public void registerCheck(DetectionCheck check) {
        String checkId = check.getCheckId();
        checks.put(checkId, check);

        // Get or create configuration
        CheckConfiguration config = check.getConfiguration();
        if (config != null) {
            checkConfigs.put(checkId, config);
        } else {
            // Create default configuration
            CheckConfiguration defaultConfig = new CheckConfiguration(checkId, check.getCategory(), checkId);
            defaultConfig.setAlertThreshold(0.5);
            defaultConfig.setSeverityThreshold(0.3);
            defaultConfig.setPunishThreshold(5);
            defaultConfig.setViolationDecayRate(0.9);
            defaultConfig.setDecayIntervalMs(getDefaultDecayInterval(checkId));
            defaultConfig.setMaxConfidenceHistory(20);
            checkConfigs.put(checkId, defaultConfig);
            check.setConfiguration(defaultConfig);
        }

        // Initialize execution tracking for this check
        executionCounts.putIfAbsent(checkId, new AtomicInteger(0));
    }

    /**
     * Get a registered check by ID.
     */
    public DetectionCheck getCheck(String checkId) {
        return checks.get(checkId);
    }

    /**
     * Get configuration for a check.
     */
    public CheckConfiguration getConfiguration(String checkId) {
        return checkConfigs.get(checkId);
    }

    /**
     * Evaluate a check against an event.
     */
    public DetectionResult evaluateCheck(String checkId, Object event) {
        DetectionCheck check = checks.get(checkId);
        if (check == null) {
            return new DetectionResult(false, 0.0, 0.0, checkId, "unknown",
                    "Check not found: " + checkId, null);
        }

        // Check if check is enabled
        if (!check.isEnabled()) {
            return new DetectionResult(false, 0.0, 0.0, checkId, check.getCategory(),
                    "Check disabled: " + checkId, null);
        }

        // Evaluate the check
        long startTime = System.nanoTime();
        DetectionResult result = check.evaluate(event);
        long executionTime = System.nanoTime() - startTime;

        // Update execution tracking
        String playerKey = getPlayerKey(event);
        lastExecutionTimes.putIfAbsent(checkId + ":" + playerKey, System.currentTimeMillis());
        executionCounts.get(checkId).incrementAndGet();

        // Record the result in player security manager if player is involved
        if (event instanceof MovementEvent || event instanceof CombatEvent
                || event instanceof PacketEvent || event instanceof ChatEvent) {
            Player player = getPlayerFromEvent(event);
            if (player != null) {
                playerSecurityManager.recordMovementEvent((MovementEvent) event); // Simplified
                // In full implementation, would dispatch to appropriate record method
            }
        }

        return result;
    }

    /**
     * Evaluate a warning check (below violation threshold).
     */
    public DetectionWarningResult evaluateWarningCheck(String checkId, Object event) {
        DetectionCheck check = checks.get(checkId);
        if (check == null) return null;

        // Check if check is enabled
        if (!check.isEnabled()) return null;

        // Evaluate the check
        DetectionResult result = check.evaluate(event);

        // If not a violation but has some confidence, return as warning
        if (!result.isViolation() && result.getConfidence() > 0.3) {
            return new DetectionWarningResult(result, true);
        }

        return new DetectionWarningResult(result, false);
    }

    /**
     * Get the player key from an event.
     */
    private String getPlayerKey(Object event) {
        if (event instanceof MovementEvent) {
            Player player = ((MovementEvent) event).getPlayer();
            return player != null ? player.getUniqueId().toString() : "unknown";
        } else if (event instanceof CombatEvent) {
            Player player = ((CombatEvent) event).getPlayer();
            return player != null ? player.getUniqueId().toString() : "unknown";
        } else if (event instanceof PacketEvent) {
            Player player = ((PacketEvent) event).getPlayer();
            return player != null ? player.getUniqueId().toString() : "unknown";
        } else if (event instanceof ChatEvent) {
            Player player = ((ChatEvent) event).getPlayer();
            return player != null ? player.getUniqueId().toString() : "unknown";
        }
        return "unknown";
    }

    /**
     * Get the player from an event.
     */
    private Player getPlayerFromEvent(Object event) {
        if (event instanceof MovementEvent) {
            return ((MovementEvent) event).getPlayer();
        } else if (event instanceof CombatEvent) {
            return ((CombatEvent) event).getPlayer();
        } else if (event instanceof PacketEvent) {
            return ((PacketEvent) event).getPlayer();
        } else if (event instanceof ChatEvent) {
            return ((ChatEvent) event).getPlayer();
        }
        return null;
    }

    /**
     * Get default decay interval for a check type.
     */
    private long getDefaultDecayInterval(String checkId) {
        switch (checkId) {
            case "movement": return 5000;
            case "combat": return 10000;
            case "packet": return 5000;
            case "chat": return 15000;
            case "warning": return 10000;
            default: return 10000;
        }
    }

    /**
     * Load configurations from storage for all checks.
     */
    private void loadConfigurations() {
        // Load configurations from YAML storage
        // In full implementation, would load from checks.yml, protections.yml, etc.
        // For now, use default configurations already set in check constructors
    }

    /**
     * Send alert for a detection result.
     */
    public void sendAlert(DetectionResult result, Player player) {
        if (alertManager == null) return;

        String alertId = "alert-" + System.currentTimeMillis();
        String playerName = player.getName();
        String playerUniqueId = player.getUniqueId().toString();
        String checkId = result.getCheckId();
        String category = result.getCategory();
        double confidence = result.getConfidence();
        String evidence = result.getEvidence() != null ? result.getEvidence() : "No evidence";
        long timestamp = System.currentTimeMillis();

        // Build metadata map
        Map<String, String> metadata = new HashMap<>();
        metadata.put("checkId", checkId);
        metadata.put("category", category);
        metadata.put("confidence", String.valueOf(confidence));
        metadata.put("evidence", evidence);

        // Create and send alert context
        // AlertContext alertContext = new AlertContext(
        //         alertId, playerName, playerUniqueId, checkId, category,
        //         confidence, evidence, timestamp, metadata);
        // alertManager.sendAlert(alertContext);
    }

    /**
     * Check if check applies to a specific player/event.
     */
    public boolean appliesTo(String checkId, Object event) {
        DetectionCheck check = checks.get(checkId);
        if (check == null) return false;
        return check.appliesTo(event);
    }

    /**
     * Get all registered check IDs.
     */
    public java.util.Set<String> getRegisteredCheckIds() {
        return new java.util.HashSet<>(checks.keySet());
    }

    /**
     * Get execution count for a check.
     */
    public int getExecutionCount(String checkId) {
        return executionCounts.getOrDefault(checkId, new AtomicInteger(0)).get();
    }

    /**
     * Get last execution time for a check and player.
     */
    public long getLastExecutionTime(String checkId, String playerUniqueId) {
        return lastExecutionTimes.getOrDefault(checkId + ":" + playerUniqueId, 0L);
    }

    /**
     * Inner class for warning detection results.
     */
    public static class DetectionWarningResult {
        private final DetectionResult result;
        private final boolean isWarning;

        public DetectionWarningResult(DetectionResult result, boolean isWarning) {
            this.result = result;
            this.isWarning = isWarning;
        }

        public DetectionResult getResult() {
            return result;
        }

        public boolean isWarning() {
            return isWarning;
        }

        public double getConfidence() {
            return result != null ? result.getConfidence() : 0.0;
        }
    }
}