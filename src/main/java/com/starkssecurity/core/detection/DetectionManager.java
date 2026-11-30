package com.starkssecurity.core.detection;

import com.starkssecurity.core.StarksSecurityCore;
import com.starkssecurity.core.checks.CheckRegistry;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.detection.policies.DetectionPolicy;
import com.starkssecurity.core.detection.conf.CheckConfiguration;
import com.starkssecurity.core.storage.StorageManager;
import com.starkssecurity.core.alerts.AlertManager;
import com.starkssecurity.core.permissions.PermissionManager;
import org.bukkit.plugin.java.JavaPlugin;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class DetectionManager {

    private final JavaPlugin plugin;
    private final CheckRegistry checkRegistry;
    private final StorageManager storageManager;
    private final AlertManager alertManager;
    private final PermissionManager permissionManager;

    // Registered checks by ID
    private final Map<String, DetectionCheck> registeredChecks = new ConcurrentHashMap<>();
    private final Map<String, CheckConfiguration> checkConfigs = new ConcurrentHashMap<>();

    // Violation tracking
    private final Map<String, List<ViolationRecord>> violationHistory = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> violationCounts = new ConcurrentHashMap<>();

    // Detection statistics
    private final Map<String, DetectionStatistics> checkStatistics = new ConcurrentHashMap<>();

    public DetectionManager(JavaPlugin plugin) {
        this.plugin = plugin;
        this.checkRegistry = new CheckRegistry(plugin);
        this.storageManager = new StorageManager(plugin);
        this.alertManager = new AlertManager(plugin);
        this.permissionManager = new PermissionManager(plugin);
    }

    /**
     * Register a detection check
     */
    public void registerCheck(DetectionCheck check) {
        String checkId = check.getCheckId();
        registeredChecks.put(checkId, check);
        checkConfigs.put(checkId, check.getDefaultConfiguration());
        violationHistory.putIfAbsent(checkId, new CopyOnWriteArrayList<>());
        violationCounts.putIfAbsent(checkId, new AtomicInteger(0));
        checkStatistics.put(checkId, new DetectionStatistics(checkId));
        plugin.getLogger().info("§aRegistered detection check: §6" + checkId);
    }

    /**
     * Get a registered check by ID
     */
    public DetectionCheck getCheck(String checkId) {
        return registeredChecks.get(checkId);
    }

    /**
     * Get all registered checks
     */
    public Collection<DetectionCheck> getAllChecks() {
        return Collections.unmodifiableCollection(registeredChecks.values());
    }

    /**
     * Get all check IDs
     */
    public Set<String> getCheckIds() {
        return registeredChecks.keySet();
    }

    /**
     * Process player movement event for detection
     */
    public void processMovementEvent(MovementEvent event) {
        for (DetectionCheck check : registeredChecks.values()) {
            if (check.isEnabled() && check.appliesTo(event)) {
                DetectionResult result = check.evaluate(event);
                if (result.isViolation()) {
                    handleViolation(check, result, event.getPlayer());
                }
            }
        }
    }

    /**
     * Process combat event for detection
     */
    public void processCombatEvent(CombatEvent event) {
        for (DetectionCheck check : registeredChecks.values()) {
            if (check.isEnabled() && check.appliesTo(event)) {
                DetectionResult result = check.evaluate(event);
                if (result.isViolation()) {
                    handleViolation(check, result, event.getPlayer());
                }
            }
        }
    }

    /**
     * Process packet event for detection
     */
    public void processPacketEvent(PacketEvent event) {
        for (DetectionCheck check : registeredChecks.values()) {
            if (check.isEnabled() && check.appliesTo(event)) {
                DetectionResult result = check.evaluate(event);
                if (result.isViolation()) {
                    handleViolation(check, result, event.getPlayer());
                }
            }
        }
    }

    /**
     * Process chat event for detection
     */
    public void processChatEvent(ChatEvent event) {
        for (DetectionCheck check : registeredChecks.values()) {
            if (check.isEnabled() && check.appliesTo(event)) {
                DetectionResult result = check.evaluate(event);
                if (result.isViolation()) {
                    handleViolation(check, result, event.getPlayer());
                }
            }
        }
    }

    /**
     * Process entity interaction event
     */
    public void processEntityInteraction(EntityInteractionEvent event) {
        for (DetectionCheck check : registeredChecks.values()) {
            if (check.isEnabled() && check.appliesTo(event)) {
                DetectionResult result = check.evaluate(event);
                if (result.isViolation()) {
                    handleViolation(check, result, event.getPlayer());
                }
            }
        }
    }

    /**
     * Process command event for detection
     */
    public void processCommandEvent(CommandEvent event) {
        for (DetectionCheck check : registeredChecks.values()) {
            if (check.isEnabled() && check.appliesTo(event)) {
                DetectionResult result = check.evaluate(event);
                if (result.isViolation()) {
                    handleViolation(check, result, event.getPlayer());
                }
            }
        }
    }

    /**
     * Handle a detected violation
     */
    private void handleViolation(DetectionCheck check, DetectionResult result, Player player) {
        String checkId = check.getCheckId();
        ViolationRecord record = new ViolationRecord(checkId, result, player);

        // Store violation
        violationHistory.computeIfAbsent(checkId, k -> new CopyOnWriteArrayList<>()).add(record);
        violationCounts.get(checkId).incrementAndGet();

        // Update statistics
        DetectionStatistics stats = checkStatistics.get(checkId);
        if (stats != null) {
            stats.recordViolation(result.getConfidence());
        }

        // Check if alert should be generated
        if (shouldGenerateAlert(check, result)) {
            generateAlert(check, record);
        }

        // Check punishment thresholds
        checkPunishmentThresholds(check, record);
    }

    /**
     * Determine if an alert should be generated
     */
    private boolean shouldGenerateAlert(DetectionCheck check, DetectionResult result) {
        CheckConfiguration config = checkConfigs.get(check.getCheckId());
        if (config == null) return false;
        return result.getConfidence() >= config.getAlertThreshold();
    }

    /**
     * Generate a staff alert
     */
    private void generateAlert(DetectionCheck check, ViolationRecord record) {
        AlertManager.AlertContext context = new AlertManager.AlertContext(
                record.getPlayer().getName(),
                record.getPlayer().getUniqueId().toString(),
                check.getCheckId(),
                check.getCategory(),
                result.getConfidence(),
                result.getEvidence(),
                System.currentTimeMillis()
        );
        alertManager.scheduleAlert(context);
    }

    /**
     * Check punishment thresholds and trigger appropriate actions
     */
    private void checkPunishmentThresholds(DetectionCheck check, ViolationRecord record) {
        CheckConfiguration config = checkConfigs.get(check.getCheckId());
        if (config == null) return;

        int violationCount = violationCounts.getOrDefault(check.getCheckId(), new AtomicInteger(0)).get();

        // Apply escalation based on violation count
        if (violationCount >= config.getPunishThreshold()) {
            // Trigger punishment through protection engine
            // (would integrate with ProtectionManager here)
        }
    }

    /**
     * Get detection statistics for a check
     */
    public DetectionStatistics getStatistics(String checkId) {
        return checkStatistics.get(checkId);
    }

    /**
     * Get all detection statistics
     */
    public Map<String, DetectionStatistics> getAllStatistics() {
        return new HashMap<>(checkStatistics);
    }

    /**
     * Get violation count for a check
     */
    public int getViolationCount(String checkId) {
        return violationCounts.getOrDefault(checkId, new AtomicInteger(0)).get();
    }

    /**
     * Get violation history for a check
     */
    public List<ViolationRecord> getViolationHistory(String checkId) {
        return new ArrayList<>(violationHistory.getOrDefault(checkId, Collections.emptyList()));
    }

    /**
     * Reset violation count for testing/reset purposes
     */
    public void resetViolations(String checkId) {
        violationCounts.put(checkId, new AtomicInteger(0));
        violationHistory.remove(checkId);
    }

    /**
     * Get registered check count
     */
    public int getCheckCount() {
        return registeredChecks.size();
    }

    /**
     * Get enabled check count
     */
    public int getEnabledCheckCount() {
        return (int) registeredChecks.values().stream()
                .filter(DetectionCheck::isEnabled)
                .count();
    }

    /**
     * Reload all check configurations
     */
    public void reloadConfigurations() {
        checkRegistry.reloadChecks();
        for (Map.Entry<String, DetectionCheck> entry : registeredChecks.entrySet()) {
            String checkId = entry.getKey();
            DetectionCheck check = entry.getValue();
            CheckConfiguration newConfig = check.reloadConfiguration();
            if (newConfig != null) {
                checkConfigs.put(checkId, newConfig);
            }
        }
    }

    /**
     * Get configuration for a check
     */
    public CheckConfiguration getConfiguration(String checkId) {
        return checkConfigs.get(checkId);
    }
}