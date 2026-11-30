package com.starkssecurity.detection.checks;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.network.*;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Combat detection check with 5 sub-checks:
 * 1. evaluateAutoAim - detects aim assistance hacks
 * 2. evaluateKillAura - detects area attack hacks
 * 3. evaluateCriticalHitRatio - detects suspicious critical hit patterns
 * 4. evaluateSpeedHitRatio - detects speed-hit combination hacks
 * 5. evaluateInvalidDamage - detects impossible damage values
 *
 * Configuration: alertThreshold 0.60, severityThreshold 0.45, punishThreshold 3,
 * violationDecayRate 0.90, decayIntervalMs 10000
 */
public class CombatCheck extends DetectionCheck {

    /**
     * Constructs a CombatCheck with default configuration.
     *
     * @param storageManager the storage manager
     * @param permissionManager the permission manager
     */
    public CombatCheck(StorageManager storageManager, PermissionManager permissionManager) {
        super("combat", "combat", storageManager, permissionManager);
    }

    @Override
    protected void setDefaultConfiguration() {
        this.alertThreshold = 0.60;
        this.severityThreshold = 0.45;
        this.punishThreshold = 3;
        this.violationDecayRate = 0.90;
        this.decayIntervalMs = 10000;
        this.maxConfidenceHistory = 20;
    }

    @Override
    public DetectionResult evaluate(Event event, String playerUniqueId) {
        if (!(event instanceof CombatEvent)) {
            return new DetectionResult(false, 0.0, 0.0, checkId, category,
                    "Invalid event type: expected CombatEvent, got " + (event != null ? event.getClass().getSimpleName() : "null"), new HashMap<>());
        }

        CombatEvent combatEvent = (CombatEvent) event;
        CombatEvent.CombatReading reading = combatEvent.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0, 0.0, checkId, category,
                    "No combat reading available", new HashMap<>());
        }

        incrementEvaluations();
        double confidence = 0.0;
        List<String> violations = new ArrayList<>();
        Map<String, Object> evidence = new HashMap<>();

        // Sub-check 1: evaluateAutoAim
        boolean autoAim = evaluateAutoAim(reading);
        if (autoAim) {
            confidence += 0.25;
            violations.add("autoAim");
            evidence.put("autoAim", true);
        }

        // Sub-check 2: evaluateKillAura
        boolean killAura = evaluateKillAura(reading);
        if (killAura) {
            confidence += 0.25;
            violations.add("killAura");
            evidence.put("killAura", true);
        }

        // Sub-check 3: evaluateCriticalHitRatio
        boolean criticalHitRatio = evaluateCriticalHitRatio(reading);
        if (criticalHitRatio) {
            confidence += 0.2;
            violations.add("criticalHitRatio");
            evidence.put("criticalHitRatio", true);
        }

        // Sub-check 4: evaluateSpeedHitRatio
        boolean speedHitRatio = evaluateSpeedHitRatio(reading);
        if (speedHitRatio) {
            confidence += 0.15;
            violations.add("speedHitRatio");
            evidence.put("speedHitRatio", true);
        }

        // Sub-check 5: evaluateInvalidDamage
        boolean invalidDamage = evaluateInvalidDamage(reading);
        if (invalidDamage) {
            confidence += 0.15;
            violations.add("invalidDamage");
            evidence.put("invalidDamage", true);
        }

        // Determine if this is a violation
        boolean isViolation = confidence >= alertThreshold;
        if (isViolation) {
            totalViolations.incrementAndGet();
        }

        // Decay confidence based on history and decay rate
        decayConfidence(playerUniqueId, confidence);

        // Build description based on violations found
        String description;
        if (violations.isEmpty()) {
            description = "No combat anomalies detected";
        } else {
            description = "Combat anomalies detected: " + String.join(", ", violations);
        }

        // Update player violation count
        addConfidence(playerUniqueId, confidence);

        return new DetectionResult(isViolation, (float) confidence, (float) getSeverityThreshold(),
                checkId, category, description, evidence);
    }

    /**
     * Sub-check 1: Evaluate auto-aim.
     * Detects aim assistance that locks onto targets automatically.
     */
    private boolean evaluateAutoAim(CombatEvent.CombatReading reading) {
        List<CombatEvent.CombatReading.AttackEntry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        // Count attacks that appear to be auto-aimed (perfect accuracy on targets)
        int lockedOnHits = 0;
        for (CombatEvent.CombatReading.AttackEntry entry : entries) {
            // Simple heuristic: attacks with exactly the damage typical of auto-aim
            // In a real implementation, this would check targeting data
            if (entry.getDamage() > 0 && entry.isHeadshot()) {
                lockedOnHits++;
            }
        }

        // If more than half the attacks are headshots, suggest auto-aim
        return lockedOnHits > entries.size() / 2;
    }

    /**
     * Sub-check 2: Evaluate kill aura.
     * Detects area-effect attack hacks that hit multiple targets.
     */
    private boolean evaluateKillAura(CombatEvent.CombatReading reading) {
        List<CombatEvent.CombatReading.AttackEntry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        // Count unique targets hit
        Set<Long> uniqueTargets = new HashSet<>();
        int totalDamage = 0;

        for (CombatEvent.CombatReading.AttackEntry entry : entries) {
            uniqueTargets.add(entry.getTimestamp()); // Using timestamp as simplified target ID
            totalDamage += entry.getDamage();
        }

        // Kill aura typically shows many hits in quick succession
        // More than 3 unique targets with significant total damage suggests kill aura
        return uniqueTargets.size() >= 3 && totalDamage > 50;
    }

    /**
     * Sub-check 3: Evaluate critical hit ratio.
     * Detects suspiciously high critical hit percentages.
     */
    private boolean evaluateCriticalHitRatio(CombatEvent.CombatReading reading) {
        List<CombatEvent.CombatReading.AttackEntry> entries = reading.getEntries();
        if (entries.size() < 5) return false;

        int criticalHits = 0;
        for (CombatEvent.CombatReading.AttackEntry entry : entries) {
            if (entry.isHeadshot()) {
                criticalHits++;
            }
        }

        // Critical hit ratio: headshot percentage
        double ratio = (double) criticalHits / entries.size();
        // Suspiciously high critical hit ratio (> 60%)
        return ratio > 0.60;
    }

    /**
     * Sub-check 4: Evaluate speed hit ratio.
     * Detects suspicious combinations of high speed and high damage.
     */
    private boolean evaluateSpeedHitRatio(CombatEvent.CombatReading reading) {
        List<CombatEvent.CombatReading.AttackEntry> entries = reading.getEntries();
        if (entries.size() < 3) return false;

        int highDamageHits = 0;
        for (CombatEvent.CombatReading.AttackEntry entry : entries) {
            if (entry.getDamage() > 5.0) {
                highDamageHits++;
            }
        }

        // If many hits deal high damage, suggests speed/hack combinations
        double ratio = (double) highDamageHits / entries.size();
        return ratio > 0.5;
    }

    /**
     * Sub-check 5: Evaluate invalid damage.
     * Detects impossible damage values that exceed game mechanics.
     */
    private boolean evaluateInvalidDamage(CombatEvent.CombatReading reading) {
        List<CombatEvent.CombatReading.AttackEntry> entries = reading.getEntries();
        if (entries.isEmpty()) return false;

        // Check for damage values that are unreasonably high
        for (CombatEvent.CombatReading.AttackEntry entry : entries) {
            double damage = entry.getDamage();
            // Damage exceeding 30 hearts (60 points) in one hit is suspicious
            if (damage > 60.0) {
                return true;
            }
        }

        return false;
    }

    @Override
    protected void storeViolationRecord(PunishmentRecord record) {
        // Store violation record via storage manager
        if (storageManager != null) {
            Map<String, Object> recordMap = new HashMap<>();
            recordMap.put("playerName", record.getPlayerName());
            recordMap.put("checkId", record.getCheckId());
            recordMap.put("severity", record.getSeverity());
            recordMap.put("actionTaken", record.getActionTaken());
            recordMap.put("timestamp", record.getFormattedTimestamp());
            recordMap.put("buildSummary", record.buildSummary());
            storageManager.storeConfig("combat_violations_" + record.getPlayerName(), recordMap);
        }
    }

    @Override
    protected DetectionCheck createNewInstance() {
        return new CombatCheck(storageManager, permissionManager);
    }
}