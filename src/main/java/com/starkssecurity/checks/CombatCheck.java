package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.core.network.CombatEvent;
import java.util.Map;

/**
 * Combat detection check with 5 sub-checks for monitoring combat-related anomalies.
 * Evaluates for aimbot, reach bypass, critical hit manipulation, and combat timing issues.
 * <p>
 * Sub-checks:
 * 1. evaluateAimbot - detects aimbot-like targeting behavior
 * 2. evaluateReach - detects abnormal attack range
 * 3. evaluateCriticalHit - detects critical hit manipulation
 * 4. evaluateKillAura - detects automatic attack targeting
 * 5. evaluateTiming - detects combat timing anomalies
 */
public class CombatCheck extends AbstractDetectionCheck {

    /**
     * Constructs a CombatCheck with a unique check ID and category.
     * Initializes with default configuration parameters optimized for combat security.
     */
    public CombatCheck() {
        super("combat", "combat");
        this.configuration = new CheckConfiguration(0.60f, 0.45f, 3, 0.90f, 60000L, 20);
    }

    /**
     * Constructs a CombatCheck with custom configuration.
     *
     * @param configuration the check configuration
     */
    public CombatCheck(CheckConfiguration configuration) {
        super("combat", "combat");
        this.configuration = configuration != null ? configuration : new CheckConfiguration();
    }

    @Override
    protected DetectionResult evaluateOverride(CombatEvent event, String playerId) {
        if (event == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "Null combat event", new HashMap<>());
        }

        Map<String, Object> reading = event.getReading();
        if (reading == null) {
            return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                    "No combat reading available", new HashMap<>());
        }

        // Sub-check 1: Aimbot detection
        float aimbotScore = evaluateAimbot(reading);
        if (aimbotScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, aimbotScore, severityThreshold,
                    checkId, category,
                    "Aimbot detection triggered: " + String.format("%.2f", aimbotScore),
                    Map.of("aimbotScore", aimbotScore, "subCheck", "aimbot"));
        }

        // Sub-check 2: Reach detection
        float reachScore = evaluateReach(reading);
        if (reachScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, reachScore, severityThreshold,
                    checkId, category,
                    "Reach detection triggered: " + String.format("%.2f", reachScore),
                    Map.of("reachScore", reachScore, "subCheck", "reach"));
        }

        // Sub-check 3: Critical hit manipulation
        float criticalScore = evaluateCriticalHit(reading);
        if (criticalScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, criticalScore, severityThreshold,
                    checkId, category,
                    "Critical hit manipulation triggered: " + String.format("%.2f", criticalScore),
                    Map.of("criticalScore", criticalScore, "subCheck", "criticalHit"));
        }

        // Sub-check 4: Kill Aura detection
        float killAuraScore = evaluateKillAura(reading);
        if (killAuraScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, killAuraScore, severityThreshold,
                    checkId, category,
                    "Kill Aura detection triggered: " + String.format("%.2f", killAuraScore),
                    Map.of("killAuraScore", killAuraScore, "subCheck", "killAura"));
        }

        // Sub-check 5: Combat timing anomaly
        float timingScore = evaluateCombatTiming(reading);
        if (timingScore >= configuration.getAlertThreshold()) {
            return new DetectionResult(true, timingScore, severityThreshold,
                    checkId, category,
                    "Combat timing anomaly triggered: " + String.format("%.2f", timingScore),
                    Map.of("timingScore", timingScore, "subCheck", "timing"));
        }

        // No sub-check triggered - return no violation
        return new DetectionResult(false, 0.0f, 0.0f, checkId, category,
                "Combat within normal parameters", new HashMap<>());
    }

    /**
     * Evaluates aimbot detection - detects aimbot-like targeting behavior.
     *
     * @param reading the combat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateAimbot(Map<String, Object> reading) {
        Double targetX = (Double) reading.get("targetX");
        Double targetY = (Double) reading.get("targetY");
        Double targetZ = (Double) reading.get("targetZ");
        Double playerYaw = (Double) reading.get("playerYaw");
        Double playerPitch = (Double) reading.get("playerPitch");
        Boolean isAttacking = (Boolean) reading.get("isAttacking");

        if (targetX == null || targetY == null || targetZ == null
                || playerYaw == null || playerPitch == null || isAttacking == null) {
            return 0.0f;
        }

        // Calculate angle to target
        double dx = targetX - 0.0; // Assuming player at origin for simplicity
        double dy = targetY - 0.0;
        double dz = targetZ - 0.0;
        double targetAngle = Math.atan2(dx, dz) * Math.toDegrees();

        // Normalize angles
        targetAngle = normalizeAngle(targetAngle);
        playerYaw = normalizeAngle(playerYaw);
        playerPitch = Math.max(-90.0, Math.min(90.0, playerPitch));

        // Calculate yaw and pitch differences
        double yawDiff = Math.abs(targetAngle - playerYaw);
        yawDiff = Math.min(yawDiff, 360.0 - yawDiff);

        double pitchDiff = Math.abs(targetAngle - playerPitch); // Simplified

        // If aiming at target with very small angle - potential aimbot
        if (yawDiff < 2.0 && pitchDiff < 2.0 && isAttacking) {
            // Higher confidence if targeting head or vital areas
            float targetYRatio = targetY / (targetY + 1.0); // Simplified head check
            return Math.min(1.0f, 0.3f + targetYRatio * 0.7f);
        }

        // Moderate aim assistance
        if (yawDiff < 5.0 && isAttacking) {
            return 0.2f;
        }

        return 0.0f;
    }

    /**
     * Evaluates reach detection - detects abnormal attack range.
     *
     * @param reading the combat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateReach(Map<String, Object> reading) {
        Double attackRange = (Double) reading.get("attackRange");
        Double actualDistance = (Double) reading.get("actualDistance");
        Double normalReach = (Double) reading.get("normalReach");

        if (attackRange == null || actualDistance == null || normalReach == null) {
            return 0.0f;
        }

        // If attack range exceeds normal reach significantly
        float ratio = (float) (attackRange / normalReach);
        if (ratio > 1.5f) { // 50% above normal reach
            return Math.min(1.0f, 0.2f + (ratio - 1.5f) * 0.3f);
        }

        // Slightly extended reach
        if (ratio > 1.2f && ratio <= 1.5f) {
            return 0.15f;
        }

        return 0.0f;
    }

    /**
     * Evaluates critical hit manipulation detection.
     *
     * @param reading the combat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateCriticalHit(Map<String, Object> reading) {
        Boolean isCritical = (Boolean) reading.get("isCritical");
        Long lastHitTime = (Long) reading.get("lastHitTime");
        Long expectedCriticalTime = (Long) reading.get("expectedCriticalTime");
        Integer criticalStreak = (Integer) reading.get("criticalStreak");

        if (isCritical == null || lastHitTime == null || expectedCriticalTime == null) {
            return 0.0f;
        }

        // If critical hits are occurring too frequently
        if (criticalStreak != null && criticalStreak > 5) {
            return Math.min(1.0f, 0.2f + (criticalStreak - 5) * 0.12f);
        }

        // If critical timing is suspiciously consistent
        if (lastHitTime != null && expectedCriticalTime != null) {
            long diff = Math.abs(lastHitTime - expectedCriticalTime);
            if (diff < 1000 && isCritical) { // Too consistent
                return 0.4f;
            }
        }

        return 0.0f;
    }

    /**
     * Evaluates kill aura detection - detects automatic attack targeting.
     *
     * @param reading the combat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateKillAura(Map<String, Object> reading) {
        Integer targetsHit = (Integer) reading.get("targetsHit");
        Long attackInterval = (Long) reading.get("attackInterval");
        Boolean autoTarget = (Boolean) reading.get("autoTarget");

        if (targetsHit == null || attackInterval == null || autoTarget == null) {
            return 0.0f;
        }

        // If auto-target is enabled with multiple hits
        if (autoTarget && targetsHit != null && targetsHit > 3) {
            // Confidence based on number of targets
            return Math.min(1.0f, 0.3f + (targetsHit - 3) * 0.15f);
        }

        // If attack interval is suspiciously consistent (auto-fire)
        if (attackInterval != null && attackInterval < 50L) { // Too consistent
            return 0.35f;
        }

        return 0.0f;
    }

    /**
     * Evaluates combat timing anomaly detection.
     *
     * @param reading the combat reading data
     * @return confidence score (0.0 to 1.0)
     */
    private float evaluateCombatTiming(Map<String, Object> reading) {
        Long attackTime1 = (Long) reading.get("attackTime1");
        Long attackTime2 = (Long) reading.get("attackTime2");
        Long attackTime3 = (Long) reading.get("attackTime3");

        if (attackTime1 == null || attackTime2 == null || attackTime3 == null) {
            return 0.0f;
        }

        // Calculate intervals
        long interval1 = attackTime2 - attackTime1;
        long interval2 = attackTime3 - attackTime2;

        // If intervals are extremely consistent (automated)
        if (Math.abs(interval1 - interval2) < 5L) {
            // Very consistent intervals suggest automation
            return 0.55f;
        }

        // If intervals are very short (rapid firing)
        if (interval1 < 20L && interval2 < 20L) {
            return 0.4f;
        }

        return 0.0f;
    }
}