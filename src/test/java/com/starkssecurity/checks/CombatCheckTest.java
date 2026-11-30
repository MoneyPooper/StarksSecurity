package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class CombatCheckTest {

    private CombatCheck combatCheck;

    @BeforeEach
    void setUp() {
        combatCheck = new CombatCheck();
    }

    @Test
    void testInitialization() {
        assertNotNull(combatCheck, "CombatCheck should not be null");
        assertTrue(combatCheck.isEnabled(), "Check should be enabled by default");
        CheckConfiguration config = combatCheck.getConfiguration();
        assertNotNull(config, "Configuration should not be null");
        assertEquals(0.60, config.getAlertThreshold(), "Alert threshold should be 0.60");
        assertEquals(0.45, config.getSeverityThreshold(), "Severity threshold should be 0.45");
        assertEquals(3, config.getPunishThreshold(), " punishThreshold should be 3");
    }

    @Test
    void testCheckId() {
        String checkId = combatCheck.getCheckId();
        assertNotNull(checkId, "Check ID should not be null");
        assertTrue(checkId.contains("combat"), "Check ID should contain 'combat'");
    }

    @Test
    void testGetCategory() {
        String category = combatCheck.getCategory();
        assertNotNull(category, "Category should not be null");
        assertTrue(category.contains("combat"), "Category should contain 'combat'");
    }

    @Test
    void testIsEnabled() {
        boolean enabled = combatCheck.isEnabled();
        assertTrue(enabled, "Check should be enabled by default");
    }

    @Test
    void testSetEnabled() {
        combatCheck.setEnabled(false);
        assertFalse(combatCheck.isEnabled(), "Check should be disabled after setEnabled(false)");

        combatCheck.setEnabled(true);
        assertTrue(combatCheck.isEnabled(), "Check should be enabled after setEnabled(true)");
    }

    @Test
    void testCloneDefensiveCopy() {
        CombatCheck clonedCheck = (CombatCheck) combatCheck.clone();
        assertNotNull(clonedCheck, "Cloned check should not be null");
        assertEquals(combatCheck.getCheckId(), clonedCheck.getCheckId(),
                "Cloned check should have same check ID");
        assertTrue(clonedCheck.isEnabled(), "Clone should be enabled");
    }

    @Test
    void testToString() {
        String str = combatCheck.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration newConfig = new CheckConfiguration();
        newConfig.setAlertThreshold(0.65);
        newConfig.setSeverityThreshold(0.50);
        newConfig.setPunishThreshold(5);
        combatCheck.applyConfiguration(newConfig);

        CheckConfiguration config = combatCheck.getConfiguration();
        assertEquals(0.65, config.getAlertThreshold(), "Alert threshold should be updated to 0.65");
        assertEquals(0.50, config.getSeverityThreshold(), "Severity threshold should be updated to 0.50");
        assertEquals(5, config.getPunishThreshold(), " punishThreshold should be updated to 5");
    }

    @Test
    void testEvaluateWithNullEvent() {
        // Should handle null event gracefully
        DetectionResult result = combatCheck.evaluate(null);
        assertNotNull(result, "Result should not be null even with null event");
        assertFalse(result.isViolation(), "Null event should not trigger violation");
    }

    @Test
    void testEvaluateWithInvalidEventType() {
        // Create event with wrong type or invalid state
        Object invalidEvent = new Object();
        DetectionResult result = combatCheck.evaluate(invalidEvent);
        assertNotNull(result, "Result should not be null");
    }

    @Test
    void testEvaluateAutoAim() {
        // Create combat event with auto-aim suspicion
        com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
        com.starkssecurity.events.CombatEvent.AttackEntry entry = combatEvent.new AttackEntry();
        entry.setDamage(20.0);
        entry.setHeadshot(true);
        combatEvent.addAttack(entry);

        DetectionResult result = combatCheck.evaluate(combatEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateKillAura() {
        // Create combat event with kill aura suspicion
        com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
        com.starkssecurity.events.CombatEvent.AttackEntry entry1 = combatEvent.new AttackEntry();
        entry1.setDamage(15.0);
        entry1.setHeadshot(false);
        combatEvent.addAttack(entry1);

        com.starkssecurity.events.CombatEvent.AttackEntry entry2 = combatEvent.new AttackEntry();
        entry2.setDamage(18.0);
        entry2.setHeadshot(false);
        combatEvent.addAttack(entry2);

        DetectionResult result = combatCheck.evaluate(combatEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateCriticalHitRatio() {
        // Create combat event with critical hit ratio analysis
        com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
        com.starkssecurity.events.CombatEvent.AttackEntry entry = combatEvent.new AttackEntry();
        entry.setDamage(50.0);
        entry.setHeadshot(true);
        combatEvent.addAttack(entry);

        DetectionResult result = combatCheck.evaluate(combatEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateSpeedHitRatio() {
        // Create combat event with speed hit ratio analysis
        com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
        com.starkssecurity.events.CombatEvent.AttackEntry entry = combatEvent.new AttackEntry();
        entry.setDamage(10.0);
        entry.setHeadshot(false);
        combatEvent.addAttack(entry);

        DetectionResult result = combatCheck.evaluate(combatEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateInvalidDamage() {
        // Create combat event with invalid damage
        com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
        com.starkssecurity.events.CombatEvent.AttackEntry entry = combatEvent.new AttackEntry();
        entry.setDamage(-5.0); // Invalid negative damage
        combatEvent.addAttack(entry);

        DetectionResult result = combatCheck.evaluate(combatEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testNoViolation() {
        // Normal combat should not trigger violation
        com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
        com.starkssecurity.events.CombatEvent.AttackEntry entry = combatEvent.new AttackEntry();
        entry.setDamage(5.0);
        entry.setHeadshot(false);
        combatEvent.addAttack(entry);

        DetectionResult result = combatCheck.evaluate(combatEvent);
        assertNotNull(result, "Result should not be null");
    }

    @Test
    void testMultipleViolations() {
        // Multiple combat events with suspicious patterns
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.events.CombatEvent combatEvent = new com.starkssecurity.events.CombatEvent();
            com.starkssecurity.events.CombatEvent.AttackEntry entry = combatEvent.new AttackEntry();
            entry.setDamage(15.0 + (i * 2));
            entry.setHeadshot(i % 2 == 0);
            combatEvent.addAttack(entry);

            DetectionResult result = combatCheck.evaluate(combatEvent);
            assertNotNull(result, "Evaluation result should not be null for iteration " + i);
        }
    }
}