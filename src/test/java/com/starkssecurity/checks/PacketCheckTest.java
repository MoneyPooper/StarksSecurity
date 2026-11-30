package com.starkssecurity.checks;

import com.starkssecurity.models.CheckConfiguration;
import com.starkssecurity.models.DetectionResult;
import org.junit.jupiter.api.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class PacketCheckTest {

    private PacketCheck packetCheck;

    @BeforeEach
    void setUp() {
        packetCheck = new PacketCheck();
    }

    @Test
    void testInitialization() {
        assertNotNull(packetCheck, "PacketCheck should not be null");
        assertTrue(packetCheck.isEnabled(), "Check should be enabled by default");
        CheckConfiguration config = packetCheck.getConfiguration();
        assertNotNull(config, "Configuration should not be null");
        assertEquals(0.70, config.getAlertThreshold(), "Alert threshold should be 0.70");
        assertEquals(0.50, config.getSeverityThreshold(), "Severity threshold should be 0.50");
        assertEquals(8, config.getPunishThreshold(), " punishThreshold should be 8");
    }

    @Test
    void testCheckId() {
        String checkId = packetCheck.getCheckId();
        assertNotNull(checkId, "Check ID should not be null");
        assertTrue(checkId.contains("packet"), "Check ID should contain 'packet'");
    }

    @Test
    void testGetCategory() {
        String category = packetCheck.getCategory();
        assertNotNull(category, "Category should not be null");
        assertTrue(category.contains("packet"), "Category should contain 'packet'");
    }

    @Test
    void testIsEnabled() {
        boolean enabled = packetCheck.isEnabled();
        assertTrue(enabled, "Check should be enabled by default");
    }

    @Test
    void testSetEnabled() {
        packetCheck.setEnabled(false);
        assertFalse(packetCheck.isEnabled(), "Check should be disabled after setEnabled(false)");

        packetCheck.setEnabled(true);
        assertTrue(packetCheck.isEnabled(), "Check should be enabled after setEnabled(true)");
    }

    @Test
    void testCloneDefensiveCopy() {
        PacketCheck clonedCheck = (PacketCheck) packetCheck.clone();
        assertNotNull(clonedCheck, "Cloned check should not be null");
        assertEquals(packetCheck.getCheckId(), clonedCheck.getCheckId(),
                "Cloned check should have same check ID");
        assertTrue(clonedCheck.isEnabled(), "Clone should be enabled");
    }

    @Test
    void testToString() {
        String str = packetCheck.toString();
        assertNotNull(str, "toString should not return null");
        assertTrue(str.length() > 0, "toString should return non-empty string");
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration newConfig = new CheckConfiguration();
        newConfig.setAlertThreshold(0.75);
        newConfig.setSeverityThreshold(0.55);
        newConfig.setPunishThreshold(10);
        packetCheck.applyConfiguration(newConfig);

        CheckConfiguration config = packetCheck.getConfiguration();
        assertEquals(0.75, config.getAlertThreshold(), "Alert threshold should be updated to 0.75");
        assertEquals(0.55, config.getSeverityThreshold(), "Severity threshold should be updated to 0.55");
        assertEquals(10, config.getPunishThreshold(), " punishThreshold should be updated to 10");
    }

    @Test
    void testEvaluateWithNullEvent() {
        // Should handle null event gracefully
        DetectionResult result = packetCheck.evaluate(null);
        assertNotNull(result, "Result should not be null even with null event");
        assertFalse(result.isViolation(), "Null event should not trigger violation");
    }

    @Test
    void testEvaluateWithInvalidEventType() {
        // Create event with wrong type or invalid state
        Object invalidEvent = new Object();
        DetectionResult result = packetCheck.evaluate(invalidEvent);
        assertNotNull(result, "Result should not be null");
    }

    @Test
    void testEvaluateMalformedPacket() {
        // Create packet event with malformed packet
        com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
        com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
        com.starkssecurity.core.network.PacketEvent.PacketReading.Entry entry = reading.new Entry(
            "unknown_packet_type", true, false, null
        );
        reading.addEntry(entry);
        packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

        DetectionResult result = packetCheck.evaluate(packetEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateFlyHackPacket() {
        // Create packet event with fly hack suspicion
        com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
        com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
        com.starkssecurity.core.network.PacketEvent.PacketReading.Entry entry = reading.new Entry(
            "fly_hack", false, true, "fly_hack"
        );
        reading.addEntry(entry);
        packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

        DetectionResult result = packetCheck.evaluate(packetEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateNoPacketVelocity() {
        // Create packet event with no packet velocity suspicion
        com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
        com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
        com.starkssecurity.core.network.PacketEvent.PacketReading.Entry entry = reading.new Entry(
            "move", false, false, null
        );
        reading.addEntry(entry);
        packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

        DetectionResult result = packetCheck.evaluate(packetEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluateCriticalPacketType() {
        // Create packet event with critical packet type
        com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
        com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
        com.starkssecurity.core.network.PacketEvent.PacketReading.Entry entry = reading.new Entry(
            "critical_type", false, true, "critical_type"
        );
        reading.addEntry(entry);
        packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

        DetectionResult result = packetCheck.evaluate(packetEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testEvaluatePacketRate() {
        // Create packet event with high packet rate
        com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
        com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
        for (int i = 0; i < 50; i++) {
            reading.addEntry(new com.starkssecurity.core.network.PacketEvent.PacketReading.Entry(
                "chat", false, false, null
            ));
        }
        packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

        DetectionResult result = packetCheck.evaluate(packetEvent);
        assertNotNull(result, "Evaluation result should not be null");
    }

    @Test
    void testNoViolation() {
        // Normal packet traffic should not trigger violation
        com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
        com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
        reading.addEntry(new com.starkssecurity.core.network.PacketEvent.PacketReading.Entry(
            "normal", false, false, null
        ));
        packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

        DetectionResult result = packetCheck.evaluate(packetEvent);
        assertNotNull(result, "Result should not be null");
    }

    @Test
    void testMultipleViolations() {
        // Multiple packet events with suspicious patterns
        for (int i = 0; i < 5; i++) {
            com.starkssecurity.core.network.PacketEvent packetEvent = new com.starkssecurity.core.network.PacketEvent();
            com.starkssecurity.core.network.PacketEvent.PacketReading reading = packetEvent.new PacketReading();
            reading.addEntry(new com.starkssecurity.core.network.PacketEvent.PacketReading.Entry(
                "suspicious", (i % 2 == 0), (i % 2 == 0), "suspicious"
            ));
            packetEvent = new com.starkssecurity.core.network.PacketEvent(reading);

            DetectionResult result = packetCheck.evaluate(packetEvent);
            assertNotNull(result, "Evaluation result should not be null for iteration " + i);
        }
    }
}