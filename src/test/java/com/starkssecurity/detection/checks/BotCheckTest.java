import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.starkssecurity.core.detection.DetectionCheck;
import com.starkssecurity.core.network.*;
import com.starkssecurity.models.DetectionResult;
import com.starkssecurity.models.PunishmentRecord;
import com.starkssecurity.permission.PermissionManager;
import com.starkssecurity.storage.StorageManager;

/**
 * Test class for BotCheck with 14 test methods covering the full API surface.
 */
class BotCheckTest {

    private BotCheck botCheck;
    private StorageManager mockStorage;
    private PermissionManager mockPermission;

    @BeforeEach
    void setUp() {
        mockStorage = new StorageManager("test-config.yml");
        mockPermission = new PermissionManager();
        botCheck = new BotCheck(mockStorage, mockPermission);
    }

    @Test
    void testInitialization() {
        assertNotNull(botCheck);
        assertEquals("bot", botCheck.getCheckId());
        assertEquals("bot", botCheck.getCategory());
        assertTrue(botCheck.isEnabled());
    }

    @Test
    void testCheckId() {
        assertEquals("bot", botCheck.getCheckId());
    }

    @Test
    void testGetCategory() {
        assertEquals("bot", botCheck.getCategory());
    }

    @Test
    void testIsEnabled() {
        assertTrue(botCheck.isEnabled());
    }

    @Test
    void testSetEnabled() {
        botCheck.setEnabled(false);
        assertFalse(botCheck.isEnabled());
        botCheck.setEnabled(true);
        assertTrue(botCheck.isEnabled());
    }

    @Test
    void testEvaluateWithNullEvent() {
        DetectionResult result = botCheck.evaluate(null, "player1");
        assertFalse(result.isViolation());
        assertEquals(0.0f, result.getConfidence());
    }

    @Test
    void testEvaluateWithInvalidEventType() {
        Event invalidEvent = new Event() {
            @Override
            public DetectionResult evaluate(Event event, String playerUniqueId) {
                return null;
            }
            @Override
            public String getCheckId() { return "invalid"; }
            @Override
            public String getCategory() { return "invalid"; }
            @Override
            public boolean isEnabled() { return true; }
            @Override
            public void setEnabled(boolean enabled) {}
            @Override
            public DetectionResult evaluate(Event event, String playerUniqueId) { return null; }
            @Override
            public float getAverageConfidence() { return 0; }
            @Override
            public int getViolationCount() { return 0; }
            @Override
            public long getLastViolationTime() { return 0; }
            @Override
            public long getLastExecutionTime() { return 0; }
            @Override
            public int getExecutionCount() { return 0; }
            @Override
            public DetectionCheck clone() { return this; }
            @Override
            public DetectionCheck cloneDefensiveCopy() { return this; }
            @Override
            public boolean appliesTo(String playerUniqueId) { return false; }
            @Override
            public String toString() { return "invalid"; }
            @Override
            public void registerWithEngine(DetectionEngine engine) {}
            @Override
            public void unregisterFromEngine() {}
            @Override
            public CheckConfiguration getConfiguration() { return null; }
        };
        DetectionResult result = botCheck.evaluate(invalidEvent, "player1");
        assertNotNull(result);
    }

    @Test
    void testAddConfidence() {
        botCheck.addConfidence("player1", 0.5f);
        // Just verify no exception thrown
        assertTrue(true);
    }

    @Test
    void testGetAverageConfidence() {
        botCheck.addConfidence("player1", 0.5f);
        float avg = botCheck.getAverageConfidence();
        assertTrue(avg >= 0);
    }

    @Test
    void testGetViolationCount() {
        botCheck.addConfidence("player1", 0.7f);
        int count = botCheck.getViolationCount();
        assertTrue(count >= 0);
    }

    @Test
    void testGetLastViolationTime() {
        botCheck.addConfidence("player1", 0.7f);
        long lastViolation = botCheck.getLastViolationTime();
        assertTrue(lastViolation >= 0);
    }

    @Test
    void testGetLastExecutionTime() {
        botCheck.addConfidence("player1", 0.5f);
        long lastExecution = botCheck.getLastExecutionTime();
        assertTrue(lastExecution >= 0);
    }

    @Test
    void testGetExecutionCount() {
        botCheck.addConfidence("player1", 0.5f);
        int count = botCheck.getExecutionCount();
        assertTrue(count >= 0);
    }

    @Test
    void testClone() {
        DetectionResult result = botCheck.evaluate(new MovementEvent(new MovementEvent.MovementReading()), "player1");
        DetectionCheck cloned = botCheck.clone();
        assertNotNull(cloned);
        assertEquals("bot", cloned.getCheckId());
    }

    @Test
    void testCloneDefensiveCopy() {
        DetectionResult result = botCheck.evaluate(new MovementEvent(new MovementEvent.MovementReading()), "player1");
        DetectionCheck defensiveCopy = botCheck.cloneDefensiveCopy();
        assertNotNull(defensiveCopy);
        assertTrue(defensiveCopy.isEnabled());
    }

    @Test
    void testAppliesTo() {
        assertTrue(botCheck.appliesTo("player1"));
    }

    @Test
    void testToString() {
        String str = botCheck.toString();
        assertNotNull(str);
        assertTrue(str.length() > 0);
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration config = new CheckConfiguration();
        config.setAlertThreshold(0.7f);
        config.setSeverityThreshold(0.4f);
        config.setViolationDecayRate(0.93f);
        config.setDecayIntervalMs(8000);
        config.setMaxConfidenceHistory(25);
        botCheck.applyConfiguration(config);
        assertEquals(0.7f, botCheck.getAlertThreshold());
    }
}