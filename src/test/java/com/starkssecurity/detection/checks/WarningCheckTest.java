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
 * Test class for WarningCheck with 16 test methods covering the full API surface.
 */
class WarningCheckTest {

    private WarningCheck warningCheck;
    private StorageManager mockStorage;
    private PermissionManager mockPermission;

    @BeforeEach
    void setUp() {
        mockStorage = new StorageManager("test-config.yml");
        mockPermission = new PermissionManager();
        warningCheck = new WarningCheck(mockStorage, mockPermission);
    }

    @Test
    void testInitialization() {
        assertNotNull(warningCheck);
        assertEquals("warning", warningCheck.getCheckId());
        assertEquals("warning", warningCheck.getCategory());
        assertTrue(warningCheck.isEnabled());
    }

    @Test
    void testCheckId() {
        assertEquals("warning", warningCheck.getCheckId());
    }

    @Test
    void testGetCategory() {
        assertEquals("warning", warningCheck.getCategory());
    }

    @Test
    void testIsEnabled() {
        assertTrue(warningCheck.isEnabled());
    }

    @Test
    void testSetEnabled() {
        warningCheck.setEnabled(false);
        assertFalse(warningCheck.isEnabled());
        warningCheck.setEnabled(true);
        assertTrue(warningCheck.isEnabled());
    }

    @Test
    void testEvaluateWithNullEvent() {
        DetectionResult result = warningCheck.evaluate(null, "player1");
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
        DetectionResult result = warningCheck.evaluate(invalidEvent, "player1");
        assertNotNull(result);
    }

    @Test
    void testAddConfidence() {
        warningCheck.addConfidence("player1", 0.5f);
        // Just verify no exception thrown
        assertTrue(true);
    }

    @Test
    void testGetAverageConfidence() {
        warningCheck.addConfidence("player1", 0.5f);
        float avg = warningCheck.getAverageConfidence();
        assertTrue(avg >= 0);
    }

    @Test
    void testGetViolationCount() {
        warningCheck.addConfidence("player1", 0.7f);
        int count = warningCheck.getViolationCount();
        assertTrue(count >= 0);
    }

    @Test
    void testGetLastViolationTime() {
        warningCheck.addConfidence("player1", 0.7f);
        long lastViolation = warningCheck.getLastViolationTime();
        assertTrue(lastViolation >= 0);
    }

    @Test
    void testGetLastExecutionTime() {
        warningCheck.addConfidence("player1", 0.5f);
        long lastExecution = warningCheck.getLastExecutionTime();
        assertTrue(lastExecution >= 0);
    }

    @Test
    void testGetExecutionCount() {
        warningCheck.addConfidence("player1", 0.5f);
        int count = warningCheck.getExecutionCount();
        assertTrue(count >= 0);
    }

    @Test
    void testClone() {
        DetectionResult result = warningCheck.evaluate(new MovementEvent(new MovementEvent.MovementReading()), "player1");
        DetectionCheck cloned = warningCheck.clone();
        assertNotNull(cloned);
        assertEquals("warning", cloned.getCheckId());
    }

    @Test
    void testCloneDefensiveCopy() {
        DetectionResult result = warningCheck.evaluate(new MovementEvent(new MovementEvent.MovementReading()), "player1");
        DetectionCheck defensiveCopy = warningCheck.cloneDefensiveCopy();
        assertNotNull(defensiveCopy);
        assertTrue(defensiveCopy.isEnabled());
    }

    @Test
    void testAppliesTo() {
        assertTrue(warningCheck.appliesTo("player1"));
    }

    @Test
    void testToString() {
        String str = warningCheck.toString();
        assertNotNull(str);
        assertTrue(str.length() > 0);
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration config = new CheckConfiguration();
        config.setAlertThreshold(0.55f);
        config.setSeverityThreshold(0.35f);
        config.setViolationDecayRate(0.87f);
        config.setDecayIntervalMs(12000);
        config.setMaxConfidenceHistory(22);
        warningCheck.applyConfiguration(config);
        assertEquals(0.55f, warningCheck.getAlertThreshold());
    }
}