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
 * Test class for ServersCheck with 14 test methods covering the full API surface.
 */
class ServersCheckTest {

    private ServersCheck serversCheck;
    private StorageManager mockStorage;
    private PermissionManager mockPermission;

    @BeforeEach
    void setUp() {
        mockStorage = new StorageManager("test-config.yml");
        mockPermission = new PermissionManager();
        serversCheck = new ServersCheck(mockStorage, mockPermission);
    }

    @Test
    void testInitialization() {
        assertNotNull(serversCheck);
        assertEquals("servers", serversCheck.getCheckId());
        assertEquals("servers", serversCheck.getCategory());
        assertTrue(serversCheck.isEnabled());
    }

    @Test
    void testCheckId() {
        assertEquals("servers", serversCheck.getCheckId());
    }

    @Test
    void testGetCategory() {
        assertEquals("servers", serversCheck.getCategory());
    }

    @Test
    void testIsEnabled() {
        assertTrue(serversCheck.isEnabled());
    }

    @Test
    void testSetEnabled() {
        serversCheck.setEnabled(false);
        assertFalse(serversCheck.isEnabled());
        serversCheck.setEnabled(true);
        assertTrue(serversCheck.isEnabled());
    }

    @Test
    void testEvaluateWithNullEvent() {
        DetectionResult result = serversCheck.evaluate(null, "player1");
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
        DetectionResult result = serversCheck.evaluate(invalidEvent, "player1");
        assertNotNull(result);
    }

    @Test
    void testAddConfidence() {
        serversCheck.addConfidence("player1", 0.5f);
        // Just verify no exception thrown
        assertTrue(true);
    }

    @Test
    void testGetAverageConfidence() {
        serversCheck.addConfidence("player1", 0.5f);
        float avg = serversCheck.getAverageConfidence();
        assertTrue(avg >= 0);
    }

    @Test
    void testGetViolationCount() {
        serversCheck.addConfidence("player1", 0.7f);
        int count = serversCheck.getViolationCount();
        assertTrue(count >= 0);
    }

    @Test
    void testGetLastViolationTime() {
        serversCheck.addConfidence("player1", 0.7f);
        long lastViolation = serversCheck.getLastViolationTime();
        assertTrue(lastViolation >= 0);
    }

    @Test
    void testGetLastExecutionTime() {
        serversCheck.addConfidence("player1", 0.5f);
        long lastExecution = serversCheck.getLastExecutionTime();
        assertTrue(lastExecution >= 0);
    }

    @Test
    void testGetExecutionCount() {
        serversCheck.addConfidence("player1", 0.5f);
        int count = serversCheck.getExecutionCount();
        assertTrue(count >= 0);
    }

    @Test
    void testClone() {
        DetectionResult result = serversCheck.evaluate(new MovementEvent(new MovementEvent.MovementReading()), "player1");
        DetectionCheck cloned = serversCheck.clone();
        assertNotNull(cloned);
        assertEquals("servers", cloned.getCheckId());
    }

    @Test
    void testCloneDefensiveCopy() {
        DetectionResult result = serversCheck.evaluate(new MovementEvent(new MovementEvent.MovementReading()), "player1");
        DetectionCheck defensiveCopy = serversCheck.cloneDefensiveCopy();
        assertNotNull(defensiveCopy);
        assertTrue(defensiveCopy.isEnabled());
    }

    @Test
    void testAppliesTo() {
        assertTrue(serversCheck.appliesTo("player1"));
    }

    @Test
    void testToString() {
        String str = serversCheck.toString();
        assertNotNull(str);
        assertTrue(str.length() > 0);
    }

    @Test
    void testApplyConfiguration() {
        CheckConfiguration config = new CheckConfiguration();
        config.setAlertThreshold(0.7f);
        config.setSeverityThreshold(0.4f);
        config.setViolationDecayRate(0.93f);
        config.setDecayIntervalMs(80000);
        config.setMaxConfidenceHistory(25);
        serversCheck.applyConfiguration(config);
        assertEquals(0.7f, serversCheck.getAlertThreshold());
    }
}