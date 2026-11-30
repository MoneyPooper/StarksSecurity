package com.starkssecurity.core.alert;

import com.starkssecurity.core.detection.results.DetectionResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AlertAPIImplTest {

    private com.starkssecurity.core.alert.AlertManager alertManager;
    private com.starkssecurity.core.alert.AlertAPIImpl alertApi;

    @BeforeEach
    void setUp() {
        alertManager = new com.starkssecurity.core.alert.AlertManager();
        alertApi = new com.starkssecurity.core.alert.AlertAPIImpl(alertManager);
    }

    @Test
    void testSendAlert() {
        assertDoesNotThrow(() -> alertApi.sendAlert("testPlayer", "testCheck", 0.75),
                "sendAlert should not throw");
    }

    @Test
    void testGetAlertContext() {
        var context = alertApi.getAlertContext("testPlayer", "testCheck");
        assertNotNull(context, "Should return alert context");
    }

    @Test
    void testIsOnCooldown() {
        assertFalse(alertApi.isOnCooldown("testPlayer", "testCheck"),
                "New player should not be on cooldown");
    }

    @Test
    void testGetRemainingCooldown() {
        long remaining = alertApi.getRemainingCooldown("testPlayer", "testCheck");
        assertEquals(0, remaining, "New player should have 0 remaining cooldown");
    }

    @Test
    void testGetTotalAlertsSent() {
        long total = alertApi.getTotalAlertsSent();
        assertEquals(0, total, "New alert manager should have 0 total alerts");
    }

    @Test
    void testGetAlertsForCheck() {
        var alerts = alertApi.getAlertsForCheck("testCheck");
        assertNotNull(alerts, "Should return alerts for check");
    }

    @Test
    void testReloadConfig() {
        assertDoesNotThrow(alertApi::reloadConfig, "reloadConfig should not throw");
    }

    @Test
    void testHasStaffPermission() {
        assertFalse(alertApi.hasStaffPermission("testPlayer"),
                "Regular player should not have staff permission");
    }
}