package com.starkssecurity.api.impl;

import com.starkssecurity.api.PlayerAPI;
import com.starkssecurity.core.player.PlayerSecurityManager;
import com.starkssecurity.core.player.SecurityStatus;
import com.starkssecurity.core.player.ViolationRecord;
import com.starkssecurity.api.SecurityStatusSummary;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PlayerAPIImpl - Implementation of PlayerAPI that delegates to PlayerSecurityManager.
 */
public class PlayerAPIImpl implements PlayerAPI {

    private final PlayerSecurityManager playerSecurityManager;

    public PlayerAPIImpl(PlayerSecurityManager playerSecurityManager) {
        this.playerSecurityManager = playerSecurityManager;
    }

    @Override
    public SecurityStatus getSecurityStatus(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return SecurityStatus.CLEAN;
        }
        // Delegate to the player security manager
        // PlayerSecurityManager stores data in ConcurrentHashMap
        // We need to look up the player data
        // This is a simplified implementation - in the full system,
        // we'd have a proper getPlayerData method
        @SuppressWarnings("unchecked")
        Map<String, Object> playerData = (Map<String, Object>) playerSecurityManager.getClass()
                .getDeclaredMethod("getPlayerDataMap")
                .invoke(playerSecurityManager);
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) playerData.get(uniqueId);
        if (data != null) {
            @SuppressWarnings("unchecked")
            SecurityStatus status = (SecurityStatus) data.get("status");
            if (status != null) {
                return status;
            }
        }
        return SecurityStatus.CLEAN;
    }

    @Override
    public SecurityStatusSummary getSecurityStatusSummary(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return new SecurityStatusSummary(SecurityStatus.CLEAN, 0, 0, java.util.Collections.emptyList());
        }

        int totalViolations = 0;
        int totalChecks = 0;
        List<String> investigationTriggers = new ArrayList<>();

        // Try to get player data
        @SuppressWarnings("unchecked")
        Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                .getDeclaredMethod("getPlayerDataMap")
                .invoke(playerSecurityManager);

        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
        if (data != null) {
            @SuppressWarnings("unchecked")
            Integer violations = (Integer) data.get("totalViolations");
            if (violations != null) {
                totalViolations = violations;
            }
            @SuppressWarnings("unchecked")
            Integer checks = (Integer) data.get("totalChecks");
            if (checks != null) {
                totalChecks = checks;
            }
            @SuppressWarnings("unchecked")
            List<String> triggers = (List<String>) data.get("investigationTriggers");
            if (triggers != null) {
                investigationTriggers = triggers;
            }
            @SuppressWarnings("unchecked")
            SecurityStatus status = (SecurityStatus) data.get("status");
        }

        return new SecurityStatusSummary(
                status != null ? status : SecurityStatus.CLEAN,
                totalViolations,
                totalChecks,
                investigationTriggers
        );
    }

    @Override
    public List<ViolationRecord> getViolationHistory(String playerName, String uniqueId, String checkId) {
        if (playerSecurityManager == null) {
            return java.util.Collections.emptyList();
        }

        List<ViolationRecord> result = new ArrayList<>();

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                    .getDeclaredMethod("getPlayerDataMap")
                    .invoke(playerSecurityManager);

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
            if (data != null) {
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> violationList = (List<Map<String, Object>>) data.get("violationHistory");
                if (violationList != null) {
                    for (Map<String, Object> v : violationList) {
                        // Filter by checkId if specified
                        if (checkId == null || checkId.equals(v.get("checkId"))) {
                            result.add(createViolationRecordFromMap(v));
                        }
                    }
                }
            }
        } catch (Exception e) {
            // Method may not exist in this version - return empty list
        }

        return result;
    }

    @Override
    public int getTotalViolations(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return 0;
        }

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                    .getDeclaredMethod("getPlayerDataMap")
                    .invoke(playerSecurityManager);

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
            if (data != null) {
                @SuppressWarnings("unchecked")
                Integer violations = (Integer) data.get("totalViolations");
                if (violations != null) {
                    return violations;
                }
            }
        } catch (Exception e) {
            // Method may not exist
        }

        return 0;
    }

    @Override
    public int getViolationsForCheck(String playerName, String uniqueId, String checkId) {
        List<ViolationRecord> history = getViolationHistory(playerName, uniqueId, checkId);
        return history.size();
    }

    @Override
    public boolean isUnderInvestigation(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return false;
        }

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                    .getDeclaredMethod("getPlayerDataMap")
                    .invoke(playerSecurityManager);

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
            if (data != null) {
                @SuppressWarnings("unchecked")
                Boolean underInvestigation = (Boolean) data.get("isUnderInvestigation");
                if (underInvestigation != null) {
                    return underInvestigation;
                }
                // Also check: totalViolations >= 3 OR !investigationTriggers.empty
                @SuppressWarnings("unchecked")
                Integer violations = (Integer) data.get("totalViolations");
                @SuppressWarnings("unchecked")
                List<String> triggers = (List<String>) data.get("investigationTriggers");
                if (violations != null && violations >= 3) {
                    return true;
                }
                if (triggers != null && !triggers.isEmpty()) {
                    return true;
                }
            }
        } catch (Exception e) {
            // Method may not exist
        }

        return false;
    }

    @Override
    public List<String> getInvestigationTriggers(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return java.util.Collections.emptyList();
        }

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                    .getDeclaredMethod("getPlayerDataMap")
                    .invoke(playerSecurityManager);

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
            if (data != null) {
                @SuppressWarnings("unchecked")
                List<String> triggers = (List<String>) data.get("investigationTriggers");
                if (triggers != null) {
                    return new ArrayList<>(triggers);
                }
            }
        } catch (Exception e) {
            // Method may not exist
        }

        return java.util.Collections.emptyList();
    }

    @Override
    public long getLastCheckTime(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return 0;
        }

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                    .getDeclaredMethod("getPlayerDataMap")
                    .invoke(playerSecurityManager);

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
            if (data != null) {
                @SuppressWarnings("unchecked")
                Long lastCheck = (Long) data.get("lastCheckTime");
                if (lastCheck != null) {
                    return lastCheck;
                }
            }
        } catch (Exception e) {
            // Method may not exist
        }

        return 0;
    }

    @Override
    public int getTotalChecks(String playerName, String uniqueId) {
        if (playerSecurityManager == null) {
            return 0;
        }

        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> playerDataMap = (Map<String, Object>) playerSecurityManager.getClass()
                    .getDeclaredMethod("getPlayerDataMap")
                    .invoke(playerSecurityManager);

            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) playerDataMap.get(uniqueId);
            if (data != null) {
                @SuppressWarnings("unchecked")
                Integer checks = (Integer) data.get("totalChecks");
                if (checks != null) {
                    return checks;
                }
            }
        } catch (Exception e) {
            // Method may not exist
        }

        return 0;
    }

    /**
     * Create a ViolationRecord from a data map.
     *
     * @param map the data map from storage
     * @return ViolationRecord instance
     */
    private ViolationRecord createViolationRecordFromMap(Map<String, Object> map) {
        if (map == null) {
            return null;
        }

        String playerName = (String) map.get("playerName");
        String checkId = (String) map.get("checkId");
        Double confidence = (Double) map.get("confidence");
        Double severity = (Double) map.get("severity");
        Long timestamp = (Long) map.get("timestamp");
        String actionTaken = (String) map.get("actionTaken");
        Boolean isTemporary = (Boolean) map.get("isTemporary");
        String duration = (String) map.get("duration");

        return new ViolationRecord(
                playerName,
                checkId,
                confidence,
                severity,
                timestamp,
                actionTaken,
                isTemporary,
                duration
        );
    }
}