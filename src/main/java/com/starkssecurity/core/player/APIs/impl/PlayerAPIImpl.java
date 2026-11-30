package com.starkssecurity.core.player.APIs.impl;

import com.starkssecurity.core.player.APIs.PlayerAPI;
import com.starkssecurity.core.detection.results.DetectionResult;
import com.starkssecurity.core.player.Player;
import org.bukkit.entity.Player as BukkitPlayer;

import java.util.*;

/**
 * PlayerAPIImpl - Implementation delegating to PlayerSecurityManager
 * with getSecurityStatus(), getSecurityStatusSummary(), getViolationHistory(),
 * getTotalViolations(), getViolationsForCheck(), isUnderInvestigation(),
 * getInvestigationTriggers(), getLastCheckTime(), getTotalChecks()
 */
public class PlayerAPIImpl implements PlayerAPI {

    private final com.starkssecurity.player.PlayerSecurityManager playerSecurityManager;

    public PlayerAPIImpl(com.starkssecurity.player.PlayerSecurityManager playerSecurityManager) {
        this.playerSecurityManager = playerSecurityManager;
    }

    @Override
    public SecurityStatusSummary getSecurityStatus(String playerUniqueId) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.getSecurityStatus(playerUniqueId);
        }
        return new com.starkssecurity.core.detection.results.SecurityStatusSummary(
                "clean", 0, 0, 0, false);
    }

    @Override
    public String getSecurityStatusSummary(String playerUniqueId) {
        SecurityStatusSummary summary = getSecurityStatus(playerUniqueId);
        return summary.getStatusDescription();
    }

    @Override
    public SecurityStatusSummary getSecurityStatus(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return new com.starkssecurity.core.detection.results.SecurityStatusSummary(
                    "offline", 0, 0, 0, false);
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getSecurityStatus(playerUniqueId);
    }

    @Override
    public String getSecurityStatusSummary(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return "Player is offline or null";
        }
        SecurityStatusSummary summary = getSecurityStatus(bukkitPlayer);
        return summary.getStatusDescription();
    }

    @Override
    public java.util.List<DetectionResult> getViolationHistory(String playerUniqueId, String checkType) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.getViolationHistory(playerUniqueId, checkType);
        }
        return new java.util.ArrayList<>();
    }

    @Override
    public java.util.List<DetectionResult> getViolationHistory(BukkitPlayer bukkitPlayer, String checkType) {
        if (bukkitPlayer == null) {
            return new java.util.ArrayList<>();
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getViolationHistory(playerUniqueId, checkType);
    }

    @Override
    public int getTotalViolations(String playerUniqueId) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.getTotalViolations(playerUniqueId);
        }
        return 0;
    }

    @Override
    public int getTotalViolations(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return 0;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getTotalViolations(playerUniqueId);
    }

    @Override
    public int getTotalChecks(String playerUniqueId) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.getTotalChecks(playerUniqueId, "movement")
                    + playerSecurityManager.getTotalChecks(playerUniqueId, "combat")
                    + playerSecurityManager.getTotalChecks(playerUniqueId, "packet")
                    + playerSecurityManager.getTotalChecks(playerUniqueId, "chat");
        }
        return 0;
    }

    @Override
    public int getTotalChecks(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return 0;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getTotalChecks(playerUniqueId);
    }

    @Override
    public boolean isUnderInvestigation(String playerUniqueId) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.isUnderInvestigation(playerUniqueId);
        }
        return false;
    }

    @Override
    public boolean isUnderInvestigation(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return false;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return isUnderInvestigation(playerUniqueId);
    }

    @Override
    public java.util.List<String> getInvestigationTriggers(String playerUniqueId) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.getInvestigationTriggers(playerUniqueId);
        }
        return new java.util.ArrayList<>();
    }

    @Override
    public java.util.List<String> getInvestigationTriggers(BukkitPlayer bukkitPlayer) {
        if (bukkitPlayer == null) {
            return new java.util.ArrayList<>();
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getInvestigationTriggers(playerUniqueId);
    }

    @Override
    public long getLastCheckTime(String playerUniqueId, String checkType) {
        if (playerSecurityManager != null) {
            return playerSecurityManager.getLastCheckTime(playerUniqueId, checkType);
        }
        return 0;
    }

    @Override
    public long getLastCheckTime(BukkitPlayer bukkitPlayer, String checkType) {
        if (bukkitPlayer == null) {
            return 0;
        }
        String playerUniqueId = bukkitPlayer.getUniqueId().toString();
        return getLastCheckTime(playerUniqueId, checkType);
    }
}