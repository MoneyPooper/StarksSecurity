package com.starkssecurity.api.impl;

import com.starkssecurity.api.DetectionCheckAPI;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;

import java.util.Collection;

/**
 * DetectionCheckAPIImpl - Implementation of DetectionCheckAPI that delegates
 * to the internal DetectionCheck class.
 */
public class DetectionCheckAPIImpl implements DetectionCheckAPI {

    private final DetectionCheck check;

    public DetectionCheckAPIImpl(DetectionCheck check) {
        this.check = check;
    }

    @Override
    public String getCheckId() {
        return check.getCheckId();
    }

    @Override
    public String getCategory() {
        return check.getCategory();
    }

    @Override
    public boolean isEnabled() {
        return check.isEnabled();
    }

    @Override
    public void setEnabled(boolean enabled) {
        check.setEnabled(enabled);
    }

    @Override
    public DetectionResult evaluate(Object event) {
        return check.evaluate(event);
    }

    @Override
    public boolean appliesTo(Object event) {
        return check.appliesTo(event);
    }

    @Override
    public com.starkssecurity.core.detection.CheckConfiguration getConfiguration() {
        return check.getConfiguration();
    }

    @Override
    public void addConfidence(double confidence) {
        check.addConfidence(confidence);
    }

    @Override
    public double getAverageConfidence() {
        return check.getAverageConfidence();
    }

    @Override
    public int getViolationCount() {
        return check.getViolationCount();
    }

    @Override
    public long getLastViolationTime() {
        return check.getLastViolationTime();
    }

    @Override
    public java.util.Collection<Double> getConfidenceHistory() {
        return check.getConfidenceHistory();
    }

    @Override
    public long getLastExecutionTime() {
        return check.getLastExecutionTime();
    }

    @Override
    public int getExecutionCount() {
        return check.getExecutionCount();
    }

    @Override
    public DetectionCheckAPI clone() {
        // Defensive copy - create new check with same configuration but fresh state
        DetectionCheck cloned = new DetectionCheck(
                check.getCheckId(),
                check.getCategory(),
                check.isEnabled()
        );
        // Copy configuration
        CheckConfiguration config = check.getConfiguration();
        if (config != null) {
            cloned.setConfiguration(new CheckConfiguration(
                    config.getCheckId(),
                    config.getName(),
                    config.getCategory()
            ));
            cloned.getConfiguration().setAlertThreshold(config.getAlertThreshold());
            cloned.getConfiguration().setSeverityThreshold(config.getSeverityThreshold());
            cloned.getConfiguration().setPunishThreshold(config.getPunishThreshold());
            cloned.getConfiguration().setViolationDecayRate(config.getViolationDecayRate());
            cloned.getConfiguration().setDecayIntervalMs(config.getDecayIntervalMs());
            cloned.getConfiguration().setMaxConfidenceHistory(config.getMaxConfidenceHistory());
        }
        return new DetectionCheckAPIImpl(cloned);
    }
}