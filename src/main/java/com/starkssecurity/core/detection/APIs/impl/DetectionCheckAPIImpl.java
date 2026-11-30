package com.starkssecurity.core.detection.APIs.impl;

import com.starkssecurity.core.detection.APIs.DetectionCheckAPI;
import com.starkssecurity.core.detection.checks.DetectionCheck;
import com.starkssecurity.core.detection.results.DetectionResult;

/**
 * DetectionCheckAPIImpl - Implementation delegating to DetectionCheck
 * with full getter delegation and clone() defensive copy.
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
    public CheckConfiguration getConfiguration() {
        return check.getConfiguration();
    }

    @Override
    public void setConfiguration(CheckConfiguration configuration) {
        check.setConfiguration(configuration);
    }

    @Override
    public void addConfidence(double confidence) {
        check.addConfidence(confidence);
    }

    @Override
    public double getAverageConfidence() {
        // Return average from the check's confidence history
        // In a full implementation, would access the check's internal state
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
    public java.util.List<Double> getConfidenceHistory() {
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
    public DetectionCheck clone() {
        // Defensive copy - create a new check and copy configuration
        DetectionCheck cloned = check.clone();
        return cloned;
    }
}