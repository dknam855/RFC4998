package com.example.rfc4998.model;

import java.util.List;
/*public class Fence {
    public String id;           // uuid hoặc timestamp
    public String name;
    public String type;         // "circle" | "polygon"
    // circle fields:
    public double centerLat;
    public double centerLon;
    public double radiusMeters;
    // polygon fields:
    public List<Point> points;

    public static class Point { public double lat; public double lon; }
}*/
public class FenceAlarmUpdate {
    public String type = "FENCE_ALARM"; // để frontend dễ phân biệt
    public String imei;
    public double lat;
    public double lon;
    public String eventType; // "ENTER" hoặc "LEAVE"
    public String fenceId;
    public String fenceName; // optional
    public long timestamp; // epoch seconds

    public FenceAlarmUpdate() {}

    public FenceAlarmUpdate(String imei, double lat, double lon,
                            String eventType, String fenceId, String fenceName, long timestamp) {
        this.imei = imei;
        this.lat = lat;
        this.lon = lon;
        this.eventType = eventType;
        this.fenceId = fenceId;
        this.fenceName = fenceName;
        this.timestamp = timestamp;
    }
}