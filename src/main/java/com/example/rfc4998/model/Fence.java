package com.example.rfc4998.model;

import java.util.List;
public class Fence {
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
    
    
 // thêm class con để map {lat,lon}
    public static class Center {
        public double lat;
        public double lon;
    }
    public Center center;
}