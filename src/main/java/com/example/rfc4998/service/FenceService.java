package com.example.rfc4998.service;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Service;

import com.example.rfc4998.model.Fence;

@Service
public class FenceService {
    // store fences in-memory
    private final Map<String, Fence> fences = new ConcurrentHashMap<>();

    // track per-device which fence ids it's currently inside
    private final Map<String, Set<String>> deviceInside = new ConcurrentHashMap<>();

    // nhớ thời điểm phát cảnh báo gần nhất cho mỗi thiết bị-fence
    private final Map<String, Long> lastAlarmTimes = new ConcurrentHashMap<>();

    private static final long REPEAT_INTERVAL = 30; // 30 giây xuất STILL_OUTSIDE
    private static final boolean ENABLE_REPEAT_OUTSIDE = true; // Cho phép bật tat 30giay sẽ xuất STILL_OUTSIDE

    public Collection<Fence> list() { return fences.values(); }

    public Fence save(Fence f) {
        if (f.id == null) f.id = UUID.randomUUID().toString();
        fences.put(f.id, f);
        
     // Log chi tiết
        if ("polygon".equalsIgnoreCase(f.type) && f.points != null) {
            System.out.println("Fence saved: type=polygon id=" + f.id + " name=" + f.name);
            for (int i = 0; i < f.points.size(); i++) {
                Fence.Point p = f.points.get(i);
                System.out.printf("   point[%d] = (lat=%.6f, lon=%.6f)%n", i, p.lat, p.lon);
            }
        } else if ("circle".equalsIgnoreCase(f.type)) {
        	if (f.centerLat == 0 && f.centerLon == 0 && f.center != null) {
                f.centerLat = f.center.lat;
                f.centerLon = f.center.lon;
            }
        } else {
            System.out.println("Fence saved: " + f);
        }
        
       
        return f;
    }

    public Fence get(String id){ return fences.get(id); }

    // main check: returns set of fence ids the point is inside
    public Set<String> insideFences(double lat, double lon){
        Set<String> res = new HashSet<>();
        for (Fence f : fences.values()){
            if ("circle".equalsIgnoreCase(f.type)){
                if (pointInCircle(lat, lon, f.centerLat, f.centerLon, f.radiusMeters)) res.add(f.id);
            } else if ("polygon".equalsIgnoreCase(f.type)){
                if (pointInPolygon(lat, lon, f.points)) res.add(f.id);
            }
        }
        return res;
    }

    // Haversine distance in meters
    private static double haversineMeters(double lat1, double lon1, double lat2, double lon2){
        final int R = 6371000;
        double dLat = Math.toRadians(lat2-lat1);
        double dLon = Math.toRadians(lon2-lon1);
        double a = Math.sin(dLat/2)*Math.sin(dLat/2) +
                   Math.cos(Math.toRadians(lat1))*Math.cos(Math.toRadians(lat2)) *
                   Math.sin(dLon/2)*Math.sin(dLon/2);
        double c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
        return R * c;
    }

    private boolean pointInCircle(double lat, double lon, double centerLat, double centerLon, double radiusMeters){
        double d = haversineMeters(lat, lon, centerLat, centerLon);
        System.out.printf("DEBUG distance=%.2f m (point=%.6f,%.6f center=%.6f,%.6f radius=%.2f)%n",
                d, lat, lon, centerLat, centerLon, radiusMeters);
        return d <= radiusMeters + 1e-6;
    }

    // Ray casting algorithm for polygon. points given as Fence.Point
    private boolean pointInPolygon(double lat, double lon, List<Fence.Point> polygon){
        if (polygon == null || polygon.size() < 3) return false;
        boolean inside = false;
        for (int i = 0, j = polygon.size()-1; i < polygon.size(); j = i++){
            double xi = polygon.get(i).lon, yi = polygon.get(i).lat;
            double xj = polygon.get(j).lon, yj = polygon.get(j).lat;
            // check edge intersects with ray to the right of point
            boolean intersect = ((yi>lat) != (yj>lat)) &&
                (lon < (xj - xi) * (lat - yi) / (yj - yi + 0.0) + xi);
            if (intersect) inside = !inside;
        }
        return inside;
    }

    // call when new position arrives for device
    // returns list of events: "ENTER:fenceId", "LEAVE:fenceId", "STILL_OUTSIDE:fenceId"
    public List<String> checkEventsForDevice(String imei, double lat, double lon){
        Set<String> wasInside = deviceInside.getOrDefault(imei, new HashSet<>());
        Set<String> nowInside = insideFences(lat, lon);
        List<String> events = new ArrayList<>();

        // entered = nowInside - wasInside
        for (String fid : nowInside){
            if (!wasInside.contains(fid)){
                events.add("ENTER:" + fid);
            }
        }
        // left = wasInside - nowInside
        for (String fid : wasInside){
            if (!nowInside.contains(fid)){
                events.add("LEAVE:" + fid);
            }
        }

        if (ENABLE_REPEAT_OUTSIDE) { //bat /tat tinh nang xuat STILL_OUTSIDE moi 30giay
	        long now = System.currentTimeMillis() / 1000L;
	        // repeated alarm: nếu đang outside thì gửi STILL_OUTSIDE
	        for (String fid : fences.keySet()) {
	            if (!nowInside.contains(fid)) {
	                String key = imei + ":" + fid;
	                long last = lastAlarmTimes.getOrDefault(key, 0L);
	                if (now - last >= REPEAT_INTERVAL) {
	                    events.add("STILL_OUTSIDE:" + fid);
	                    lastAlarmTimes.put(key, now);
	                }
	            } else {
	                // reset khi đang inside
	                lastAlarmTimes.put(imei + ":" + fid, now);
	            }
	        }
        }
        
        
        // update state
        deviceInside.put(imei, nowInside);
        return events;
    }

    private Set<String> getAllFencesIds() {
        return fences.keySet();
    }
    
    
    public Fence delete(String id) {
        return fences.remove(id);
    }
}
