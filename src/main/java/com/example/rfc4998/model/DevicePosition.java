package com.example.rfc4998.model;

import jakarta.persistence.*;

@Entity
@Table(name = "device_positions")
public class DevicePosition {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String imei;

    private double lat;
    private double lon;

    private String source;   // GPS, LBS, WIFI
    private double speedKmh;

    private long timestamp;  // epoch seconds

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "device_id")
    private Device device;

    // --- getters & setters ---

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getImei() { return imei; }
    public void setImei(String imei) { this.imei = imei; }

    public double getLat() { return lat; }
    public void setLat(double lat) { this.lat = lat; }

    public double getLon() { return lon; }
    public void setLon(double lon) { this.lon = lon; }

    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }

    public double getSpeedKmh() { return speedKmh; }
    public void setSpeedKmh(double speedKmh) { this.speedKmh = speedKmh; }

    public long getTimestamp() { return timestamp; }
    public void setTimestamp(long timestamp) { this.timestamp = timestamp; }

    public Device getDevice() { return device; }
    public void setDevice(Device device) { this.device = device; }
}
