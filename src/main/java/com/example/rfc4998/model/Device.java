package com.example.rfc4998.model;

import jakarta.persistence.*;

@Entity
@Table(name="devices")
public class Device {

    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false)
    private String imei;

    private String name;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name="user_id")
    private User user;

    // ==== Constructors ====
    public Device() {}
    public Device(String imei, String name) {
        this.imei = imei;
        this.name = name;
    }

    // ==== Getters & Setters ====
    public Long getId() { return id; }

    public String getImei() { return imei; }
    public void setImei(String imei) { this.imei = imei; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }
}
