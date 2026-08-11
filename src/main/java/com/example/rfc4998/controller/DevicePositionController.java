package com.example.rfc4998.controller;

import com.example.rfc4998.model.Device;
import com.example.rfc4998.model.User;
import com.example.rfc4998.repository.DevicePositionRepository;
import com.example.rfc4998.repository.DeviceRepository;
import com.example.rfc4998.repository.UserRepository;

import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.*;

@RestController
@RequestMapping("/api/positions")
public class DevicePositionController {

    private final DeviceRepository deviceRepo;
    private final UserRepository userRepo;
    private final DevicePositionRepository posRepo;

    // ✅ Constructor injection
    public DevicePositionController(DeviceRepository deviceRepo,
                                    UserRepository userRepo,
                                    DevicePositionRepository posRepo) {
        this.deviceRepo = deviceRepo;
        this.userRepo = userRepo;
        this.posRepo = posRepo;
    }

    @GetMapping("/{deviceId}")
    public List<Map<String,Object>> history(
            @PathVariable Long deviceId,
            @RequestParam long from,
            @RequestParam long to,
            Principal principal) {

        User u = userRepo.findByUsername(principal.getName())
                .orElseThrow();

        Device device = deviceRepo.findById(deviceId)
                .filter(d -> d.getUser().getId().equals(u.getId()))
                .orElseThrow();

        return posRepo.findByDeviceAndTimestampBetweenOrderByTimestampAsc(device, from, to)
                .stream()
                .map(p -> {
                    Map<String,Object> m = new HashMap<>();
                    m.put("lat", p.getLat());
                    m.put("lon", p.getLon());
                    m.put("time", p.getTimestamp());
                    m.put("source", p.getSource());
                    m.put("speedKmh", p.getSpeedKmh());
                    return m;
                })
                .toList();
    }
}
