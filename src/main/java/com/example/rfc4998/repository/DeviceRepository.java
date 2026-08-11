package com.example.rfc4998.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import com.example.rfc4998.model.Device;
import com.example.rfc4998.model.User;

import java.util.List;
import java.util.Optional;

public interface DeviceRepository extends JpaRepository<Device, Long> {
    Optional<Device> findByImei(String imei);
    List<Device> findByUser(User user);
}
