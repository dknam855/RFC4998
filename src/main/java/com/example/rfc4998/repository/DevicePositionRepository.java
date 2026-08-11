package com.example.rfc4998.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import com.example.rfc4998.model.Device;
import com.example.rfc4998.model.DevicePosition;

import java.util.List;

public interface DevicePositionRepository extends JpaRepository<DevicePosition, Long> {
    List<DevicePosition> findByDeviceOrderByTimestampAsc(Device device);

    List<DevicePosition> findByDeviceAndTimestampBetweenOrderByTimestampAsc(
            Device device, long from, long to);
    
    void deleteByDevice(Device device);
}
