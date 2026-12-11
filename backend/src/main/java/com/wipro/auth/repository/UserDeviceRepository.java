package com.wipro.auth.repository;

import com.wipro.auth.model.UserDevice;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface UserDeviceRepository extends JpaRepository<UserDevice, Long> {
    Optional<UserDevice> findByUserIdAndVisitorId(Long userId, String visitorId);
    List<UserDevice> findByUserIdOrderByLastSeenAtDesc(Long userId);
    long countByVisitorId(String visitorId);
}
