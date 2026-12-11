package com.wipro.auth.repository;

import com.wipro.auth.model.AuthSecurityEvent;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuthSecurityEventRepository extends JpaRepository<AuthSecurityEvent, Long> {
    List<AuthSecurityEvent> findTop20ByUserIdOrderByCreatedAtDesc(Long userId);
}
