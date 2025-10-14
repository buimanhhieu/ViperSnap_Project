package com.vipersnap.backend.repository;

import com.vipersnap.backend.entity.User;
import com.vipersnap.backend.entity.VerificationToken;
import jakarta.transaction.Transactional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;

import java.util.Optional;

public interface VerificationTokenRepository extends JpaRepository<VerificationToken, Long> {
    Optional<VerificationToken> findByToken(String token);
    @Transactional
    @Modifying
    void deleteByUser(User user);

    // Nếu bạn muốn tìm token theo User để kiểm tra
    Optional<VerificationToken> findByUser(User user);
}
