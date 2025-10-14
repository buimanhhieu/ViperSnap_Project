package com.vipersnap.backend.service;

import com.vipersnap.backend.dto.RegisterRequest;
import com.vipersnap.backend.entity.Role;
import com.vipersnap.backend.entity.User;
import com.vipersnap.backend.entity.VerificationToken;
import com.vipersnap.backend.exception.EmailAlreadyExistsException;
import com.vipersnap.backend.repository.UserRepository;
import com.vipersnap.backend.repository.VerificationTokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Random;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserRepository userRepository;
    private final VerificationTokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailService emailService;

    public void register(RegisterRequest req) {
        if (userRepository.findByEmail(req.getEmail()).isPresent()) {
            // Thay thế RuntimeException bằng Custom Exception
            throw new EmailAlreadyExistsException("Email already exists: " + req.getEmail());
        }
        String username = (req.getEmail());

        if (userRepository.existsByEmail(req.getEmail()))
            throw new RuntimeException("Email already exists");

        User user = User.builder()
                .id(UUID.randomUUID().toString())
                .password(passwordEncoder.encode(req.getPassword()))
                .email(req.getEmail())
                .enabled(false)
                .role(Role.USER)
                .createAt(LocalDate.now())
                .build();
        userRepository.save(user);

        String token = UUID.randomUUID().toString();
        VerificationToken verificationToken = new VerificationToken();
        verificationToken.setToken(token);
        verificationToken.setUser(user);
        verificationToken.setExpiryDate(LocalDateTime.now().plusDays(1));
        tokenRepository.save(verificationToken);

        String link = "http://localhost:8080/api/auth/verify?token=" + token;
        emailService.send(user.getEmail(), "Xác nhận tài khoản",
                "Nhấn vào link để kích hoạt: " + link);
    }


    public void verifyAccount(String token) {
        VerificationToken verificationToken = tokenRepository.findByToken(token)
                .orElseThrow(() -> new RuntimeException("Invalid token"));
        if (verificationToken.getExpiryDate().isBefore(LocalDateTime.now()))
            throw new RuntimeException("Token expired");

        User user = verificationToken.getUser();
        user.setEnabled(true);
        userRepository.save(user);
    }

    // Trong AuthService
    public void forgotPassword(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with email: " + email));

        // 1. Tạo và lưu mã OTP (Ví dụ: 6 chữ số ngẫu nhiên)
        String otp = generateRandomOtp(6); // Viết hàm tạo OTP

        // Xóa token cũ (nếu có)
        tokenRepository.deleteByUser(user); // Giả định bạn có phương thức này

        // Tạo token mới (OTP)
        VerificationToken token = new VerificationToken();
        token.setToken(otp); // Lưu mã OTP
        token.setUser(user);
        // Cần đặt thời gian hết hạn ngắn (ví dụ: 5-10 phút)
        // token.setExpiryDate(calculateExpiryTime(10));
        // token.setTokenType(TokenType.RESET_PASSWORD);

        tokenRepository.save(token);

        // 2. Gửi email chứa mã OTP
        String emailContent = "Mã OTP đặt lại mật khẩu của bạn là: " + otp + ". Mã này sẽ hết hạn sau 10 phút.";

        emailService.send(user.getEmail(), "Mã OTP Đặt lại Mật khẩu", emailContent);
    }

    // Hàm hỗ trợ tạo OTP (có thể nằm trong Utility class hoặc AuthService)
    private String generateRandomOtp(int length) {
        Random random = new Random();
        int min = (int) Math.pow(10, length - 1);
        int max = (int) Math.pow(10, length) - 1;
        return String.valueOf(random.nextInt(max - min + 1) + min);
    }
    public boolean verifyOtp(String email, String otp) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with email: " + email));

        // Tìm token bằng user (vì 1 user chỉ nên có 1 token OTP hợp lệ)
        VerificationToken token = tokenRepository.findByUser(user)
                .orElse(null);

        if (token == null || !token.getToken().equals(otp)) {
            return false; // OTP không khớp
        }

        // *Cần kiểm tra Hết hạn*
        // if (token.getExpiryDate().before(new Date())) {
        //     tokenRepository.delete(token); // Xóa token hết hạn
        //     return false;
        // }

        return true;
    }

    public void resetPassword(String email, String newPassword) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with email: " + email));

        // 1. Cập nhật mật khẩu
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);

        // 2. Xóa OTP sau khi đặt lại thành công
        tokenRepository.deleteByUser(user);
    }
}
