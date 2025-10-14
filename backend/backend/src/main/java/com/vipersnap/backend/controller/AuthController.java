package com.vipersnap.backend.controller;

import com.vipersnap.backend.dto.*;
import com.vipersnap.backend.exception.EmailAlreadyExistsException;
import com.vipersnap.backend.service.AuthService;
import com.vipersnap.backend.config.jwt.JwtUtils;
import com.vipersnap.backend.config.security.CustomUserDetailsService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {
    private final AuthService authService;
    private final AuthenticationManager authManager;
    private final JwtUtils jwtUtils;
    private final CustomUserDetailsService userDetailsService;

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest request) {
        try {
            authService.register(request);
            // Nếu thành công
            return new ResponseEntity<>("Đăng ký thành công. Vui lòng kiểm tra email để xác nhận!", HttpStatus.OK);
        } catch (EmailAlreadyExistsException ex) {
            // 👇 Xử lý lỗi Email đã tồn tại, trả về 400 Bad Request
            return new ResponseEntity<>(ex.getMessage(), HttpStatus.BAD_REQUEST);
        } catch (Exception ex) {
            // Xử lý các lỗi khác
            return new ResponseEntity<>("An unexpected error occurred: " + ex.getMessage(), HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @GetMapping("/verify")
    public ResponseEntity<String> verify(@RequestParam String token) {
        authService.verifyAccount(token);
        return ResponseEntity.ok("Tài khoản đã được kích hoạt!");
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req) {
        try {
            // 1. Thực hiện xác thực
            Authentication auth = authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(req.getEmail(), req.getPassword()));

            // 2. Nếu thành công: Thiết lập SecurityContext và tạo JWT
            SecurityContextHolder.getContext().setAuthentication(auth);
            String jwt = jwtUtils.generateToken((UserDetails) auth.getPrincipal());

            // 3. Trả về thành công
            return ResponseEntity.ok(new AuthResponse(jwt));

        } catch (BadCredentialsException ex) {
            // Bắt lỗi BadCredentialsException (Sai TK/MK)
            String errorMessage = "Sai email hoặc mật khẩu. Vui lòng kiểm tra lại.";
            return new ResponseEntity<>(errorMessage, HttpStatus.UNAUTHORIZED); // Trả về 401
        } catch (AuthenticationException ex) {
            // Bắt các lỗi xác thực khác (như User bị vô hiệu hóa)
            return new ResponseEntity<>(ex.getMessage(), HttpStatus.UNAUTHORIZED); // Trả về 401
        }
    }
    // Trong AuthController

    // Bước 1: Gửi OTP
    @PostMapping("/forgot-password")
    public ResponseEntity<?> forgotPassword(@RequestBody Map<String, String> request) {
        String email = request.get("email");
        authService.forgotPassword(email);
        return ResponseEntity.ok("OTP sent to your email.");
    }

    // Bước 2: Xác minh OTP
    @PostMapping("/verify-otp")
    public ResponseEntity<?> verifyOtp(@RequestBody OtpRequest request) {
        boolean isValid = authService.verifyOtp(request.getEmail(), request.getOtp());

        if (isValid) {
            return ResponseEntity.ok("OTP verified successfully. Proceed to reset password.");
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or expired OTP.");
        }
    }

    // Bước 3: Đặt lại Mật khẩu
    @PostMapping("/reset-password")
    public ResponseEntity<?> resetPassword(@RequestBody ResetPasswordRequest request) {
        // Lý tưởng là frontend gửi kèm một token xác minh ngắn hạn sau Bước 2
        // Hiện tại, ta chỉ dùng email và mật khẩu mới (dựa vào xác minh ở bước 2)
        authService.resetPassword(request.getEmail(), request.getNewPassword());
        return ResponseEntity.ok("Password has been reset successfully.");
    }
}
